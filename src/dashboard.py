"""Read-only web dashboard for LOTL-ARIA (verdicts, evidence and event log).

Run with:  python -m src.dashboard      then open http://127.0.0.1:5001

Security: login with ARIA_DASHBOARD_TOKEN, signed HttpOnly SameSite=Strict session cookie, CSRF token on
every POST, login rate limit, read-only SQLite connection, no JavaScript and no external assets, and a
strict Content-Security-Policy. Commands are attacker-controlled text: every value is HTML-escaped.
"""

import hmac
import json
import logging
import os
import secrets
import sqlite3
import time
from datetime import timedelta
from functools import wraps
from pathlib import Path

from dotenv import load_dotenv
from src.common.privacy import scrub
from flask import Flask, Response, abort, redirect, render_template, request, session, url_for
from jinja2 import DictLoader

from src.common.store import resolve_db_path
from src.layer2.scoring import FLAG_TEXT, WEIGHTS

log = logging.getLogger("lotl_aria.dashboard")

PAGE_SIZE = 50
VERDICTS = ("malicious", "benign", "investigate", "error")
LOGIN_LIMIT = 5  # attempts
LOGIN_WINDOW_S = 60  # per client address and window

CSS = """
:root { --bg:#0f1419; --panel:#171d24; --line:#2a323c; --text:#d7dde4; --muted:#8a96a3; --accent:#4c9be8;
        --mal:#e5534b; --ben:#3fb27f; --inv:#d4a72c; --err:#8a96a3; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:15px/1.5 "Segoe UI", system-ui, sans-serif; }
header { display:flex; align-items:center; gap:24px; padding:12px 24px; background:var(--panel); border-bottom:1px solid var(--line); }
header h1 { font-size:16px; margin:0; letter-spacing:.06em; text-transform:uppercase; }
nav { display:flex; gap:16px; flex:1; }
a { color:var(--accent); text-decoration:none; } a:hover { text-decoration:underline; }
main { max-width:1180px; margin:24px auto; padding:0 24px; }
h2 { font-size:17px; margin:0 0 12px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:24px; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:6px; padding:14px 16px; }
.card .n { font-size:26px; font-weight:600; } .card .l { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.05em; }
table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); border-radius:6px; }
th, td { text-align:left; padding:8px 12px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.05em; }
tr:last-child td { border-bottom:0; }
code, pre { font-family:Consolas, "Courier New", monospace; font-size:13px; }
td.cmd { max-width:420px; overflow-wrap:anywhere; }
pre { background:#0b0f13; border:1px solid var(--line); border-radius:6px; padding:12px; white-space:pre-wrap; overflow-wrap:anywhere; margin:0; }
.pill { display:inline-block; padding:1px 9px; border-radius:10px; font-size:12px; font-weight:600; border:1px solid currentColor; }
.v-malicious { color:var(--mal); } .v-benign { color:var(--ben); } .v-investigate { color:var(--inv); } .v-error, .v-none { color:var(--err); }
.bar { width:90px; height:6px; background:var(--line); border-radius:3px; display:inline-block; vertical-align:middle; margin-right:8px; }
.bar i { display:block; height:6px; border-radius:3px; background:var(--accent); }
.w0{width:0}.w1{width:10%}.w2{width:20%}.w3{width:30%}.w4{width:40%}.w5{width:50%}.w6{width:60%}.w7{width:70%}.w8{width:80%}.w9{width:90%}.w10{width:100%}
.grid { display:grid; grid-template-columns:200px 1fr; gap:6px 16px; margin-bottom:20px; } .grid dt { color:var(--muted); } .grid dd { margin:0; overflow-wrap:anywhere; }
.filters { margin-bottom:12px; display:flex; gap:12px; flex-wrap:wrap; }
.filters a.on { font-weight:700; text-decoration:underline; }
form.inline { margin:0; } button { background:var(--accent); color:#fff; border:0; border-radius:4px; padding:7px 16px; font:inherit; cursor:pointer; }
button.link { background:none; color:var(--accent); padding:0; }
input[type=password] { width:100%; padding:8px 10px; background:#0b0f13; color:var(--text); border:1px solid var(--line); border-radius:4px; font:inherit; }
.login { max-width:360px; margin:12vh auto; background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:24px; }
.error { color:var(--mal); margin:0 0 12px; } .muted { color:var(--muted); } .pos { color:var(--mal); } .neg { color:var(--ben); }
.pager { margin-top:12px; display:flex; gap:16px; }
"""

TEMPLATES = {
    "base.html": """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% block title %}LOTL-ARIA{% endblock %}</title>
{% if refresh %}<meta http-equiv="refresh" content="{{ refresh }}">{% endif %}
<link rel="stylesheet" href="{{ url_for('stylesheet') }}"></head>
<body>
<header><h1>LOTL-ARIA</h1>
<nav><a href="{{ url_for('index') }}">Verdicts</a><a href="{{ url_for('events') }}">Event log</a></nav>
<form class="inline" method="post" action="{{ url_for('logout') }}">
<input type="hidden" name="csrf" value="{{ session.get('csrf', '') }}"><button class="link" type="submit">Sign out</button></form>
</header><main>{% block body %}{% endblock %}</main></body></html>""",
    "login.html": """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>LOTL-ARIA sign in</title>
<link rel="stylesheet" href="{{ url_for('stylesheet') }}"></head>
<body><div class="login"><h2>LOTL-ARIA</h2>
<p class="muted">Enter the access token (ARIA_DASHBOARD_TOKEN).</p>
{% if error %}<p class="error">{{ error }}</p>{% endif %}
<form method="post" action="{{ url_for('login') }}">
<input type="hidden" name="csrf" value="{{ csrf }}">
<p><input type="password" name="token" autocomplete="current-password" autofocus required></p>
<button type="submit">Sign in</button></form></div></body></html>""",
    "index.html": """{% extends "base.html" %}
{% block body %}
<div class="cards">
<div class="card"><div class="n">{{ total_verdicts }}</div><div class="l">Verdicts</div></div>
{% for name in verdicts %}<div class="card"><div class="n v-{{ name }}">{{ counts.get(name, 0) }}</div><div class="l">{{ name }}</div></div>{% endfor %}
<div class="card"><div class="n">{{ total_events }}</div><div class="l">Events logged</div></div>
</div>
<h2>Verdicts</h2>
<div class="filters"><a href="{{ url_for('index') }}" class="{{ 'on' if not selected }}">All</a>
{% for name in verdicts %}<a href="{{ url_for('index', verdict=name) }}" class="{{ 'on' if selected == name }}">{{ name }}</a>{% endfor %}
<span class="muted">|</span>
{% if refresh %}<a href="{{ url_for('index', verdict=selected) }}">Auto refresh: on</a>{% else %}<a href="{{ url_for('index', verdict=selected, refresh=15) }}">Auto refresh: off</a>{% endif %}</div>
{% include "table_verdicts.html" %}
<div class="pager">{% if page > 1 %}<a href="{{ url_for('index', verdict=selected, page=page-1) }}">Newer</a>{% endif %}
{% if has_more %}<a href="{{ url_for('index', verdict=selected, page=page+1) }}">Older</a>{% endif %}</div>
{% endblock %}""",
    "table_verdicts.html": """{% if rows %}<table><tr><th>Time</th><th>Verdict</th><th>Risk score</th><th>Host</th><th>User</th><th>Command</th></tr>
{% for r in rows %}<tr><td>{{ r.time }}</td>
<td><span class="pill v-{{ r.verdict or 'none' }}">{{ r.verdict or 'none' }}</span></td>
<td>{% if r.confidence is not none %}<span class="bar"><i class="w{{ r.bucket }}"></i></span>{{ '%.2f'|format(r.confidence) }}{% else %}<span class="muted">n/a</span>{% endif %}</td>
<td>{{ r.host }}</td><td>{{ r.user }}</td>
<td class="cmd"><a href="{{ url_for('event_detail', event_id=r.event_id) }}"><code>{{ r.command }}</code></a></td></tr>{% endfor %}</table>
{% else %}<p class="muted">Nothing to show yet.</p>{% endif %}""",
    "events.html": """{% extends "base.html" %}
{% block body %}
<h2>Event log</h2>
<p class="muted">Every monitored command, including the ones that were not sent to the agent.</p>
{% include "table_verdicts.html" %}
<div class="pager">{% if page > 1 %}<a href="{{ url_for('events', page=page-1) }}">Newer</a>{% endif %}
{% if has_more %}<a href="{{ url_for('events', page=page+1) }}">Older</a>{% endif %}</div>
{% endblock %}""",
    "event.html": """{% extends "base.html" %}
{% block title %}Event {{ e.event_id }}{% endblock %}
{% block body %}
<p><a href="{{ url_for('index') }}">Back to verdicts</a></p>
<h2>Event {{ e.event_id }}</h2>
<dl class="grid">
<dt>Time</dt><dd>{{ e.time }}</dd><dt>Host</dt><dd>{{ e.host }}</dd><dt>User</dt><dd>{{ e.user }}</dd>
<dt>Source</dt><dd>{{ e.source }}</dd><dt>Binary</dt><dd>{{ e.binary }}</dd><dt>Severity</dt><dd>{{ e.severity }}</dd>
<dt>Severity reasons</dt><dd>{{ e.reasons|join(', ') or 'none' }}</dd>
<dt>Obfuscation flags</dt><dd>{{ e.obfuscation|join(', ') or 'none' }}</dd>
<dt>Injection hints</dt><dd>{{ e.injection|join(', ') or 'none' }}</dd></dl>
<h2>Command</h2><pre>{{ e.command }}</pre>
{% if e.raw != e.command %}<h2 style="margin-top:20px">Raw command (before de-obfuscation)</h2><pre>{{ e.raw }}</pre>{% endif %}
<h2 style="margin-top:24px">Validated verdict</h2>
{% if job %}<p>Job {{ job.status }} · Attempt {{ job.attempt }}</p>{% endif %}
{% if v %}<dl class="grid"><dt>Verdict</dt><dd><span class="pill v-{{ v.verdict }}">{{ v.verdict }}</span></dd>
<dt>Risk score</dt><dd>{{ '%.2f'|format(v.confidence) if v.confidence is not none else 'n/a' }}</dd>
<dt>Iterations</dt><dd>{{ v.iterations }}</dd><dt>Decided at</dt><dd>{{ v.time }}</dd><dt>Reasoning</dt><dd>{{ v.reasoning }}</dd></dl>
{% if job and job.audit %}
{% set a=job.audit %}
<h2>Agent proposal and checks</h2>
<dl class="grid"><dt>Agent proposal</dt><dd>{{ a.proposed_verdict or 'none' }}</dd>
<dt>Stopped by</dt><dd>{{ a.stop_reason }} {{ a.validation_issues|join(', ') }}</dd>
<dt>Tools succeeded</dt><dd>{{ a.tools_called|join(', ') }}</dd>
<dt>Tools failed</dt><dd>{{ a.tool_failures|join(', ') or 'none' }}</dd>
{% if a.proposal %}
<dt>Ordinary use</dt><dd>{{ a.proposal.benign_hypothesis }}</dd>
<dt>Possible abuse</dt><dd>{{ a.proposal.malicious_hypothesis }}</dd>
<dt>Supporting IDs</dt><dd>{{ a.proposal.supporting_evidence|join(', ') }}</dd>
<dt>Contrary IDs</dt><dd>{{ a.proposal.contradicting_evidence|join(', ') }}</dd>
<dt>Missing</dt><dd>{{ a.proposal.missing_evidence|join(', ') }}</dd>
<dt>Uncertainty</dt><dd>{{ a.proposal.uncertainty }}</dd>
{% endif %}</dl>
{% for key,obs in (a.observations or {}).items() %}<p><b>{{ key }} · {{ obs.tool }}</b></p><pre>{{ (obs.result or obs.flags)|tojson(indent=2) }}</pre>{% endfor %}
{% endif %}
<h2>Evidence</h2>
{% if v.evidence %}<table><tr><th>Flag</th><th>Weight</th><th>Meaning</th></tr>
{% for f in v.evidence %}<tr><td><code>{{ f.name }}</code></td><td class="{{ 'pos' if f.weight > 0 else 'neg' }}">{{ '%+.2f'|format(f.weight) }}</td><td>{{ f.text }}</td></tr>{% endfor %}</table>
<p class="muted">Risk score = 0.50 + the sum of the weights, limited to the range 0 to 1.</p>
{% else %}<p class="muted">No evidence flags were recorded.</p>{% endif %}
{% else %}<p class="muted">This event has no verdict (it was not sent to the agent, or the investigation has not finished).</p>{% endif %}
{% endblock %}""",
}


def _fmt_time(ts) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def _db_path() -> str:
    return resolve_db_path()


def _connect():
    """Open the audit database read-only; return None while it does not exist yet."""
    path = Path(_db_path())
    if not path.exists():
        return None
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def create_dashboard() -> Flask:
    load_dotenv()
    token = os.environ.get("ARIA_DASHBOARD_TOKEN", "")
    if not token:
        raise RuntimeError("ARIA_DASHBOARD_TOKEN is not set; the dashboard needs it as the login token.")
    if token == os.getenv("ARIA_WEBHOOK_TOKEN"):
        raise RuntimeError("Use distinct dashboard and webhook tokens.")
    token_bytes = token.encode("utf-8")

    app = Flask(__name__)
    app.jinja_loader = DictLoader(TEMPLATES)
    app.secret_key = secrets.token_bytes(32)  # sessions end when the dashboard restarts
    app.config.update(
        SESSION_COOKIE_SECURE=os.getenv("ARIA_SECURE_COOKIES") == "1",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
        MAX_CONTENT_LENGTH=4096,
    )
    attempts: dict[str, list[float]] = {}

    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("auth"):
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped

    def csrf_ok() -> bool:
        sent, expected = request.form.get("csrf", ""), session.get("csrf", "")
        return bool(expected) and hmac.compare_digest(sent.encode("utf-8"), expected.encode("utf-8"))

    def too_many_attempts(client: str) -> bool:
        now = time.time()
        recent = [t for t in attempts.get(client, []) if now - t < LOGIN_WINDOW_S]
        attempts[client] = recent
        return len(recent) >= LOGIN_LIMIT

    @app.route("/assets/style.css")
    def stylesheet() -> Response:
        return Response(CSS, mimetype="text/css")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            session["csrf"] = secrets.token_hex(16)
            return render_template("login.html", csrf=session["csrf"], error=None)
        client = request.remote_addr or "unknown"
        if too_many_attempts(client):
            return render_template(
                "login.html",
                csrf=session.get("csrf", ""),
                error="Too many attempts. Wait a minute and try again.",
            ), 429
        if not csrf_ok():
            abort(400)
        attempts.setdefault(client, []).append(time.time())
        supplied = request.form.get("token", "").encode("utf-8")
        if not hmac.compare_digest(supplied, token_bytes):
            return render_template("login.html", csrf=session["csrf"], error="Wrong token."), 401
        session.clear()
        session.permanent = True
        session["auth"] = True
        session["csrf"] = secrets.token_hex(16)
        return redirect(url_for("index"))

    @app.route("/logout", methods=["POST"])
    def logout():
        if not csrf_ok():
            abort(400)
        session.clear()
        return redirect(url_for("login"))

    def _rows(db, sql: str, params: tuple) -> list[dict]:
        rows = []
        for event_id, ts, host, user, command, verdict, confidence in db.execute(sql, params):
            rows.append(
                {
                    "event_id": event_id,
                    "time": _fmt_time(ts),
                    "host": host or "",
                    "user": user or "",
                    "command": command or "",
                    "verdict": verdict,
                    "confidence": confidence,
                    "bucket": min(10, max(0, int(round((confidence or 0) * 10)))),
                }
            )
        return scrub(rows)

    def _page() -> int:
        try:
            return max(1, min(int(request.args.get("page", "1")), 10000))
        except ValueError:
            return 1

    def _refresh() -> int | None:
        return 15 if request.args.get("refresh") == "15" else None

    @app.route("/")
    @login_required
    def index():
        selected = request.args.get("verdict", "")
        selected = selected if selected in VERDICTS else ""
        page, counts, rows, total_events, has_more = _page(), {}, [], 0, False
        db = _connect()
        if db is not None:
            with db:
                counts = dict(db.execute("SELECT verdict, COUNT(*) FROM verdicts GROUP BY verdict"))
                total_events = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                where, params = ("WHERE v.verdict = ?", (selected,)) if selected else ("", ())
                sql = (
                    "SELECT v.event_id, v.ts, e.host, e.user, e.command_clean, v.verdict, v.confidence "
                    "FROM verdicts v LEFT JOIN events e ON e.event_id = v.event_id "
                    + where
                    + " ORDER BY v.ts DESC LIMIT ? OFFSET ?"
                )
                rows = _rows(db, sql, (*params, PAGE_SIZE + 1, (page - 1) * PAGE_SIZE))
            db.close()
        has_more, rows = len(rows) > PAGE_SIZE, rows[:PAGE_SIZE]
        return render_template(
            "index.html",
            counts=counts,
            total_verdicts=sum(counts.values()),
            verdicts=VERDICTS,
            total_events=total_events,
            rows=rows,
            selected=selected,
            page=page,
            has_more=has_more,
            refresh=_refresh(),
        )

    @app.route("/events")
    @login_required
    def events():
        page, rows = _page(), []
        db = _connect()
        if db is not None:
            with db:
                sql = (
                    "SELECT e.event_id, e.ts, e.host, e.user, e.command_clean, v.verdict, v.confidence "
                    "FROM events e LEFT JOIN verdicts v ON v.event_id = e.event_id "
                    "ORDER BY e.ts DESC LIMIT ? OFFSET ?"
                )
                rows = _rows(db, sql, (PAGE_SIZE + 1, (page - 1) * PAGE_SIZE))
            db.close()
        has_more, rows = len(rows) > PAGE_SIZE, rows[:PAGE_SIZE]
        return render_template("events.html", rows=rows, page=page, has_more=has_more, refresh=_refresh())

    @app.route("/event/<event_id>")
    @login_required
    def event_detail(event_id: str):
        if not (0 < len(event_id) <= 64 and all(ch in "0123456789abcdef" for ch in event_id)):
            abort(404)
        db = _connect()
        if db is None:
            abort(404)
        with db:
            job = None
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='investigation_jobs'"
            ).fetchone():
                job = db.execute(
                    "SELECT status,attempt,audit FROM investigation_jobs WHERE event_id=?", (event_id,)
                ).fetchone()
            event_row = db.execute(
                "SELECT ts, host, user, source, severity, command_clean, payload FROM events "
                "WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            verdict_row = db.execute(
                "SELECT ts, verdict, confidence, reasoning, evidence, iterations FROM verdicts "
                "WHERE event_id = ?",
                (event_id,),
            ).fetchone()
        db.close()
        if event_row is None:
            abort(404)
        ts, host, user, source, severity, command, payload = event_row
        try:
            data = json.loads(payload or "{}")
        except ValueError:
            data = {}
        provenance = data.get("provenance") if isinstance(data.get("provenance"), dict) else {}
        event = {
            "event_id": event_id,
            "time": _fmt_time(ts),
            "host": host,
            "user": user,
            "source": source,
            "severity": severity,
            "command": command or "",
            "raw": data.get("command_raw") or command or "",
            "binary": data.get("binary") or "",
            "reasons": data.get("severity_reasons") or [],
            "obfuscation": data.get("obfuscation_flags") or [],
            "injection": provenance.get("injection_hints") or [],
        }
        verdict = None
        if verdict_row is not None:
            vts, name, confidence, reasoning, evidence, iterations = verdict_row
            try:
                flags = [str(flag) for flag in json.loads(evidence or "[]")]
            except ValueError:
                flags = []
            verdict = {
                "time": _fmt_time(vts),
                "verdict": name,
                "confidence": confidence,
                "reasoning": reasoning,
                "iterations": iterations,
                "evidence": [
                    {"name": flag, "weight": WEIGHTS.get(flag, 0.0), "text": FLAG_TEXT.get(flag, "")}
                    for flag in flags
                ],
            }
        detail = {}
        if job:
            detail = {"status": job[0], "attempt": job[1], "audit": json.loads(job[2] or "{}")}
        return render_template("event.html", e=scrub(event), v=scrub(verdict), job=scrub(detail))

    return app


def main() -> None:
    load_dotenv()
    host = os.environ.get("ARIA_DASHBOARD_HOST", "127.0.0.1")
    port = int(os.environ.get("ARIA_DASHBOARD_PORT", "5001"))
    if host not in ("127.0.0.1", "localhost", "::1"):
        log.warning("Dashboard is listening on %s; anyone who can reach it can try the login token.", host)
    create_dashboard().run(host=host, port=port)


if __name__ == "__main__":
    main()
