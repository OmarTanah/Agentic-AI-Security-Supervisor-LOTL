"""Flask webhook: Wazuh Manager -> LOTL-ARIA (Layer 1 entry point)."""

import hmac
import json
import logging
import os
import sqlite3
import re
import threading
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, request

from src.common.store import Store
from src.common.privacy import scrub

from .normalizer import normalize
from .process_context import ProcessTracker

log = logging.getLogger("lotl_aria.layer1")
VERDICT_LOG_LOCK = threading.Lock()
MAX_BODY_BYTES = 256 * 1024
MAX_BATCH = 100
AGENT_WORKERS = 4
AGENT_QUEUE_SIZE = 100
GTFOBINS_PATH = Path(__file__).resolve().parents[2] / "data" / "gtfobins.json"
with GTFOBINS_PATH.open(encoding="utf-8") as catalog_file:
    GTFOBINS = frozenset(json.load(catalog_file))

# Names missing from the catalog file but still worth sending to the agent.
NAMES = GTFOBINS | {"sh", "ash", "ncat", "python3"}
# One expression compiled once; an optional version suffix lets python3.11 match "python".
_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:%s)(?:\d+(?:\.\d+)*)?(?![A-Za-z0-9_.-])"
    % "|".join(map(re.escape, sorted(NAMES, key=len, reverse=True)))
)


def _contains_gtfobin(command: str) -> bool:
    """Return whether a command contains a catalogued executable name."""
    return bool(_RE.search(command))


def _append_verdict_log(ev: dict, result: dict) -> None:
    """Optional JSON-lines file that a Wazuh <localfile> can read back as alerts."""
    path = os.environ.get("ARIA_VERDICT_LOG")
    if not path:
        return
    line = json.dumps(
        scrub(
            {
                "aria": {
                    "event_id": ev.get("event_id"),
                    "host": ev.get("host"),
                    "user": ev.get("user"),
                    "command": ev.get("command_clean"),
                    "verdict": result.get("verdict"),
                    "confidence": result.get("confidence"),
                    "reasoning": result.get("reasoning"),
                    "evidence": result.get("evidence", []),
                }
            }
        ),
        ensure_ascii=False,
    )
    with VERDICT_LOG_LOCK, open(path, "a", encoding="utf-8") as log_file:
        log_file.write(line + "\n")


def run_agent_task(ev: dict, store: Store, attempt: int) -> None:
    """Only log a notification after a successful durable state transition."""
    try:
        from src.layer2.agent import run_agent

        result = scrub(run_agent(ev))
    except Exception as exc:
        log.error("Agent failed (%s)", type(exc).__name__)
        result = {"verdict": "error", "risk_score": None, "reasoning": "Internal investigation error."}
    if store.finish(ev["event_id"], attempt, result):
        log.info("Verdict %s event=%s", result["verdict"], ev["event_id"])
        _append_verdict_log(ev, result)


class AgentDispatcher:
    """SQLite is the only production queue. Threads wake on enqueue and poll for expired leases."""

    def __init__(self, store: Store, workers: int = AGENT_WORKERS, max_queue: int = AGENT_QUEUE_SIZE):
        self.store = store
        self.limit = max_queue
        self.wake = threading.Event()
        self.stopping = threading.Event()
        self.threads = [
            threading.Thread(target=self._work, name=f"aria-agent-{i}", daemon=True) for i in range(workers)
        ]
        for t in self.threads:
            t.start()

    def submit(self, event: dict) -> str:
        status = self.store.enqueue(event, self.limit)
        if status == "accepted":
            self.wake.set()
        return status

    def close(self) -> None:
        self.stopping.set()
        self.wake.set()
        for thread in self.threads:
            thread.join(timeout=3)

    def _work(self) -> None:
        while not self.stopping.is_set():
            try:
                work = self.store.claim()
                if work is not None:
                    run_agent_task(work[0], self.store, work[1])
                    continue
            except Exception as exc:
                log.error(
                    "Background job failed (%s); any uncommitted claim is recoverable", type(exc).__name__
                )
            self.wake.wait(2)
            self.wake.clear()


def create_app(store: Store | None = None, dispatch=None) -> Flask:
    """`dispatch(event)` is the hand-off to Layer 2 (the ReAct agent)."""
    load_dotenv()
    secret = os.environ.get("ARIA_WEBHOOK_TOKEN", "")
    if not secret:
        raise RuntimeError("ARIA_WEBHOOK_TOKEN is not set; refusing to start without webhook authentication.")
    secret_bytes = secret.encode("utf-8")

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
    store = store or Store()
    store.prune()
    tracker = ProcessTracker()
    configured = bool(os.environ.get("GROQ_API_KEY") or os.environ.get("GOOGLE_API_KEY"))
    pool = AgentDispatcher(store) if dispatch is None and configured else None
    app.extensions["aria_dispatcher"] = pool

    def submit(ev: dict) -> str:
        if pool is not None:
            return pool.submit(ev)
        # Explicit synchronous adapter for tests and offline evaluation only.
        if dispatch is None:
            return "full"
        if store.is_duplicate(ev["dedup_key"]):
            return "duplicate"
        store.save_event(ev)
        if dispatch(ev) is False:
            store.forget_duplicate(ev["dedup_key"])
            return "full"
        return "accepted"

    @app.get("/ready")
    def ready():
        if pool is None or not all(t.is_alive() for t in pool.threads):
            return jsonify(status="unavailable"), 503
        try:
            with store.lock:
                store.db.execute("SELECT 1 FROM investigation_jobs LIMIT 1").fetchone()
        except sqlite3.Error:
            return jsonify(status="unavailable"), 503
        return jsonify(status="ready")

    @app.post("/wazuh/event")
    def ingest():
        # Accepts one decoded Wazuh event (dict) or a batch (list of dicts).
        token = request.headers.get("X-ARIA-Token", "")
        if not hmac.compare_digest(token.encode("utf-8"), secret_bytes):
            return jsonify(error="unauthorized"), 401
        if pool is None and dispatch is None:
            return jsonify(status="unavailable"), 503
        payload = request.get_json(silent=True)
        batch = payload if isinstance(payload, list) else [payload]
        if not batch or not all(isinstance(e, dict) for e in batch):
            return jsonify(error="invalid json"), 400
        if len(batch) > MAX_BATCH:
            return jsonify(error=f"batch too large (max {MAX_BATCH} events)"), 413
        results = []
        rejected = False
        for raw in batch:
            tracker.observe(
                raw
            )  # remember pid / ppid of SYSCALL records before normalize() rewrites the alert
            ev = normalize(raw)
            if ev is not None:
                ev["process"] = tracker.context_for(ev)
            if ev is None:
                results.append({"status": "ignored", "reason": "no command field"})
            elif (
                ev["source"] == "auditd"
                and ev["severity"] == "low"
                and not _contains_gtfobin(ev["command_clean"])
            ):
                store.save_event(ev)  # keep it as history for the baseline tool; not sent to the agent
                results.append({"status": "ignored", "reason": "not_a_gtfobin"})
            else:
                status = submit(ev)
                if status == "duplicate":
                    results.append({"status": "dropped", "reason": "duplicate", "event_id": ev["event_id"]})
                elif status == "full":
                    rejected = True
                    results.append(
                        {"status": "rejected", "reason": "agent_queue_full", "event_id": ev["event_id"]}
                    )
                else:
                    results.append(
                        {"status": "accepted", "event_id": ev["event_id"], "severity": ev["severity"]}
                    )
        if rejected:
            response = jsonify(results[0] if not isinstance(payload, list) else results)
            response.status_code = 503
            response.headers["Retry-After"] = "5"
            return response
        status_code = 200 if results and all(result["status"] == "ignored" for result in results) else 202
        return jsonify(results[0] if not isinstance(payload, list) else results), status_code

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    create_app().run(host=os.environ.get("ARIA_HOST", "127.0.0.1"), port=5000)
