"""Offline plumbing demo: simulated archive -> real forwarder -> Flask -> jobs -> agent -> dashboard."""

import json
import os
import re
import secrets
import tempfile
import time
from pathlib import Path
from unittest.mock import patch
from scripts.compare import ScriptedModel
from scripts.evaluate import DATASET_PATH, _build_alert
from src.common.store import Store, close_all_stores
from src.dashboard import create_dashboard
from src.layer1.webhook import create_app
from src.layer2.agent import run_agent
from src.wazuh_forwarder import Forwarder


def scripted_case() -> dict:
    """One reproducible fixture through V4. The model double makes a deliberately poor proposal."""
    event = json.loads((DATASET_PATH.parent / "mock_event.json").read_bytes())
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(
            os.environ,
            {
                "ARIA_DB_PATH": str(Path(tmp) / "case.db"),
                "ARIA_LOCAL_LOGS_ONLY": "1",
                "LANGSMITH_TRACING": "false",
                "LANGCHAIN_TRACING_V2": "false",
                "PYTHON_DOTENV_DISABLED": "1",
            },
        ),
    ):
        try:
            return run_agent(event, model=ScriptedModel())
        finally:
            close_all_stores()


def demo() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        token = secrets.token_hex(24)
        settings = {
            "ARIA_WEBHOOK_TOKEN": secrets.token_hex(24),
            "ARIA_DASHBOARD_TOKEN": token,
            "ARIA_DB_PATH": str(base / "demo.db"),
            "ARIA_LOCAL_LOGS_ONLY": "1",
            "ARIA_VERDICT_LOG": "",
            "GROQ_API_KEY": "offline-test",
            "LANGSMITH_TRACING": "false",
            "LANGCHAIN_TRACING_V2": "false",
            "PYTHON_DOTENV_DISABLED": "1",
            "ARIA_SECURE_COOKIES": "0",
        }
        entries = json.loads(DATASET_PATH.read_bytes())
        archive = base / "archive.jsonl"
        archive.write_text(
            "".join(json.dumps(_build_alert(e, str(i))) + "\n" for i, e in enumerate(entries)),
            encoding="utf-8",
        )
        with (
            patch.dict(os.environ, settings),
            patch("src.layer2.agent.run_agent", lambda ev: run_agent(ev, model=ScriptedModel())),
        ):
            store = Store()
            app = create_app(store)
            client = app.test_client()
            statuses = []

            def opener(request, timeout):
                response = client.post(
                    "/wazuh/event", data=request.data, headers=dict(request.header_items())
                )
                if response.status_code not in (200, 202):
                    raise RuntimeError(f"Local webhook failed ({response.status_code})")
                statuses.extend(item["status"] for item in response.json)
                return response

            forwarder = Forwarder(
                archives=str(archive),
                token=settings["ARIA_WEBHOOK_TOKEN"],
                from_start=True,
                hook="http://localhost/wazuh/event",
                state_path=str(base / "state.json"),
                fallback_path=str(base / "spool.jsonl"),
                opener=opener,
            )
            try:
                sent = forwarder.poll_once()
                deadline = time.monotonic() + 30
                while True:
                    with store.lock:
                        count = store.db.execute(
                            "SELECT COUNT(*) FROM investigation_jobs WHERE status='completed'"
                        ).fetchone()[0]
                    if count == statuses.count("accepted"):
                        break
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Jobs failed to complete")
                    time.sleep(0.025)
                with store.lock:
                    stored = store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                    event_id = store.db.execute(
                        "SELECT event_id FROM verdicts ORDER BY event_id LIMIT 1"
                    ).fetchone()[0]
                    reviews = store.db.execute(
                        "SELECT COUNT(*) FROM verdicts WHERE verdict='investigate'"
                    ).fetchone()[0]
                dashboard = create_dashboard().test_client()
                page = dashboard.get("/login").get_data(as_text=True)
                nonce = re.search(r'name="csrf" value="([a-f0-9]+)"', page).group(1)
                dashboard.post("/login", data={"token": token, "csrf": nonce})
                detail = dashboard.get("/event/" + event_id)
                return {
                    "mode": "OFFLINE scripted proposal, synthetic records, Flask test client",
                    "sent": sent,
                    "stored": stored,
                    "completed": count,
                    "filtered": statuses.count("ignored"),
                    "reviews": reviews,
                    "dashboard_status": detail.status_code,
                    "audit_visible": b"Agent proposal and checks" in detail.data
                    and b"check_gtfobins" in detail.data,
                }
            finally:
                forwarder._close()
                app.extensions["aria_dispatcher"].close()
                store.close()
                close_all_stores()


if __name__ == "__main__":
    print(json.dumps({"pipeline": demo(), "scripted_mock_event": scripted_case()}, indent=2))
