import json
import time
from unittest.mock import Mock
import pytest
from src.layer1.webhook import create_app
from src.common.store import Store, close_all_stores
from src.layer1.normalizer import normalize
from src.layer2.tools import wazuh_logs
from src.wazuh_forwarder import Forwarder
from src import dashboard


def raw(i=1):
    return {
        "id": str(i),
        "agent": {"name": "h"},
        "decoder": {"name": "sudo"},
        "data": {"command": f"find /tmp/{i}"},
    }


@pytest.fixture
def store(monkeypatch, tmp_path):
    monkeypatch.setenv("ARIA_DB_PATH", str(tmp_path / "events.db"))
    monkeypatch.setenv("ARIA_WEBHOOK_TOKEN", "test")
    db = Store()
    yield db
    db.close()
    close_all_stores()


def test_durable_claim_and_stale_worker(store):
    event = normalize(raw())
    assert store.enqueue(event, limit=1, now=1) == "accepted"
    assert store.enqueue(normalize(raw(2)), limit=1, now=2) == "full"
    other = Store(store.path)
    ev, attempt = other.claim(now=5, lease=2)
    assert ev == event and attempt == 1 and store.claim(now=6) is None
    other.close()
    ev, new = store.claim(now=8)
    assert new == 2
    result = {"verdict": "benign", "risk_score": 0.35, "reasoning": "ok", "observations": {"E0": {}}}
    assert not store.finish(ev["event_id"], attempt, result)
    assert store.finish(ev["event_id"], new, result)
    assert store.enqueue(event, limit=1, now=1000) == "duplicate"
    assert store.claim() is None
    assert store.db.execute("SELECT COUNT(*) FROM verdicts").fetchone() == (1,)
    assert store.db.execute("SELECT status FROM investigation_jobs").fetchone() == ("completed",)


def test_failed_investigation_retry_then_terminal(store):
    ev = normalize(raw())
    store.enqueue(ev)
    for i in range(3):
        at = time.time() + i * 1000
        _, attempt = store.claim(now=at)
        store.finish(ev["event_id"], attempt, {"verdict": "error", "reasoning": "test"}, now=at)
        assert not store.claim(now=at + 1)
    assert store.db.execute("SELECT status FROM investigation_jobs").fetchone() == ("failed",)
    assert store.db.execute("SELECT verdict,confidence FROM verdicts").fetchone() == ("error", None)


def test_prune_skips_pending_and_cleans_orphans(store):
    ev = normalize(raw())
    store.enqueue(ev, now=1)
    store.save_verdict("old", "benign", 0.1, "test", now=1)
    store.prune()
    assert store.db.execute("select count(*) from verdicts").fetchone() == (0,)
    assert store.claim()[0] == ev


def test_recovery_without_new_request(store, monkeypatch):
    from src.layer2 import agent

    monkeypatch.setenv("GROQ_API_KEY", "fake")
    monkeypatch.setattr(
        agent,
        "run_agent",
        lambda e: {
            "verdict": "investigate",
            "risk_score": 0.5,
            "reasoning": "test",
            "proposed_verdict": "benign",
            "stop_reason": "review",
            "observations": {"E0": {"tool": "event"}},
        },
    )
    store.enqueue(normalize(raw()))
    app = create_app(store)
    pool = app.extensions["aria_dispatcher"]
    try:
        for i in range(300):
            with store.lock:
                row = store.db.execute("select status,audit from investigation_jobs").fetchone()
            if row[0] == "completed":
                break
            time.sleep(0.01)
        assert row[0] == "completed" and json.loads(row[1])["proposed_verdict"] == "benign"
        assert app.test_client().get("/ready").status_code == 200
    finally:
        pool.close()


def test_health_and_no_keys(store, monkeypatch):
    monkeypatch.setattr("src.layer1.webhook.load_dotenv", lambda: None)
    for name in ("GOOGLE_API_KEY", "GROQ_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    client = create_app(store).test_client()
    assert client.get("/health").status_code == 200 and client.get("/ready").status_code == 503
    assert client.post("/wazuh/event", headers={"X-ARIA-Token": "test"}, json=raw()).status_code == 503


def test_dashboard_port_loaded_before_binding(monkeypatch):
    monkeypatch.setattr(dashboard, "load_dotenv", lambda: monkeypatch.setenv("ARIA_DASHBOARD_PORT", "5117"))
    app = Mock()
    monkeypatch.setattr(dashboard, "create_dashboard", lambda: app)
    dashboard.main()
    assert app.run.call_args.kwargs["port"] == 5117


def test_dashboard_requires_different_token(monkeypatch, store):
    monkeypatch.setenv("ARIA_DASHBOARD_TOKEN", "test")
    with pytest.raises(RuntimeError):
        dashboard.create_dashboard()


def test_no_old_sqlite_matches(store):
    store.save_event(normalize(raw()), now=time.time() - 48 * 3600)
    assert not wazuh_logs._query_sqlite_logs("find")["matches"]


def test_indexer_excludes_source_record(monkeypatch):
    fake = Mock()
    fake.json.return_value = {
        "hits": {
            "hits": [
                {"_source": {"id": "99", "data": {"command": "current"}}},
                {"_source": {"id": "100", "data": {"command": "prior"}}},
            ]
        }
    }
    monkeypatch.setattr(wazuh_logs.requests, "get", lambda *a, **kw: fake)
    monkeypatch.delenv("ARIA_LOCAL_LOGS_ONLY", raising=False)
    out = wazuh_logs.query_wazuh_logs("cmd", source_id="99")
    assert [m["data.command"] for m in out["matches"]] == ["prior"]


def test_forwarder_dual_failure_and_resume(tmp_path, monkeypatch):
    path = tmp_path / "archives"
    path.write_text(json.dumps(raw()) + "\n")
    opts = dict(
        archives=str(path), state_path=str(tmp_path / "state"), fallback_path=str(tmp_path / "failed")
    )
    f = Forwarder(**opts, from_start=True)
    monkeypatch.setattr(f, "_send", lambda batch: False)
    monkeypatch.setattr(f, "_save_failed", lambda batch: False)
    assert f.poll_once() == 0
    assert json.loads((tmp_path / "state").read_text())["offset"] == 0
    f._close()
    r = Forwarder(**opts)
    monkeypatch.setattr(r, "_send", lambda batch: True)
    assert r.poll_once() == 1 and r.poll_once() == 0
    r._close()


def test_large_batch_split_and_single_oversize_isolated(tmp_path, monkeypatch):
    path = tmp_path / "archives"
    events = [dict(raw(i), detail="a" * n) for i, n in enumerate([150000, 150000, 300000, 50])]
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    f = Forwarder(
        archives=str(path),
        state_path=str(tmp_path / "state"),
        fallback_path=str(tmp_path / "failed"),
        from_start=True,
    )
    batches = []
    monkeypatch.setattr(f, "_send", lambda b: batches.append(b) or True)
    assert f.poll_once() == 3
    assert all(len(json.dumps(batch).encode()) <= 262144 for batch in batches)
    assert json.loads((tmp_path / "failed.oversized").read_text())["id"] == "2"
    f._close()


def test_mixed_partial_retry_across_connections(store):
    second = Store(store.path)
    a, b = normalize(raw(1)), normalize(raw(2))
    assert store.enqueue(a, 1) == "accepted"
    assert store.enqueue(b, 1) == "full"
    _, attempt = second.claim()
    second.finish(a["event_id"], attempt, {"verdict": "investigate", "risk_score": 0.6})
    assert store.enqueue(a, 1) == "duplicate"
    assert store.enqueue(b, 1) == "accepted"
    assert second.claim()[0]["event_id"] == b["event_id"]
    second.close()


def test_v3_database_upgrades_without_losing_verdict(tmp_path):
    import sqlite3

    path = str(tmp_path / "v3.db")
    old = sqlite3.connect(path)
    old.executescript("""CREATE TABLE verdicts(event_id TEXT PRIMARY KEY, ts REAL, verdict TEXT, confidence REAL,
    reasoning TEXT, evidence TEXT, iterations INTEGER);
    INSERT INTO verdicts VALUES('abc', 10, 'benign', 0.1, 'sample','[]',2);""")
    old.close()
    current = Store(path)
    assert current.db.execute("SELECT verdict FROM verdicts WHERE event_id='abc'").fetchone() == ("benign",)
    assert current.enqueue(normalize(raw())) == "accepted"
    current.close()


def test_retry_no_id_gets_stable_id(tmp_path, monkeypatch):
    alert = raw()
    del alert["id"]
    path = tmp_path / "archives"
    path.write_text(json.dumps(alert) + "\n")
    f = Forwarder(
        archives=str(path),
        state_path=str(tmp_path / "state"),
        fallback_path=str(tmp_path / "failed"),
        from_start=True,
    )
    ids = []

    def sender(batch):
        ids.append(batch[0]["id"])
        return len(ids) == 2

    monkeypatch.setattr(f, "_send", sender)
    monkeypatch.setattr(f, "_save_failed", lambda batch: False)
    assert f.poll_once() == 0
    assert f.poll_once() == 1 and ids[0] == ids[1]
    f._close()
