from src.layer1.store import Store
from src.layer1.webhook import create_app

TOKEN = "test-token"
HEADERS = {"X-ARIA-Token": TOKEN}


def _app(tmp_path, monkeypatch, dispatched):
    monkeypatch.setenv("ARIA_WEBHOOK_TOKEN", TOKEN)
    return create_app(Store(str(tmp_path / "audit.db")), dispatched.append)


def test_auditd_benign_command_is_ignored_before_dispatch(tmp_path, monkeypatch) -> None:
    dispatched = []
    app = _app(tmp_path, monkeypatch, dispatched)

    response = app.test_client().post(
        "/wazuh/event",
        json={"agent": {"name": "host"}, "data": {"audit": {"execve": {"a0": "ls"}}}},
        headers=HEADERS,
    )

    assert response.status_code == 200
    assert response.get_json() == {"status": "ignored", "reason": "not_a_gtfobin"}
    assert dispatched == []


def test_auditd_interesting_command_is_dispatched(tmp_path, monkeypatch) -> None:
    dispatched = []
    app = _app(tmp_path, monkeypatch, dispatched)

    response = app.test_client().post(
        "/wazuh/event",
        json={"agent": {"name": "host"}, "data": {"audit": {"execve": {"a0": "find"}}}},
        headers=HEADERS,
    )

    assert response.status_code == 202
    assert response.get_json()["status"] == "accepted"
    assert len(dispatched) == 1


def test_ignored_command_is_still_saved_as_history(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ARIA_WEBHOOK_TOKEN", TOKEN)
    store = Store(str(tmp_path / "audit.db"))
    app = create_app(store, [].append)

    app.test_client().post(
        "/wazuh/event",
        json={"agent": {"name": "host"}, "data": {"audit": {"execve": {"a0": "ls"}}}},
        headers=HEADERS,
    )

    assert store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
