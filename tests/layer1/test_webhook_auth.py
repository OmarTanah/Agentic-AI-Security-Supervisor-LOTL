from src.layer1.store import Store
from src.layer1.webhook import create_app

BODY = {"agent": {"name": "host"}, "data": {"audit": {"execve": {"a0": "find"}}}}


def test_missing_secret_refuses_to_start(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("src.layer1.webhook.load_dotenv", lambda: None)
    monkeypatch.delenv("ARIA_WEBHOOK_TOKEN", raising=False)
    try:
        create_app(Store(str(tmp_path / "audit.db")), [].append)
    except RuntimeError as error:
        assert "ARIA_WEBHOOK_TOKEN" in str(error)
    else:
        raise AssertionError("create_app must refuse an empty secret")


def test_wrong_or_missing_token_gets_401(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ARIA_WEBHOOK_TOKEN", "right")
    dispatched = []
    client = create_app(Store(str(tmp_path / "audit.db")), dispatched.append).test_client()

    assert client.post("/wazuh/event", json=BODY).status_code == 401
    assert client.post("/wazuh/event", json=BODY, headers={"X-ARIA-Token": "wrong"}).status_code == 401
    assert client.post("/wazuh/event", json=BODY, headers={"X-ARIA-Token": "r\u00e9ight"}).status_code == 401
    assert dispatched == []


def test_correct_token_is_accepted(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ARIA_WEBHOOK_TOKEN", "right")
    client = create_app(Store(str(tmp_path / "audit.db")), [].append).test_client()

    assert client.post("/wazuh/event", json=BODY, headers={"X-ARIA-Token": "right"}).status_code == 202


def test_ingestion_filter_keeps_sh_python_versions_ncat_and_high_severity(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ARIA_WEBHOOK_TOKEN", "right")
    dispatched = []
    client = create_app(Store(str(tmp_path / "audit.db")), dispatched.append).test_client()
    headers = {"X-ARIA-Token": "right"}

    for command in ("sh -i", "python3.11 -c 'print(1)'", "ncat -l 4444", "chmod 4755 /tmp/x"):
        body = {"agent": {"name": "host"}, "data": {"audit": {"execve": {"a0": command}}}}
        assert client.post("/wazuh/event", json=body, headers=headers).status_code == 202, command
    ignored = {"agent": {"name": "host"}, "data": {"audit": {"execve": {"a0": "ls -la"}}}}
    assert client.post("/wazuh/event", json=ignored, headers=headers).status_code == 200
    assert len(dispatched) == 4
