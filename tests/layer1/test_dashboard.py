import re

from src.dashboard import create_dashboard
from src.layer1.store import Store

TOKEN = "dash-token"


def _client(tmp_path, monkeypatch, seed=True):
    db = tmp_path / "audit.db"
    monkeypatch.setenv("ARIA_DB_PATH", str(db))
    monkeypatch.setenv("ARIA_DASHBOARD_TOKEN", TOKEN)
    monkeypatch.setattr("src.dashboard.load_dotenv", lambda: None)
    if seed:
        store = Store(str(db))
        event = {"event_id": "abc123", "host": "web1", "user": "www-data", "source": "auditd", "severity": "high",
                 "command_raw": "<script>alert(1)</script>", "command_clean": "<script>alert(1)</script>",
                 "binary": "script", "severity_reasons": ["network_shell_pattern"], "obfuscation_flags": [],
                 "provenance": {"injection_hints": []}}
        store.save_event(event)
        store.save_verdict("abc123", "malicious", 0.9, "Exact payload.", ["payload_exact", "baseline_anomaly"], 2)
    return create_dashboard().test_client()


def _login(client):
    page = client.get("/login").get_data(as_text=True)
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', page).group(1)
    return client.post("/login", data={"csrf": csrf, "token": TOKEN})


def test_dashboard_refuses_to_start_without_a_token(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("src.dashboard.load_dotenv", lambda: None)
    monkeypatch.delenv("ARIA_DASHBOARD_TOKEN", raising=False)
    try:
        create_dashboard()
    except RuntimeError as error:
        assert "ARIA_DASHBOARD_TOKEN" in str(error)
    else:
        raise AssertionError("must refuse to start")


def test_pages_require_login(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)

    for path in ("/", "/events", "/event/abc123"):
        response = client.get(path)
        assert response.status_code == 302 and "/login" in response.headers["Location"]


def test_wrong_token_and_missing_csrf_are_rejected(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    page = client.get("/login").get_data(as_text=True)
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', page).group(1)

    assert client.post("/login", data={"csrf": csrf, "token": "nope"}).status_code == 401
    assert client.post("/login", data={"csrf": "bad", "token": TOKEN}).status_code == 400
    assert client.get("/").status_code == 302


def test_login_rate_limit(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    page = client.get("/login").get_data(as_text=True)
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', page).group(1)

    codes = [client.post("/login", data={"csrf": csrf, "token": "nope"}).status_code for _ in range(7)]

    assert codes[:5] == [401] * 5 and codes[5:] == [429, 429]


def test_logged_in_user_sees_verdicts_events_and_detail(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    assert _login(client).status_code == 302

    index = client.get("/").get_data(as_text=True)
    assert "malicious" in index and "0.90" in index and "web1" in index
    assert "malicious" in client.get("/?verdict=malicious").get_data(as_text=True)
    assert "abc123" in client.get("/events").get_data(as_text=True)
    detail = client.get("/event/abc123").get_data(as_text=True)
    assert "payload_exact" in detail and "+0.25" in detail and "Exact payload." in detail


def test_commands_are_escaped_and_headers_are_strict(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    _login(client)

    response = client.get("/event/abc123")
    body = response.get_data(as_text=True)

    assert "<script>alert(1)</script>" not in body and "&lt;script&gt;" in body
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "<script" not in client.get("/").get_data(as_text=True).replace("&lt;script&gt;", "")


def test_bad_event_ids_and_unknown_events_give_404(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    _login(client)

    assert client.get("/event/..%2f..%2fetc").status_code == 404
    assert client.get("/event/ABC; DROP TABLE events").status_code == 404
    assert client.get("/event/ffff").status_code == 404


def test_empty_database_and_logout(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch, seed=False)
    _login(client)

    assert "Nothing to show yet" in client.get("/").get_data(as_text=True)
    page = client.get("/").get_data(as_text=True)
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', page).group(1)
    assert client.post("/logout", data={"csrf": "wrong"}).status_code == 400
    assert client.post("/logout", data={"csrf": csrf}).status_code == 302
    assert client.get("/").status_code == 302


def test_database_path_with_spaces_and_parentheses_works(tmp_path, monkeypatch) -> None:
    folder = tmp_path / "my project (2)" / "data"
    folder.mkdir(parents=True)
    db = folder / "audit.db"
    monkeypatch.setenv("ARIA_DB_PATH", str(db))
    monkeypatch.setenv("ARIA_DASHBOARD_TOKEN", TOKEN)
    monkeypatch.setattr("src.dashboard.load_dotenv", lambda: None)
    store = Store(str(db))
    store.save_verdict("abc123", "benign", 0.3, "fine", [], 1)
    client = create_dashboard().test_client()
    _login(client)

    assert "benign" in client.get("/").get_data(as_text=True)
