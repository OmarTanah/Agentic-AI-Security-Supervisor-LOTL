import time
import json

import requests

from src.common.store import Store
from src.layer2.tools import wazuh_logs


class _Response:
    def __init__(self, payload: dict, status: int = 200) -> None:
        self.payload, self.status = payload, status

    def raise_for_status(self) -> None:
        if self.status >= 400:
            raise requests.HTTPError(f"HTTP {self.status}")

    def json(self) -> dict:
        return self.payload


def _env(monkeypatch, **values) -> None:
    monkeypatch.delenv("ARIA_LOCAL_LOGS_ONLY", raising=False)
    monkeypatch.setattr(wazuh_logs, "load_dotenv", lambda: None)
    for name in ("WAZUH_INDEXER_URL", "WAZUH_INDEXER_USER", "WAZUH_INDEXER_PASSWORD", "WAZUH_CA_CERT"):
        monkeypatch.delenv(name, raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value)


def test_indexer_query_is_a_bool_query_with_auth_certificate_and_clipped_fields(monkeypatch) -> None:
    _env(monkeypatch, WAZUH_INDEXER_URL="https://indexer.test:9200", WAZUH_INDEXER_USER="admin",
         WAZUH_INDEXER_PASSWORD="secret", WAZUH_CA_CERT="/etc/ca.pem")
    seen = {}

    def fake_get(url, **kwargs):
        seen.update(url=url, **kwargs)
        hit = {"_source": {"@timestamp": "t", "agent": {"name": "web1"}, "data": {"command": "x" * 1000}}}
        return _Response({"hits": {"hits": [hit]}})

    monkeypatch.setattr(wazuh_logs.requests, "get", fake_get)

    result = wazuh_logs.query_wazuh_logs('find / -exec "quoted" OR *', host="web1")

    assert result["source"] == "indexer"
    assert seen["auth"] == ("admin", "secret") and seen["verify"] == "/etc/ca.pem"
    query = seen["json"]["query"]["bool"]
    assert {"term": {"agent.name": "web1"}} in query["filter"]
    assert {"range": {"@timestamp": {"gte": "now-24h"}}} in query["filter"]
    assert query["should"][0] == {"match_phrase": {"data.command": 'find / -exec "quoted" OR *'}}
    assert "query_string" not in json.dumps(seen["json"])  # the model text is never a query-string expression
    assert result["matches"][0]["data.command"].endswith("...[truncated]")
    assert len(result["matches"][0]["data.command"]) < 400


def test_no_credentials_means_no_auth_and_verification_stays_on(monkeypatch) -> None:
    _env(monkeypatch)
    seen = {}

    def fake_get(url, **kwargs):
        seen.update(kwargs)
        return _Response({"hits": {"hits": []}})

    monkeypatch.setattr(wazuh_logs.requests, "get", fake_get)

    assert wazuh_logs.query_wazuh_logs("find")["matches"] == []
    assert "auth" not in seen and seen["verify"] is True


def test_sqlite_fallback_is_marked_and_skips_the_current_event_and_other_hosts(tmp_path, monkeypatch) -> None:
    _env(monkeypatch)
    store = Store(str(tmp_path / "audit.db"))
    for event_id, host, command, ts in (("e1", "web1", "find / -name a", 1), ("e2", "web1", "find /tmp", 2),
                                        ("e3", "db1", "find /var", 3), ("e4", "web1", "ls", 4)):
        store.save_event({"event_id": event_id, "host": host, "user": "bob", "source": "sudo", "severity": "low",
                          "command_raw": command, "command_clean": command}, now=time.time() - 10 + ts)
    monkeypatch.setattr(wazuh_logs, "get_store", lambda: store)

    def down(*args, **kwargs):
        raise requests.ConnectionError("indexer is down")

    monkeypatch.setattr(wazuh_logs.requests, "get", down)

    result = wazuh_logs.query_wazuh_logs("find", exclude_event_id="e2", host="web1")

    assert result["source"] == "sqlite_fallback"
    assert [match["event_id"] for match in result["matches"]] == ["e1"]


def test_sqlite_fallback_treats_percent_and_underscore_literally(tmp_path, monkeypatch) -> None:
    store = Store(str(tmp_path / "audit.db"))
    store.save_event({"event_id": "e1", "host": "h", "user": "u", "source": "sudo", "severity": "low",
                      "command_raw": "ls", "command_clean": "ls"}, now=time.time() - 1)
    monkeypatch.setattr(wazuh_logs, "get_store", lambda: store)

    assert wazuh_logs._query_sqlite_logs("%")["matches"] == []
    assert wazuh_logs._query_sqlite_logs("l_")["matches"] == []
    assert len(wazuh_logs._query_sqlite_logs("ls")["matches"]) == 1


def test_an_indexer_http_error_also_falls_back(monkeypatch, tmp_path) -> None:
    _env(monkeypatch)
    store = Store(str(tmp_path / "audit.db"))
    monkeypatch.setattr(wazuh_logs, "get_store", lambda: store)
    monkeypatch.setattr(wazuh_logs.requests, "get", lambda url, **kwargs: _Response({}, status=401))

    assert wazuh_logs.query_wazuh_logs("find")["source"] == "sqlite_fallback"
