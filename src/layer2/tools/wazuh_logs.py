"""Read-only Wazuh event history queries for Layer 2 investigations."""

import json
import logging
import os

import time
import requests
from dotenv import load_dotenv

from src.common.store import get_store

log = logging.getLogger("lotl_aria.wazuh_logs")

MAX_FIELD_CHARS = 300
MAX_MATCHES = 5
_SOURCE_FIELDS = [
    "id",
    "@timestamp",
    "agent.name",
    "data.srcuser",
    "data.command",
    "full_log",
    "rule.id",
    "rule.description",
]


def _clip(value) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
    return text if len(text) <= MAX_FIELD_CHARS else text[:MAX_FIELD_CHARS] + "...[truncated]"


def _pick(source: dict, path: str):
    """Read a dotted path from an Indexer hit (flattened keys and nested objects are both handled)."""
    if path in source:
        return source[path]
    current = source
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _indexer_settings() -> dict:
    load_dotenv()
    settings = {
        "url": os.getenv("WAZUH_INDEXER_URL", "https://127.0.0.1:9200").rstrip("/"),
        "verify": os.getenv("WAZUH_CA_CERT")
        or True,  # path of the Indexer CA certificate, else the system store
    }
    user, password = os.getenv("WAZUH_INDEXER_USER"), os.getenv("WAZUH_INDEXER_PASSWORD")
    settings["auth"] = (user, password) if user and password else None
    return settings


def _build_query(query: str, host: str | None) -> dict:
    """A bool query built in code: the model-supplied text is only ever a phrase to match."""
    filters: list[dict] = [{"range": {"@timestamp": {"gte": "now-24h"}}}]
    if host:
        filters.append({"term": {"agent.name": host}})
    return {
        "size": MAX_MATCHES,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": _SOURCE_FIELDS,
        "query": {
            "bool": {
                "filter": filters,
                "should": [{"match_phrase": {"data.command": query}}, {"match_phrase": {"full_log": query}}],
                "minimum_should_match": 1,
            }
        },
    }


def query_wazuh_logs(
    query: str, exclude_event_id: str | None = None, host: str | None = None, source_id: str | None = None
) -> dict[str, object]:
    """Return the five newest Wazuh logs of the last 24 hours that contain ``query``.

    The local SQLite audit history is used (and the result says so) when the Indexer is unavailable.
    """
    query = str(query or "")[:500]
    if os.getenv("ARIA_LOCAL_LOGS_ONLY") == "1":
        return {**_query_sqlite_logs(query, exclude_event_id, host), "source": "sqlite_fallback"}
    settings = _indexer_settings()
    try:
        kwargs = {"json": _build_query(query, host), "verify": settings["verify"], "timeout": 5}
        if settings["auth"]:
            kwargs["auth"] = settings["auth"]
        response = requests.get(f"{settings['url']}/wazuh-alerts-*,wazuh-archives-*/_search", **kwargs)
        response.raise_for_status()
        hits = response.json().get("hits", {}).get("hits", [])
        if source_id is not None:
            hits = [hit for hit in hits if str(hit.get("_source", hit).get("id", "")) != str(source_id)]
        matches = [
            {
                field: _clip(value)
                for field in _SOURCE_FIELDS
                if (value := _pick(hit.get("_source", hit), field)) is not None
            }
            for hit in hits[:MAX_MATCHES]
        ]
        return {"source": "indexer", "query": query, "matches": matches}
    except (requests.RequestException, ValueError, AttributeError, TypeError) as error:
        log.warning("Wazuh Indexer unavailable (%s); using the local SQLite history", type(error).__name__)
        result = _query_sqlite_logs(query, exclude_event_id, host)
        result["source"] = "sqlite_fallback"
        return result


def _query_sqlite_logs(
    query: str, exclude_event_id: str | None = None, host: str | None = None
) -> dict[str, object]:
    """Return the five newest local audit events whose command contains ``query``."""
    store = get_store()
    escaped_query = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    sql = "SELECT payload FROM events WHERE ts >= ? AND command_clean LIKE ? ESCAPE '\\'"
    params: list = [time.time() - 86400, f"%{escaped_query}%"]
    if exclude_event_id is not None:
        sql += " AND event_id != ?"
        params.append(exclude_event_id)
        # A queued investigation must never use later ingest as its own past.
        sql += " AND ts < COALESCE((SELECT ts FROM events WHERE event_id=?), ?)"
        params.extend([exclude_event_id, time.time()])
    if host is not None:
        sql += " AND host = ?"
        params.append(host)
    sql += " ORDER BY ts DESC LIMIT ?"
    params.append(MAX_MATCHES)
    with store.lock:
        rows = store.db.execute(sql, params).fetchall()
    keep = ("event_id", "timestamp", "host", "user", "severity", "command_clean")
    matches = []
    for row in rows:
        try:
            payload = json.loads(row[0])
        except ValueError:
            continue
        matches.append({key: _clip(payload[key]) for key in keep if key in payload})
    return {"query": query, "matches": matches}
