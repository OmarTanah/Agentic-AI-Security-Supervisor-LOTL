"""User command baseline queries for Layer 2 investigations."""

import time

from src.layer1.normalizer import extract_binary
from src.common.store import get_store

WINDOW_DAYS = 30
ROUTINE_MIN_DAYS = 3


def get_user_baseline(
    username: str,
    binary: str,
    exclude_event_id: str | None = None,
    host: str | None = None,
    command: str | None = None,
) -> dict:
    """Count a user's recent executions of ``binary`` (the current event is excluded).

    When ``command`` is given the result also tells whether that exact command was
    run on at least ROUTINE_MIN_DAYS different days (``is_routine``).
    """
    store = get_store()
    cutoff = time.time() - (WINDOW_DAYS * 24 * 60 * 60)
    query = "SELECT command_clean, ts FROM events WHERE user=? AND ts>=?"
    params: list = [username, cutoff]
    if exclude_event_id is not None:
        query += " AND event_id != ?"
        params.append(exclude_event_id)
        # A queued investigation must never use later ingest as its own past.
        query += " AND ts < COALESCE((SELECT ts FROM events WHERE event_id=?), ?)"
        params.extend([exclude_event_id, time.time()])
    if host is not None:
        query += " AND host=?"
        params.append(host)
    query += " ORDER BY ts DESC"
    with store.lock:
        rows = store.db.execute(query, params).fetchall()

    commands = [str(row[0] or "") for row in rows]
    wanted = extract_binary(binary)
    binary_executions = sum(extract_binary(item) == wanted for item in commands)
    result = {
        "username": username,
        "total_commands": len(commands),
        "binary_executions": binary_executions,
        "is_anomaly": binary_executions == 0,
    }
    if command is not None:
        same_days = {int(row[1] // 86400) for row in rows if str(row[0] or "") == command}
        result["same_command_days"] = len(same_days)
        result["is_routine"] = len(same_days) >= ROUTINE_MIN_DAYS
    return result
