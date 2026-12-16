"""SQLite audit DB shared by Layer 1 (ingestion) and Layer 2 (tools) + 60-second de-duplication."""

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

DEDUP_WINDOW_S = 60
DEFAULT_DB_PATH = str(Path(__file__).resolve().parents[2] / "data" / "audit.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  event_id TEXT PRIMARY KEY, ts REAL, host TEXT, user TEXT, source TEXT,
  severity TEXT, command_raw TEXT, command_clean TEXT, payload TEXT);
CREATE INDEX IF NOT EXISTS idx_events_host_user ON events(host, user, ts);
CREATE TABLE IF NOT EXISTS dedup(key TEXT PRIMARY KEY, last_seen REAL, count INTEGER);
CREATE TABLE IF NOT EXISTS investigation_jobs(
  event_id TEXT PRIMARY KEY, status TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 0,
  due REAL NOT NULL, audit TEXT);
CREATE INDEX IF NOT EXISTS idx_jobs_due ON investigation_jobs(status,due);
CREATE TABLE IF NOT EXISTS verdicts(
  event_id TEXT PRIMARY KEY, ts REAL, verdict TEXT, confidence REAL,
  reasoning TEXT, evidence TEXT, iterations INTEGER);
"""


def resolve_db_path(path: str | None = None) -> str:
    """Path priority: explicit argument > ARIA_DB_PATH env var > <project>/data/audit.db."""
    return path or os.environ.get("ARIA_DB_PATH") or DEFAULT_DB_PATH


class Store:
    def __init__(self, path=None):
        path = resolve_db_path(path)
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)

        self.path = path
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=10)
        with self.lock:
            try:
                self.db.execute("PRAGMA journal_mode=WAL")  # readers (dashboard) never block the writer
            except sqlite3.DatabaseError:
                pass  # e.g. a file system without WAL support: the default journal still works
            self.db.execute("PRAGMA busy_timeout=5000")
            self.db.executescript(SCHEMA)

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def is_duplicate(self, key: str, now: float | None = None) -> bool:
        """True if key was seen < 60s ago. Updates the counter either way."""
        now = now if now is not None else time.time()
        with self.lock:
            row = self.db.execute("SELECT last_seen, count FROM dedup WHERE key=?", (key,)).fetchone()
            dup = bool(row and now - row[0] < DEDUP_WINDOW_S)
            if row:
                self.db.execute(
                    "UPDATE dedup SET last_seen=?, count=? WHERE key=?",
                    (now if not dup else row[0], row[1] + 1, key),
                )
            else:
                self.db.execute("INSERT INTO dedup VALUES(?,?,1)", (key, now))
            self.db.commit()
        return dup

    def forget_duplicate(self, key: str) -> None:
        """Undo is_duplicate() for a key (used when an event could not be handed to the agent)."""
        with self.lock:
            self.db.execute("DELETE FROM dedup WHERE key=?", (key,))
            self.db.commit()

    def save_event(self, ev: dict, now: float | None = None):
        with self.lock:
            self.db.execute(
                "INSERT OR REPLACE INTO events VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    ev["event_id"],
                    now or time.time(),
                    ev["host"],
                    ev["user"],
                    ev["source"],
                    ev["severity"],
                    ev["command_raw"],
                    ev["command_clean"],
                    json.dumps(ev),
                ),
            )
            self.db.commit()

    def save_verdict(
        self,
        event_id: str,
        verdict: str,
        confidence: float | None,
        reasoning: str | None,
        evidence=None,
        iterations: int | None = None,
        now: float | None = None,
    ):
        """Persist the Layer 2 verdict for an event (one row per event, latest wins)."""
        with self.lock:
            self.db.execute(
                "INSERT OR REPLACE INTO verdicts VALUES(?,?,?,?,?,?,?)",
                (
                    event_id,
                    now or time.time(),
                    verdict,
                    confidence,
                    reasoning,
                    json.dumps(list(evidence or [])),
                    iterations,
                ),
            )
            self.db.commit()

    def query_recent_events(self, host: str, user: str | None = None, limit: int = 20):
        q, args = "SELECT payload FROM events WHERE host=?", [host]
        if user:
            q += " AND user=?"
            args.append(user)
        q += " ORDER BY ts DESC LIMIT ?"
        args.append(limit)
        with self.lock:
            return [json.loads(r[0]) for r in self.db.execute(q, args)]

    def enqueue(self, ev: dict, limit: int = 100, now: float | None = None) -> str:
        """Reserve the dedup key, persist the event and enqueue exactly one job atomically."""
        now = time.time() if now is None else now
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.db.execute(
                "SELECT 1 FROM investigation_jobs WHERE event_id=?", (ev["event_id"],)
            ).fetchone():
                return "duplicate"
            row = self.db.execute("SELECT last_seen FROM dedup WHERE key=?", (ev["dedup_key"],)).fetchone()
            if row and now - row[0] < DEDUP_WINDOW_S:
                self.db.execute("UPDATE dedup SET count=count+1 WHERE key=?", (ev["dedup_key"],))
                return "duplicate"
            if (
                self.db.execute(
                    "SELECT count(*) FROM investigation_jobs WHERE status IN ('pending','retry','processing')"
                ).fetchone()[0]
                >= limit
            ):
                return "full"
            self.db.execute("INSERT OR REPLACE INTO dedup VALUES(?,?,1)", (ev["dedup_key"], now))
            self.db.execute(
                "INSERT OR REPLACE INTO events VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    ev["event_id"],
                    now,
                    ev["host"],
                    ev["user"],
                    ev["source"],
                    ev["severity"],
                    ev["command_raw"],
                    ev["command_clean"],
                    json.dumps(ev),
                ),
            )
            self.db.execute(
                "INSERT INTO investigation_jobs(event_id,status,due) VALUES(?,'pending',?)",
                (ev["event_id"], now),
            )
            return "accepted"

    def claim(self, now: float | None = None, lease: float = 240) -> tuple[dict, int] | None:
        """Reclaim abandoned work after the lease. Attempt number fences late writers."""
        now = time.time() if now is None else now
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                """SELECT j.event_id,e.payload,j.attempt FROM investigation_jobs j
                JOIN events e ON e.event_id=j.event_id
                WHERE j.status IN ('pending','retry','processing') AND j.due<=?
                ORDER BY j.due,j.rowid LIMIT 1""",
                (now,),
            ).fetchone()
            if not row:
                return None
            self.db.execute(
                "UPDATE investigation_jobs SET status='processing',attempt=attempt+1,due=? WHERE event_id=?",
                (now + lease, row[0]),
            )
            return json.loads(row[1]), row[2] + 1

    def finish(self, event_id: str, attempt: int, result: dict, now: float | None = None) -> bool:
        """Commit a final verdict and its audit together. Return True only for a new terminal record."""
        now = time.time() if now is None else now
        error = result["verdict"] == "error"
        status = ("retry" if attempt < 3 else "failed") if error else "completed"
        due = now + (5 * attempt if status == "retry" else 0)
        with self.lock, self.db:
            cursor = self.db.execute(
                """UPDATE investigation_jobs SET status=?,due=?,audit=?
                WHERE event_id=? AND status='processing' AND attempt=?""",
                (status, due, json.dumps(result), event_id, attempt),
            )
            if not cursor.rowcount or status == "retry":
                return False
            self.db.execute(
                "INSERT OR REPLACE INTO verdicts VALUES(?,?,?,?,?,?,?)",
                (
                    event_id,
                    now,
                    result["verdict"],
                    None if error else result.get("risk_score"),
                    result.get("reasoning"),
                    json.dumps(result.get("evidence", [])),
                    result.get("iterations"),
                ),
            )
            return True

    def prune(self, days: int = 30, now: float | None = None) -> None:
        """Keep unfinished work and its context; remove expired completed records together."""
        cutoff = (now if now is not None else time.time()) - days * 86400
        with self.lock, self.db:
            self.db.execute(
                """DELETE FROM events WHERE ts<? AND event_id NOT IN
                (SELECT event_id FROM investigation_jobs WHERE status IN ('pending','processing','retry') OR due>=?)""",
                (cutoff, cutoff),
            )
            self.db.execute(
                "DELETE FROM investigation_jobs WHERE event_id NOT IN (SELECT event_id FROM events)"
            )
            self.db.execute(
                "DELETE FROM verdicts WHERE event_id NOT IN (SELECT event_id FROM events) AND ts<?", (cutoff,)
            )
            self.db.execute("DELETE FROM dedup WHERE last_seen<?", (cutoff,))


_STORES: dict[str, Store] = {}
_STORES_LOCK = threading.Lock()


def get_store() -> Store:
    """One shared Store per database path (the path is read from the environment on every call)."""
    path = os.path.abspath(resolve_db_path())
    with _STORES_LOCK:
        if path not in _STORES:
            _STORES[path] = Store(path)
        return _STORES[path]


def close_all_stores() -> None:
    """Close every cached connection (needed on Windows before a temporary directory is deleted)."""
    with _STORES_LOCK:
        for store in _STORES.values():
            try:
                store.close()
            except sqlite3.Error:
                pass
        _STORES.clear()
