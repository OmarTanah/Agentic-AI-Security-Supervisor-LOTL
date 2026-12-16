"""Backward-compatible import path: the store now lives in src.common so both layers can share it."""
from src.common.store import (  # noqa: F401
    DEDUP_WINDOW_S,
    DEFAULT_DB_PATH,
    SCHEMA,
    Store,
    close_all_stores,
    get_store,
    resolve_db_path,
)
