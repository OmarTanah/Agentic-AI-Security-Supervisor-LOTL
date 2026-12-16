from src.layer1.store import Store


def test_db_path_comes_from_env_and_directory_is_created(tmp_path, monkeypatch) -> None:
    target = tmp_path / "nested" / "dir" / "audit.db"
    monkeypatch.setenv("ARIA_DB_PATH", str(target))

    Store()

    assert target.exists()


def test_bare_filename_path_does_not_crash(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    Store("audit.db")

    assert (tmp_path / "audit.db").exists()


def test_save_verdict_and_prune(tmp_path) -> None:
    store = Store(str(tmp_path / "audit.db"))
    store.save_verdict("e1", "malicious", 0.9, "why", ["payload_exact"], 2)
    row = store.db.execute("SELECT verdict, confidence, evidence, iterations FROM verdicts").fetchone()
    assert row == ("malicious", 0.9, '["payload_exact"]', 2)

    event = {"event_id": "old", "host": "h", "user": "u", "source": "sudo", "severity": "low",
             "command_raw": "ls", "command_clean": "ls"}
    store.save_event(event, now=1.0)
    store.prune(days=30)
    assert store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


def test_get_store_returns_one_store_per_path_and_reads_the_env_each_time(tmp_path, monkeypatch) -> None:
    from src.common.store import close_all_stores, get_store

    monkeypatch.setenv("ARIA_DB_PATH", str(tmp_path / "a.db"))
    first = get_store()
    assert get_store() is first
    monkeypatch.setenv("ARIA_DB_PATH", str(tmp_path / "b.db"))
    assert get_store() is not first
    close_all_stores()


def test_forget_duplicate_and_wal(tmp_path) -> None:
    store = Store(str(tmp_path / "audit.db"))
    assert store.is_duplicate("k", now=100) is False
    assert store.is_duplicate("k", now=101) is True
    store.forget_duplicate("k")
    assert store.is_duplicate("k", now=102) is False
    assert store.db.execute("PRAGMA journal_mode").fetchone()[0].lower() in ("wal", "delete")
    store.close()


def test_old_import_path_still_works() -> None:
    from src.layer1.store import Store as OldStore

    assert OldStore is Store
