import time

from src.layer1.normalizer import MAX_COMMAND_CHARS, normalize


def _event(command: str, **data):
    return normalize({"agent": {"name": "h"}, "data": {"srcuser": "bob", "command": command, **data}})


def test_a_huge_command_is_cut_marked_and_analysed_quickly() -> None:
    started = time.perf_counter()

    event = _event("sudo find " * 20000)  # about 200000 characters; used to take 18 seconds

    assert time.perf_counter() - started < 2
    assert event["truncated"] is True and len(event["command_raw"]) == MAX_COMMAND_CHARS


def test_adversarial_repetitions_stay_fast() -> None:
    for command in ("sudo " * 900, "nc " * 1300, "python3 -c " * 400):
        started = time.perf_counter()
        _event(command)
        assert time.perf_counter() - started < 2, command[:12]


def test_short_commands_are_not_marked_truncated() -> None:
    assert _event("ls -la")["truncated"] is False


def test_event_ids_do_not_collide_when_the_alert_has_no_id_or_timestamp() -> None:
    first, second = _event("ls"), _event("ls")

    assert first["event_id"] != second["event_id"]
    assert _event("ls", )["event_id"] != normalize({"id": "A", "agent": {"name": "h"},
                                                     "data": {"srcuser": "bob", "command": "ls"}})["event_id"]


def test_the_same_alert_id_gives_the_same_event_id() -> None:
    alert = {"id": "A1", "agent": {"name": "h"}, "data": {"srcuser": "bob", "command": "ls"}}

    assert normalize(dict(alert))["event_id"] == normalize(dict(alert))["event_id"]


def test_unset_audit_ids_are_skipped_and_numeric_root_gets_the_root_bump() -> None:
    alert = {"agent": {"name": "h"}, "data": {"audit": {"auid": "4294967295", "uid": "0", "execve": {"a0": "ls"}}}}

    event = normalize(alert)

    assert event["user"] == "0" and event["user_id"] == "0"
    assert event["severity"] == "medium"  # root context raises a low severity one step


def test_a_named_user_keeps_the_numeric_id_in_a_separate_field() -> None:
    alert = {"agent": {"name": "h"}, "data": {"srcuser": "bob", "audit": {"auid": "1000", "execve": {"a0": "ls"}}}}

    event = normalize(alert)

    assert event["user"] == "bob" and event["user_id"] == "1000"


def test_all_ids_unset_gives_unknown() -> None:
    alert = {"agent": {"name": "h"}, "data": {"audit": {"auid": "4294967295", "execve": {"a0": "ls"}}}}

    event = normalize(alert)

    assert event["user"] == "unknown" and event["user_id"] is None
