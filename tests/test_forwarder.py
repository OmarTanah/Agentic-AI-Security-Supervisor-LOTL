import json
import os
import sys
import urllib.error

from src.wazuh_forwarder import Forwarder, decoder_blob, wanted


class _Response:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Sender:
    """Stand-in for urlopen: records the batches and fails on request."""

    def __init__(self, failures=()):
        self.failures = list(failures)
        self.batches = []

    def __call__(self, request, timeout=None):
        if self.failures:
            failure = self.failures.pop(0)
            if failure is not None:
                raise failure
        self.batches.append(json.loads(request.data.decode("utf-8")))
        assert request.headers["X-aria-token"] == "tok"
        return _Response()


def _line(command: str, decoder="auditd") -> str:
    return json.dumps({"decoder": {"name": decoder}, "data": {"command": command}}) + "\n"


def _forwarder(tmp_path, sender, **kwargs):
    archives = tmp_path / "archives.json"
    archives.touch()
    sleeps = []
    forwarder = Forwarder(archives=str(archives), hook="http://aria.test/wazuh/event", token="tok",
                          state_path=str(tmp_path / "state.json"), fallback_path=str(tmp_path / "failed.jsonl"),
                          sleep=sleeps.append, opener=sender, **kwargs)
    forwarder.sleeps = sleeps
    return forwarder, archives


def _append(path, *lines):
    with open(path, "ab") as handle:
        for line in lines:
            handle.write(line.encode("utf-8") if isinstance(line, str) else line)


def test_decoder_shapes_do_not_crash_the_filter() -> None:
    assert decoder_blob({"decoder": "just-a-string", "location": "x"}) == "x"
    assert decoder_blob({"decoder": {"name": "Auditd"}}) == "auditd"
    assert wanted({"decoder": {"name": "sudo"}}) and not wanted({"decoder": {"name": "sshd"}}) and not wanted("text")


def test_first_run_reads_only_new_events_unless_asked_to_start_at_the_beginning(tmp_path) -> None:
    sender = _Sender()
    forwarder, archives = _forwarder(tmp_path, sender)
    _append(archives, _line("old"))

    assert forwarder.poll_once() == 0
    _append(archives, _line("new"))
    assert forwarder.poll_once() == 1
    assert sender.batches[0][0]["data"]["command"] == "new"

    second = tmp_path / "second"
    second.mkdir()
    sender2 = _Sender()
    start_forwarder, archives2 = _forwarder(second, sender2, from_start=True)
    _append(archives2, _line("old"), _line("new"))
    assert start_forwarder.poll_once() == 2 and [e["data"]["command"] for e in sender2.batches[0]] == ["old", "new"]


def test_a_restart_resumes_from_the_saved_position_without_losing_or_repeating_events(tmp_path) -> None:
    sender = _Sender()
    forwarder, archives = _forwarder(tmp_path, sender, from_start=True)
    _append(archives, _line("one"), _line("two"))
    assert forwarder.poll_once() == 2
    forwarder._close()
    _append(archives, _line("three"))  # arrives while the forwarder is down

    restarted = _Sender()
    again, _ = _forwarder(tmp_path, restarted)
    assert again.poll_once() == 1 and restarted.batches[0][0]["data"]["command"] == "three"


def test_a_line_that_is_still_being_written_is_not_consumed(tmp_path) -> None:
    sender = _Sender()
    forwarder, archives = _forwarder(tmp_path, sender, from_start=True)
    full = _line("whole")
    _append(archives, full[:20])
    assert forwarder.poll_once() == 0
    _append(archives, full[20:])
    assert forwarder.poll_once() == 1 and sender.batches[0][0]["data"]["command"] == "whole"


def test_rotation_drains_the_old_file_then_reads_the_new_one_from_its_first_line(tmp_path) -> None:
    if sys.platform == "win32":  # Windows cannot rename a file that is open; Wazuh rotates logs on Linux only
        return
    sender = _Sender()
    forwarder, archives = _forwarder(tmp_path, sender, from_start=True)
    _append(archives, _line("a1"))
    assert forwarder.poll_once() == 1
    _append(archives, _line("a2"))                 # written just before the rotation
    os.replace(archives, tmp_path / "archives.json.1")
    _append(archives, _line("b1"), _line("b2"))    # the new file

    assert forwarder.poll_once() == 3
    sent = [event["data"]["command"] for batch in sender.batches for event in batch]
    assert sent == ["a1", "a2", "b1", "b2"]


def test_a_missing_file_is_not_a_crash(tmp_path) -> None:
    sender = _Sender()
    forwarder, archives = _forwarder(tmp_path, sender, from_start=True)
    os.remove(archives)

    assert forwarder.poll_once() == 0


def test_events_are_sent_in_batches_of_at_most_fifty(tmp_path) -> None:
    sender = _Sender()
    forwarder, archives = _forwarder(tmp_path, sender, from_start=True)
    _append(archives, *[_line(f"cmd{n}") for n in range(120)])

    assert forwarder.poll_once() == 120
    assert [len(batch) for batch in sender.batches] == [50, 50, 20]


def test_temporary_failures_are_retried_with_a_growing_delay(tmp_path) -> None:
    error = urllib.error.HTTPError("u", 503, "busy", {}, None)
    sender = _Sender(failures=[error, urllib.error.URLError("down"), None])
    forwarder, archives = _forwarder(tmp_path, sender, from_start=True)
    _append(archives, _line("x"))

    assert forwarder.poll_once() == 1
    assert forwarder.sleeps == [1.0, 2.0] and len(sender.batches) == 1
    assert not os.path.exists(tmp_path / "failed.jsonl")


def test_a_batch_that_never_gets_through_is_saved_and_re_sent_later(tmp_path) -> None:
    sender = _Sender(failures=[urllib.error.URLError("down")] * 5)
    forwarder, archives = _forwarder(tmp_path, sender, from_start=True)
    _append(archives, _line("x"), _line("y"))
    forwarder.poll_once()

    saved = [json.loads(line) for line in open(tmp_path / "failed.jsonl", encoding="utf-8")]
    assert [event["data"]["command"] for event in saved] == ["x", "y"]

    recovered = _Sender()
    later, _ = _forwarder(tmp_path, recovered)
    assert later.replay_failed() == 2
    assert not os.path.exists(tmp_path / "failed.jsonl") and len(recovered.batches[0]) == 2


def test_a_permanent_rejection_is_not_retried(tmp_path) -> None:
    sender = _Sender(failures=[urllib.error.HTTPError("u", 401, "no", {}, None)])
    forwarder, archives = _forwarder(tmp_path, sender, from_start=True)
    _append(archives, _line("x"))

    forwarder.poll_once()

    assert forwarder.sleeps == [] and os.path.exists(tmp_path / "failed.jsonl")
