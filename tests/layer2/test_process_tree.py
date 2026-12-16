import sys
import types

from src.layer2.tools import process_tree
from src.layer2.tools.process_tree import get_process_tree


def test_no_process_data_gives_an_empty_result() -> None:
    result = get_process_tree(None, "web1")

    assert result["source"] == "none" and result["chain"] == [] and result["web_server_parent"] is False


def test_audit_chain_is_returned_and_a_web_server_ancestor_is_flagged() -> None:
    process = {"pid": 900, "ppid": 500, "comm": "sh", "exe": "/bin/sh",
               "chain": [{"pid": 500, "comm": "php-fpm8.2", "exe": "/usr/sbin/php-fpm8.2"},
                         {"pid": 1, "comm": "systemd", "exe": "/sbin/init"}]}

    result = get_process_tree(process, "some-other-host")

    assert result["source"] == "audit" and result["web_server_parent"] is True
    assert [item["comm"] for item in result["chain"]] == ["php-fpm8.2", "systemd"]


def test_an_ordinary_parent_is_not_flagged_and_the_exe_name_is_a_fallback() -> None:
    process = {"pid": 9, "ppid": 8, "chain": [{"pid": 8, "comm": None, "exe": "C:\\Program Files\\nginx\\nginx.exe"}]}

    assert get_process_tree(process, "h")["web_server_parent"] is True
    process["chain"] = [{"pid": 8, "comm": "bash", "exe": "/bin/bash"}]
    assert get_process_tree(process, "h")["web_server_parent"] is False


def test_the_chain_length_is_limited() -> None:
    process = {"pid": 1, "ppid": 2, "chain": [{"pid": n, "comm": "x"} for n in range(50)]}

    assert len(get_process_tree(process, "h")["chain"]) == process_tree.MAX_DEPTH


def _fake_psutil(parent_names, own_name="find"):
    class Parent:
        def __init__(self, pid, name):
            self.pid, self._name = pid, name

        def name(self):
            return self._name

        def exe(self):
            return "/usr/sbin/" + self._name

    class Process:
        def __init__(self, pid):
            self.pid = pid

        def name(self):
            return own_name

        def parents(self):
            return [Parent(100 + i, name) for i, name in enumerate(parent_names)]

    module = types.ModuleType("psutil")
    module.Error = Exception
    module.Process = Process
    return module


def test_the_local_system_is_only_asked_for_events_of_this_machine(monkeypatch) -> None:
    previous = sys.modules.get("psutil")
    sys.modules["psutil"] = _fake_psutil(["nginx"])
    try:
        process = {"pid": 900, "ppid": 500, "comm": "find", "chain": []}
        monkeypatch.setattr(process_tree, "_is_local", lambda host: host == "this-pc")

        remote = get_process_tree(process, "another-host")
        local = get_process_tree(process, "this-pc")
    finally:
        if previous is None:
            sys.modules.pop("psutil", None)
        else:
            sys.modules["psutil"] = previous

    assert remote["source"] == "audit" and remote["web_server_parent"] is False
    assert local["source"] == "local" and local["web_server_parent"] is True


def test_a_reused_pid_is_ignored_for_local_inspection(monkeypatch) -> None:
    previous = sys.modules.get("psutil")
    sys.modules["psutil"] = _fake_psutil(["nginx"], own_name="python")  # the pid now belongs to python, not find
    try:
        monkeypatch.setattr(process_tree, "_is_local", lambda host: True)
        result = get_process_tree({"pid": 900, "ppid": 500, "comm": "find", "chain": []}, "this-pc")
    finally:
        if previous is None:
            sys.modules.pop("psutil", None)
        else:
            sys.modules["psutil"] = previous

    assert result["source"] == "audit" and result["web_server_parent"] is False
