from src.layer1.normalizer import normalize
from src.layer1.process_context import ProcessTracker, audit_serial, parse_syscall

SYSCALL_LOG = ('type=SYSCALL msg=audit(1700000000.100:777): arch=c000003e syscall=59 success=yes exit=0 '
               'ppid=500 pid=900 auid=33 uid=33 gid=33 comm="find" exe="/usr/bin/find" key="exec"')


def _syscall(host="web1", serial="777", pid=900, ppid=500, comm="find", exe="/usr/bin/find"):
    log = f'type=SYSCALL msg=audit(1700000000.100:{serial}): ppid={ppid} pid={pid} auid=33 uid=33 comm="{comm}" exe="{exe}"'
    return {"agent": {"name": host}, "full_log": log}


def _execve(host="web1", serial="777"):
    return {"agent": {"name": host}, "data": {"audit": {"id": serial, "execve": {"a0": "find", "a1": "/"}}}}


def test_syscall_fields_are_read_from_the_raw_log_line() -> None:
    info = parse_syscall({"full_log": SYSCALL_LOG})

    assert info == {"serial": "777", "pid": 900, "ppid": 500, "exe": "/usr/bin/find", "comm": "find",
                    "uid": "33", "auid": "33"}


def test_syscall_fields_are_read_from_the_decoded_audit_object() -> None:
    alert = {"data": {"audit": {"id": "5", "pid": "10", "ppid": "1", "command": "bash", "exe": "/bin/bash"}}}

    info = parse_syscall(alert)

    assert info["pid"] == 10 and info["ppid"] == 1 and info["comm"] == "bash" and info["serial"] == "5"


def test_records_without_pid_and_ppid_are_not_process_records() -> None:
    assert parse_syscall({"full_log": "type=EXECVE msg=audit(1.0:9): argc=1 a0=ls"}) is None
    assert parse_syscall({"data": {"command": "ls"}}) is None
    assert audit_serial({"full_log": "type=EXECVE msg=audit(1700000000.100:9): argc=1"}) == "9"


def test_execve_event_gets_pid_ppid_and_the_parent_chain() -> None:
    tracker = ProcessTracker()
    tracker.observe(_syscall(serial="1", pid=500, ppid=1, comm="nginx", exe="/usr/sbin/nginx"), now=100)
    tracker.observe(_syscall(serial="777", pid=900, ppid=500), now=101)
    event = normalize(_execve())

    context = tracker.context_for(event, now=102)

    assert context["pid"] == 900 and context["ppid"] == 500 and context["comm"] == "find"
    assert context["chain"][0] == {"pid": 500, "comm": "nginx", "exe": "/usr/sbin/nginx"}
    assert context["chain"][1] == {"pid": 1, "comm": None, "exe": None}  # unknown parent ends the chain


def test_records_of_other_hosts_and_expired_records_are_not_used() -> None:
    tracker = ProcessTracker(ttl=10)
    tracker.observe(_syscall(host="web1"), now=100)
    event = normalize(_execve(host="db1"))
    assert tracker.context_for(event, now=101) is None
    event = normalize(_execve(host="web1"))
    assert tracker.context_for(event, now=200) is None


def test_a_parent_loop_cannot_hang_the_chain() -> None:
    tracker = ProcessTracker()
    tracker.observe(_syscall(serial="1", pid=2, ppid=3), now=1)
    tracker.observe(_syscall(serial="2", pid=3, ppid=2), now=1)
    tracker.observe(_syscall(serial="777", pid=900, ppid=2), now=1)

    chain = tracker.context_for(normalize(_execve()), now=2)["chain"]

    assert len(chain) <= 6 and [item["pid"] for item in chain] == [2, 3]


def test_the_cache_is_bounded() -> None:
    tracker = ProcessTracker(max_items=10)
    for number in range(50):
        tracker.observe(_syscall(serial=str(number), pid=1000 + number), now=1)

    assert len(tracker._by_serial) <= 10 and len(tracker._by_pid) <= 10
