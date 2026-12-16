"""Process context (pid, ppid, parent chain) built from auditd records.

auditd writes one SYSCALL record (pid, ppid, exe, comm, uid, auid) and one EXECVE record (the arguments)
for every execution. Both share the serial number in `audit(<time>:<serial>)`, so the SYSCALL data is
remembered for a short time and attached to the matching EXECVE event. The parent chain is rebuilt from
other SYSCALL records seen for the same host. Everything here is plain Python (Windows and Linux).
"""
import re
import threading
import time
from collections import OrderedDict

_SERIAL = re.compile(r"audit\((?:\d+(?:\.\d+)?):(\d+)\)")
_FIELDS = ("pid", "ppid", "exe", "comm", "uid", "auid")
_KV = {name: re.compile(rf'(?<![\w.]){name}=(?:"([^"]*)"|(\S+))') for name in _FIELDS}
MAX_LOG_CHARS = 16384
MAX_CHAIN_DEPTH = 6


def _get(data, path, default=None):
    cur = data
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def audit_serial(alert: dict):
    """Serial number of the audit record this alert came from (None when unknown)."""
    value = _get(alert, "data.audit.id")
    if value not in (None, ""):
        return str(value)
    match = _SERIAL.search((alert.get("full_log") or "")[:MAX_LOG_CHARS])
    return match.group(1) if match else None


def _digits(value):
    return int(value) if value is not None and str(value).isdigit() else None


def parse_syscall(alert: dict):
    """Process fields of a SYSCALL record (or any record that carries pid and ppid), else None."""
    audit = _get(alert, "data.audit") or {}
    audit = audit if isinstance(audit, dict) else {}
    log = (alert.get("full_log") or "")[:MAX_LOG_CHARS]
    values = {}
    for name in _FIELDS:
        value = audit.get(name)
        if value in (None, "") and name == "comm":
            value = audit.get("command")  # Wazuh decodes comm= as "command"
        if value in (None, ""):
            match = _KV[name].search(log) if "type=SYSCALL" in log else None
            value = (match.group(1) or match.group(2)) if match else None
        values[name] = value
    pid, ppid = _digits(values["pid"]), _digits(values["ppid"])
    if pid is None or ppid is None:
        return None
    return {"serial": audit_serial(alert), "pid": pid, "ppid": ppid, "exe": values["exe"] or None,
            "comm": values["comm"] or None, "uid": values["uid"], "auid": values["auid"]}


class ProcessTracker:
    """Short-lived memory of SYSCALL records, shared by the webhook threads."""

    def __init__(self, ttl: float = 900.0, max_items: int = 5000):
        self.ttl, self.max_items = ttl, max_items
        self._lock = threading.Lock()
        self._by_serial: OrderedDict = OrderedDict()
        self._by_pid: OrderedDict = OrderedDict()

    def _trim(self, table: OrderedDict, now: float) -> None:
        while table and (len(table) > self.max_items or now - next(iter(table.values()))["seen"] > self.ttl):
            table.popitem(last=False)

    def observe(self, alert: dict, now: float | None = None):
        """Remember the process data carried by this alert (call it before normalize())."""
        info = parse_syscall(alert)
        if info is None:
            return None
        now = now if now is not None else time.time()
        host = _get(alert, "agent.name", "unknown-host")
        entry = {**info, "seen": now}
        with self._lock:
            if info["serial"]:
                self._by_serial[(host, info["serial"])] = entry
                self._by_serial.move_to_end((host, info["serial"]))
            self._by_pid[(host, info["pid"])] = entry
            self._by_pid.move_to_end((host, info["pid"]))
            self._trim(self._by_serial, now)
            self._trim(self._by_pid, now)
        return info

    def context_for(self, event: dict, now: float | None = None):
        """pid, ppid, exe, comm and the parent chain for a normalized event (None when nothing is known)."""
        now = now if now is not None else time.time()
        host, serial = event.get("host"), event.get("audit_serial")
        with self._lock:
            entry = self._by_serial.get((host, serial)) if serial else None
            if entry is None or now - entry["seen"] > self.ttl:
                return event.get("process")
            chain, seen, current = [], {entry["pid"]}, entry["ppid"]
            while current is not None and current not in seen and len(chain) < MAX_CHAIN_DEPTH:
                seen.add(current)
                parent = self._by_pid.get((host, current))
                if parent is None or now - parent["seen"] > self.ttl:
                    chain.append({"pid": current, "comm": None, "exe": None})
                    break
                chain.append({"pid": parent["pid"], "comm": parent["comm"], "exe": parent["exe"]})
                current = parent["ppid"]
            return {"pid": entry["pid"], "ppid": entry["ppid"], "exe": entry["exe"], "comm": entry["comm"],
                    "uid": entry["uid"], "auid": entry["auid"], "serial": serial, "chain": chain}
