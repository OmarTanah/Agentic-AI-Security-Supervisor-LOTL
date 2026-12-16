"""Process lineage for an event (Layer 2, read-only).

The lineage comes from the auditd SYSCALL records that Layer 1 attached to the event (pid, ppid and the
parent chain). Live inspection with psutil is only used when the event comes from the machine this code
runs on; asking the local machine about a process of another host would be meaningless. psutil works on
Windows and Linux and is optional: without it the audit data is used alone.
"""
import socket

MAX_DEPTH = 6
WEB_SERVER_PREFIXES = (
    "nginx", "apache", "httpd", "php-fpm", "php-cgi", "php", "lighttpd", "caddy",
    "gunicorn", "uwsgi", "tomcat", "w3wp",
)


def _name(item: dict) -> str:
    comm = item.get("comm")
    if comm:
        return str(comm).lower()
    exe = item.get("exe")
    return str(exe).replace("\\", "/").rsplit("/", 1)[-1].lower() if exe else ""


def is_web_server(name: str) -> bool:
    return bool(name) and name.startswith(WEB_SERVER_PREFIXES)


def _is_local(host: str | None) -> bool:
    if not host:
        return False
    host = host.strip().lower()
    local = socket.gethostname().strip().lower()
    return host == local or host == local.split(".")[0] or host.split(".")[0] == local.split(".")[0]


def _local_chain(pid: int, comm: str | None) -> list[dict] | None:
    """Parent chain read from the running system; None when the process is gone or psutil is missing."""
    try:
        import psutil
    except ImportError:
        return None
    try:
        process = psutil.Process(pid)
        if comm and process.name().lower() != comm.lower():
            return None  # the pid was reused by another program
        chain = []
        for parent in process.parents()[:MAX_DEPTH]:
            try:
                chain.append({"pid": parent.pid, "comm": parent.name(), "exe": parent.exe() or None})
            except (psutil.Error, OSError):
                chain.append({"pid": parent.pid, "comm": None, "exe": None})
        return chain
    except (psutil.Error, OSError, ValueError):
        return None


def get_process_tree(process: dict | None, host: str | None = None) -> dict:
    """Return the process lineage of an event: {source, pid, ppid, comm, exe, chain, web_server_parent}."""
    process = process if isinstance(process, dict) else {}
    chain = [dict(item) for item in (process.get("chain") or []) if isinstance(item, dict)][:MAX_DEPTH]
    pid, ppid = process.get("pid"), process.get("ppid")
    result = {
        "source": "audit" if (pid is not None or chain) else "none",
        "pid": pid,
        "ppid": ppid,
        "comm": process.get("comm"),
        "exe": process.get("exe"),
        "chain": chain,
        "web_server_parent": False,
    }
    if isinstance(pid, int) and _is_local(host):
        live = _local_chain(pid, process.get("comm"))
        if live:
            result["source"], result["chain"] = "local", live
    result["web_server_parent"] = any(is_web_server(_name(item)) for item in result["chain"])
    return result
