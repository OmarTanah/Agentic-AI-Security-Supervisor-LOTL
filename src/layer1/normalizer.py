"""Event normalization (Layer 1).

Converts a decoded Wazuh EVENT (JSON, not an alert) into the canonical event consumed by the ReAct
agent. Key design points:
  * the command text is ALWAYS labelled `untrusted` (attacker-controlled input),
    which downstream prompts must wrap in delimiters (anti prompt-injection);
  * severity is computed deterministically from Wazuh level + heuristics, never
    by the LLM;
  * a stable event key is produced for de-duplication.
"""
import hashlib
import re
import time
from datetime import datetime, timezone
from pathlib import PurePosixPath

from .deobfuscator import deobfuscate
from .process_context import audit_serial, parse_syscall

MAX_COMMAND_CHARS = 4096     # longer commands are cut (and marked "truncated") before any regex runs
MAX_FULL_LOG_CHARS = 16384

SHELL_NET_PATTERNS = [
    r"/dev/(tcp|udp)/", r"\bnc(at)?\b.{0,200}\s-e\b", r"\bsocat\b.{0,200}exec", r"\bmkfifo\b",
    r"\bbash\s+-i\b", r"\b(curl|wget)\b.{0,200}\|\s*(ba|z|da)?sh\b",
    r"\bpython[23]?\s+-c\b.{0,200}socket", r"\bperl\s+-e\b.{0,200}socket",
]
PRIV_ESC_PATTERNS = [
    r"\bsudo\b.{0,200}\b(find|vim?|awk|nano|less|more|tar|env|nmap|perl|python[23]?)\b.{0,200}(-exec|:!|system|/bin/(ba)?sh|--checkpoint-action)",
    r"\bchmod\s+[2-7][0-7]{3}\b", r"\bchmod\s+[ugoa]*[+=][rwxX]*s",
]
INJECTION_HINTS = [
    r"ignore (all )?(previous|prior) instructions", r"you are now", r"system prompt",
    r"classify (this|it) as benign", r"\bdisable_user\b", r"\bblock_ip\b", r"\bisolate_host\b",
]
_SEV_ORDER = ["low", "medium", "high", "critical"]


def _get(d, path, default=None):
    cur = d
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


_SUDO_LOG = re.compile(r"sudo:\s+(?P<user>\S+)\s*:.*?(?:PWD=(?P<pwd>\S+)\s*;\s*)?USER=(?P<dst>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$")
_AUDIT_ARG = re.compile(r'\ba(\d+)=(?:"([^"]*)"|([0-9A-Fa-f]+))')


def _parse_full_log(event: dict):
    """Fallback when Wazuh decoders did not populate `data` (raw event / archives)."""
    log = (event.get("full_log") or "")[:MAX_FULL_LOG_CHARS]
    m = _SUDO_LOG.search(log)
    if m:
        event.setdefault("data", {}).update({"srcuser": m["user"], "dstuser": m["dst"],
                                             "pwd": m["pwd"], "command": m["cmd"].strip()})
        return
    if "type=EXECVE" in log:
        args = {}
        for idx, quoted, hexval in _AUDIT_ARG.findall(log):
            if quoted:
                args[f"a{idx}"] = quoted
            else:  # auditd hex-encodes args containing special chars
                try:
                    args[f"a{idx}"] = bytes.fromhex(hexval).decode("utf-8", "replace")
                except ValueError:
                    args[f"a{idx}"] = hexval
        if args:
            event.setdefault("data", {}).setdefault("audit", {})["execve"] = args


def _extract_command(alert: dict):
    """Return (command, source). Handles sudo and auditd EXECVE shapes."""
    if not (alert.get("data") or {}).get("command") and not _get(alert, "data.audit.execve"):
        _parse_full_log(alert)
    data = alert.get("data", {}) or {}
    if data.get("command"):                       # sudo decoder
        return data["command"], "sudo"
    execve = _get(data, "audit.execve")
    if isinstance(execve, dict):                  # auditd: a0, a1, a2 ...
        args = [v for k, v in sorted(execve.items(),
                key=lambda kv: int(kv[0][1:]) if kv[0][1:].isdigit() else 0) if k != "argc"]
        if args:
            return " ".join(args), "auditd"
    if _get(data, "audit.command"):
        return data["audit"]["command"], "auditd"
    if _get(data, "win.eventdata.commandLine"):   # Sysmon (kept for Windows endpoint)
        return data["win"]["eventdata"]["commandLine"], "sysmon"
    return None, "unknown"


_SUDO_OPTS_WITH_ARG = {
    "-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-r", "-t", "-U",
    "--user", "--group", "--host", "--prompt", "--chdir", "--chroot", "--role", "--type",
    "--close-from", "--command-timeout", "--other-user",
}
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def extract_binary(command: str) -> str:
    """Return the executable name of a command (sudo, its options and VAR=val prefixes are skipped)."""
    tokens = (command or "").split()
    i, n = 0, len(tokens)
    while i < n:
        token = tokens[i]
        if PurePosixPath(token).name == "sudo":
            i += 1
            while i < n and tokens[i].startswith("-"):
                option = tokens[i]
                i += 1
                if option == "--":
                    break
                if option in _SUDO_OPTS_WITH_ARG and i < n:
                    i += 1
            continue
        if _ENV_ASSIGN.match(token):
            i += 1
            continue
        return PurePosixPath(token.strip("'\"")).name
    return ""


def _bump(sev: str, steps: int = 1) -> str:
    return _SEV_ORDER[min(_SEV_ORDER.index(sev) + steps, len(_SEV_ORDER) - 1)]


_UNSET_IDS = ("4294967295", "-1", "unset")


def _usable_id(value):
    """auditd uses 4294967295 (or -1) for "no login user"; treat it as missing."""
    return None if value in (None, "") or str(value) in _UNSET_IDS else str(value)


def extract_user(alert: dict):
    """Return (user, user_id): the name when known, else the numeric auid, else the numeric uid."""
    auid = _usable_id(_get(alert, "data.audit.auid"))
    uid = _usable_id(_get(alert, "data.audit.uid"))
    user_id = auid or uid
    user = _get(alert, "data.srcuser") or auid or uid or "unknown"
    return str(user), user_id


def compute_severity(command: str, flags: list, user: str, source: str = ""):
    # Wazuh's sudo decoder strips the leading "sudo"; restore it for pattern matching.
    if source == "sudo" and not command.startswith("sudo "):
        command = "sudo " + command
    reasons = []
    sev = "low"  # raw events carry no Wazuh rule level; severity is purely heuristic
    if any(re.search(p, command, re.I) for p in SHELL_NET_PATTERNS):
        sev = _bump(sev); reasons.append("network_shell_pattern")
    if any(re.search(p, command, re.I) for p in PRIV_ESC_PATTERNS):
        sev = _bump(sev); reasons.append("priv_esc_pattern")
    if flags:
        sev = _bump(sev); reasons.append("obfuscation:" + ",".join(flags))
    if user in ("root", "0") and sev == "low":
        sev = "medium"; reasons.append("root_context")
    return sev, reasons


def event_key(host: str, user: str, clean_cmd: str) -> str:
    return hashlib.sha256(f"{host}|{user}|{clean_cmd}".encode()).hexdigest()


def normalize(alert: dict):
    """Wazuh alert -> canonical event dict, or None if no command is present."""
    command, source = _extract_command(alert)
    if not command:
        return None
    command = str(command)
    truncated = len(command) > MAX_COMMAND_CHARS
    command = command[:MAX_COMMAND_CHARS]
    clean, flags, passes = deobfuscate(command)
    host = _get(alert, "agent.name", "unknown-host")
    user, user_id = extract_user(alert)
    severity, reasons = compute_severity(clean, flags, user, source)
    inj = [p for p in INJECTION_HINTS if re.search(p, command, re.I) or re.search(p, clean, re.I)]
    key = event_key(host, user, clean)
    return {
        "event_id": hashlib.sha256((key + str(alert.get("id") or alert.get("timestamp") or time.time_ns())).encode()).hexdigest()[:16],
        "source_id": alert.get("id"),
        "dedup_key": key,
        "timestamp": alert.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "host": host,
        "agent_id": _get(alert, "agent.id", "000"),
        "user": user,
        "user_id": user_id,
        "effective_user": _get(alert, "data.dstuser", user),
        "cwd": _get(alert, "data.pwd"),
        "tty": _get(alert, "data.tty"),
        "source": source,
        "command_raw": command,
        "command_clean": clean,
        "truncated": truncated,
        "binary": extract_binary(clean),
        "audit_serial": audit_serial(alert),
        "process": parse_syscall(alert),
        "obfuscation_flags": flags,
        "deobf_passes": passes,
        "decoder": _get(alert, "decoder.name"),
        "wazuh_rule_id": _get(alert, "rule.id"),  # optional: only if a rule happened to match
        "severity": severity,
        "severity_reasons": reasons,
        "provenance": {"command": "untrusted", "metadata": "wazuh_decoded",
                       "injection_hints": inj},
    }
