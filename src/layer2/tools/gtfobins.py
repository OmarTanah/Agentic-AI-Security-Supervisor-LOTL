import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from rapidfuzz import fuzz


_CATALOG_PATH = Path(__file__).resolve().parents[3] / "data" / "gtfobins.json"
with _CATALOG_PATH.open(encoding="utf-8") as catalog_file:
    _CATALOG: dict[str, dict[str, object]] = json.load(catalog_file)

_PAYLOADS_PATH = Path(__file__).resolve().parents[3] / "data" / "gtfobins_payloads.json"
with _PAYLOADS_PATH.open(encoding="utf-8") as payload_file:
    _PAYLOADS: dict[str, list[dict[str, Any]]] = json.load(payload_file)

# Names that the catalog stores under another entry (python3 and python2 only exist in the payload file).
ALIASES = {"python3": "python", "python2": "python", "ncat": "nc", "sh": "dash"}

_PARTIAL_THRESHOLD = 90
_SHELL_CAPABILITIES = ("shell", "reverse-shell", "bind-shell")

# Plain substrings that make the arguments suspicious.
_SUSPICIOUS_TOKENS = (
    "-exec",
    "--checkpoint-action",
    "/dev/tcp",
    ":!",
    "system(",
    "exec(",
)
# Pipeline tokens are looked for in the whole command because the split removes them from each part.
_PIPE_TOKENS = ("| sh", "| bash")
# Regular expressions: "-c" only counts after an interpreter (tar -czf must not match).
_SUSPICIOUS_REGEX = {
    "-c": re.compile(r"\b(?:python[23]?(?:\.\d+)*|perl|ruby|sh|bash|dash|zsh|ash)\s+-c\b"),
    "-e sh": re.compile(r"\s-e\s+(?:/\S*/)?(?:ba|z|da|a)?sh\b"),
}

_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SUDO_ARG_OPTS = {
    "-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-r", "-t", "-U",
    "--user", "--group", "--host", "--prompt", "--chdir", "--chroot", "--role", "--type",
    "--close-from", "--command-timeout", "--other-user",
}


def _split_commands(text: str) -> list[str]:
    """Split on unquoted | ; && || (an escaped \\; such as the one in find -exec stays in place)."""
    parts: list[str] = []
    current: list[str] = []
    quote = ""
    i = 0
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text):
            current.append(char + text[i + 1])
            i += 2
            continue
        if quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == ";" or char == "|" or (char == "&" and text[i + 1:i + 2] == "&"):
            parts.append("".join(current).strip())
            current = []
            i += 2 if text[i:i + 2] in ("&&", "||") else 1
            continue
        current.append(char)
        i += 1
    parts.append("".join(current).strip())
    return [part for part in parts if part]


def _strip_wrappers(text: str, only_sudo: bool = False) -> str:
    """Return the command starting at the real binary (sudo, env, nohup, timeout and nice are skipped)."""
    tokens = list(re.finditer(r"\S+", text))
    i, n = 0, len(tokens)
    while i < n:
        token = tokens[i].group()
        name = PurePosixPath(token).name
        if name == "sudo":
            i += 1
            while i < n and tokens[i].group().startswith("-"):
                option = tokens[i].group()
                i += 1
                if option == "--":
                    break
                if option in _SUDO_ARG_OPTS and i < n:
                    i += 1
            continue
        if only_sudo:
            break
        if name == "env":
            i += 1
            while i < n and (tokens[i].group().startswith("-") or _ENV_ASSIGN.match(tokens[i].group())):
                option = tokens[i].group()
                i += 1
                if option in ("-u", "-C", "-S") and i < n:
                    i += 1
            continue
        if name == "nohup":
            i += 1
            continue
        if name == "timeout":
            i += 1
            while i < n and tokens[i].group().startswith("-"):
                option = tokens[i].group()
                i += 1
                if option in ("-s", "-k") and i < n:
                    i += 1
            i += 1  # the duration
            continue
        if name == "nice":
            i += 1
            if i < n and tokens[i].group() == "-n":
                i += 2
            elif i < n and tokens[i].group().startswith("-"):
                i += 1
            continue
        if _ENV_ASSIGN.match(token):
            i += 1
            continue
        break
    return text[tokens[i].start():] if i < n else ""


def _canonical(name: str) -> str:
    """Map an invoked name (python3.11, ncat, sh) to the catalog entry that describes it."""
    name = PurePosixPath(name.strip("'\"")).name
    if name in _CATALOG:
        return name
    if name in ALIASES:
        return ALIASES[name]
    match = re.match(r"^(.*?)\d+(?:\.\d+)*$", name)
    if match:
        base = ALIASES.get(match.group(1), match.group(1))
        if base in _CATALOG:
            return base
    return name


def _payload_candidates(binary: str, invoked: str) -> list[str]:
    """Render catalog payload templates into comparable command strings."""
    candidates: list[str] = []
    replacements = {
        "{command}": invoked,
        "{shell}": "/bin/sh",
        "{cat}": "cat",
        "{lfile}": "/etc/passwd",
        "{ctrl_c}": "",
        "{ctrl_d}": "",
    }
    for method in _PAYLOADS.get(binary, []):
        payload = str(method.get("payload", ""))
        args = method.get("args", [])
        rendered = " ".join([payload, *(str(arg) for arg in args)]).strip()
        for placeholder, value in replacements.items():
            rendered = rendered.replace(placeholder, value)
        candidates.append(rendered)
        candidates.append(re.sub(r"\s+(?:-p|-quit)\b", "", rendered))
    return candidates


def _capability(functions: list[str]) -> str:
    for wanted in _SHELL_CAPABILITIES:
        if wanted in functions:
            return wanted
    return functions[0] if functions else "none"


def _suspicious_args(part: str, whole: str) -> list[str]:
    found = [token for token in _SUSPICIOUS_TOKENS if token in part]
    found += [name for name, pattern in _SUSPICIOUS_REGEX.items() if pattern.search(part)]
    found += [token for token in _PIPE_TOKENS if token in whole]
    return found


def _evaluate_variant(text: str, whole: str, fallback: str | None) -> dict[str, object] | None:
    first = text.split(maxsplit=1)[0] if text.split() else (fallback or "")
    if not first:
        return None
    binary_name = _canonical(first)
    entry = _CATALOG.get(binary_name)
    if entry is None:
        return None
    similarities = [fuzz.ratio(text, payload)
                    for payload in _payload_candidates(binary_name, PurePosixPath(first).name)]
    best_similarity = max(similarities, default=0.0)
    suspicious_args = _suspicious_args(text, whole)
    if best_similarity == 100:
        known_payload_match = "exact"
    elif best_similarity >= _PARTIAL_THRESHOLD and suspicious_args:
        known_payload_match = "partial"
    else:
        known_payload_match = "none"
    functions = [str(function) for function in entry.get("functions", [])]
    capability = _capability(functions)
    risk_contribution = {
        "exact": 0.25,
        "partial": 0.15,
    }.get(known_payload_match, 0.10 if capability in _SHELL_CAPABILITIES and suspicious_args else 0.0)
    return {
        "binary_in_gtfobins": True,
        "matched_binary": binary_name,
        "capability": capability,
        "known_payload_match": known_payload_match,
        "suspicious_args": suspicious_args,
        "risk_contribution": risk_contribution,
        "_similarity": best_similarity,
    }


def _rank(result: dict[str, object]) -> tuple[float, float, int]:
    return (float(result["risk_contribution"]), float(result["_similarity"]), len(result["suspicious_args"]))


def check_gtfobins(binary: str, command: str | None = None) -> dict[str, object]:
    """Match a command against GTFOBins capabilities and payloads.

    The command is split on | ; && ||, every part is checked (with and without the env/nohup/
    timeout/nice wrappers) and the highest-risk result is returned.
    """
    whole = " ".join((command if command is not None else binary).split())
    best: dict[str, object] | None = None
    for index, part in enumerate(_split_commands(whole) or [whole]):
        fallback = binary if index == 0 else None
        for text in dict.fromkeys((_strip_wrappers(part, only_sudo=True), _strip_wrappers(part))):
            result = _evaluate_variant(text, whole, fallback)
            if result is not None and (best is None or _rank(result) > _rank(best)):
                best = result
    if best is None:
        return {"binary_in_gtfobins": False, "risk_contribution": 0.0}
    best.pop("_similarity")
    return best
