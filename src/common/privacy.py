"""Conservative masking for common credentials. Local raw archives require separate access controls."""

import re
from typing import Any

_LABEL = r"(?:[\w-]*?(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|authorization))"
_FIELD = re.compile(
    r"(?i)(?<![\w-])("
    + _LABEL
    + r"""["']?\s*(?:[:=]\s*|\s+)(?:(?:bearer|basic)\s+)?)(?:"[^"]*"|'[^']*'|[^\s,;]+)"""
)
_KNOWN = re.compile(r"(?i)\b(?:gsk_|sk-|ghp_|github_pat_|AIza)[A-Za-z0-9._-]{12,}")
_URL = re.compile(r"(?i)(https?://)[^/\s@]+@")
_AUTH = re.compile(r"(?i)\b(bearer|basic)\s+[^\s,;]+")
_TAG = re.compile(r"</?\s*untrusted_(?:command|tool_output)\s*>", re.I)


def mask(text: str) -> str:
    """Apply before clipping; text in prompts and UI stays untrusted."""
    text = _TAG.sub("[tag-removed]", text)
    text = _URL.sub(r"\1[masked]@", text)
    text = _AUTH.sub(r"\1 [masked]", text)
    return _KNOWN.sub("[masked]", _FIELD.sub(r"\1[masked]", text))


def scrub(value: Any) -> Any:
    """Recursively mask structured secrets, including quoted strings."""
    if isinstance(value, str):
        return mask(value)
    if isinstance(value, dict):
        return {k: "[masked]" if re.fullmatch(_LABEL, str(k), re.I) else scrub(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(x) for x in value]
    return value
