"""Single source of truth for the confidence score (0.0 = benign, 1.0 = malicious).

The LLM never produces the number: tool results are converted to evidence flags
and the score is computed here from one weight table.
"""

WEIGHTS = {
    "payload_exact": 0.25,
    "payload_partial": 0.15,
    "shell_args": 0.10,
    "baseline_anomaly": 0.15,
    "injection": 0.30,
    "shell_pattern": 0.10,
    "priv_esc_pattern": 0.10,
    "web_server_parent": 0.10,
    "baseline_routine": -0.25,
    "benign_args": -0.15,
}

REQUIRED_TOOLS = ("check_gtfobins", "get_user_baseline")
HIGH_THRESHOLD = 0.8
LOW_THRESHOLD = 0.2
VALID_VERDICTS = ("malicious", "benign", "investigate")

_SHELL_CAPABILITIES = ("shell", "reverse-shell", "bind-shell")
_RISKY_REASONS = ("network_shell_pattern", "priv_esc_pattern")

_FLAG_TEXT = {
    "payload_exact": "the command exactly matches a known GTFOBins payload",
    "payload_partial": "the command closely resembles a known GTFOBins payload",
    "shell_args": "a shell-capable binary was used with suspicious arguments",
    "baseline_anomaly": "the user has no history of running this binary",
    "injection": "the command contains text that tries to instruct the analyst (prompt injection)",
    "shell_pattern": "Layer 1 matched a reverse/bind shell pattern",
    "priv_esc_pattern": "Layer 1 matched a privilege-escalation pattern",
    "web_server_parent": "the command was started by a web server process",
    "baseline_routine": "the same command ran on several different days (routine)",
    "benign_args": "a GTFOBins binary was used with ordinary arguments",
}


FLAG_TEXT = _FLAG_TEXT  # public name for the dashboard


def compute_confidence(flags) -> float:
    """Return 0.5 + sum of the weights of the given flags, clamped to [0, 1]."""
    total = 0.5 + sum(WEIGHTS.get(flag, 0.0) for flag in set(flags))
    return round(min(1.0, max(0.0, total)), 2)


def flags_from_event(event: dict) -> list:
    """Evidence already known before any tool runs: prompt injection and Layer 1 patterns."""
    provenance = event.get("provenance")
    hints = provenance.get("injection_hints") if isinstance(provenance, dict) else None
    reasons = event.get("severity_reasons") or []
    flags = []
    if hints:
        flags.append("injection")
    if "network_shell_pattern" in reasons:
        flags.append("shell_pattern")
    if "priv_esc_pattern" in reasons:
        flags.append("priv_esc_pattern")
    return flags


def flags_from_gtfobins(result: dict, command: str, severity_reasons=()) -> set:
    """Convert a check_gtfobins result into evidence flags."""
    if not command or not result.get("binary_in_gtfobins"):
        return set()
    match = result.get("known_payload_match")
    if match == "exact":
        return {"payload_exact"}
    if match == "partial":
        return {"payload_partial"}
    suspicious = result.get("suspicious_args") or []
    if suspicious:
        return {"shell_args"} if result.get("capability") in _SHELL_CAPABILITIES else set()
    # "Ordinary arguments" is only credited when Layer 1 found nothing alarming either.
    risky = any(reason in _RISKY_REASONS or str(reason).startswith("obfuscation:")
                for reason in severity_reasons or ())
    return set() if risky else {"benign_args"}


def flags_from_process_tree(result: dict) -> set:
    """Convert a get_process_tree result into evidence flags."""
    return {"web_server_parent"} if result.get("web_server_parent") else set()


def flags_from_baseline(result: dict) -> set:
    """Convert a get_user_baseline result into evidence flags."""
    flags = set()
    # With no history at all there is no baseline to deviate from, so it is not an anomaly.
    if result.get("is_anomaly") is True and result.get("total_commands", 0) > 0:
        flags.add("baseline_anomaly")
    if result.get("is_routine") is True:
        flags.add("baseline_routine")
    return flags


def resolve_verdict(verdict: str, confidence: float, evidence) -> str:
    """Reject verdicts that contradict the evidence-based confidence."""
    verdict = str(verdict or "").lower()
    if verdict not in VALID_VERDICTS:
        return "investigate"
    if verdict == "benign" and (confidence >= HIGH_THRESHOLD or "injection" in evidence):
        return "investigate"
    if verdict == "malicious" and confidence <= LOW_THRESHOLD:
        return "investigate"
    return verdict


def verdict_from_confidence(confidence: float) -> str:
    if confidence >= HIGH_THRESHOLD:
        return "malicious"
    if confidence <= LOW_THRESHOLD:
        return "benign"
    return "investigate"


def explain(evidence, confidence: float, verdict: str) -> str:
    """Build the reasoning text from the evidence list (no LLM involved)."""
    findings = [_FLAG_TEXT[flag] for flag in sorted(set(evidence)) if flag in _FLAG_TEXT]
    body = "; ".join(findings) if findings else "no decisive evidence was collected"
    return f"Verdict {verdict} (confidence {confidence:.2f}): {body}."
