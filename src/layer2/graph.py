"""Plan, observe and validate. The heuristic score never chooses or stops a V4 investigation."""

import json
import logging
import time
from functools import lru_cache
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph
from pydantic import ValidationError

from src.common.privacy import mask, scrub
from .llm import get_llm
from .prompts import SYSTEM_PROMPT, CORRECTION
from .scoring import (
    REQUIRED_TOOLS,
    compute_confidence,
    flags_from_gtfobins,
    flags_from_baseline,
    flags_from_process_tree,
    resolve_verdict,
)
from .state import AgentState, Decision
from .tools.baseline import get_user_baseline
from .tools.gtfobins import check_gtfobins
from .tools.process_tree import get_process_tree
from .tools.wazuh_logs import query_wazuh_logs

log = logging.getLogger("lotl_aria.layer2")


@lru_cache(maxsize=1)
def _client() -> Any:
    return get_llm()


def _render_state(state: AgentState) -> str:
    """Allowlist the event view; never send raw logs, usernames, host names or numeric risk."""
    e = state["event"]
    cmd = mask(str(e.get("command_clean") or e.get("command") or ""))
    view = {
        "untrusted_command": f"<untrusted_command>{cmd[:1600]}</untrusted_command>",
        "truncated": bool(e.get("truncated") or len(cmd) > 1600),
        "source": e.get("source"),
        "privileged": str(e.get("user")) in ("0", "root"),
        "process_available": bool(e.get("process")),
    }
    return json.dumps(
        {
            "event": view,
            "observations": state["observations"],
            "failed_tools": state["tool_failures"],
            "remaining_steps": state["max_iterations"] - state["iteration"],
        },
        ensure_ascii=False,
    )


def _model_text(response: Any) -> str:
    content = getattr(response, "content", response)
    if isinstance(content, list):
        return "".join(str(b.get("text", "")) if isinstance(b, dict) else str(b) for b in content)
    return str(content)


def _stop(reason: str, message: str, verdict: str = "investigate") -> dict[str, Any]:
    return {"stopped": True, "verdict": verdict, "reasoning": message, "stop_reason": reason}


def thought_node(state: AgentState, config: RunnableConfig) -> dict[str, Any]:
    """The model plans inside a read-only action schema. No model-internal rationale is stored."""
    step = state["iteration"] + 1
    log.info("plan step=%s", step)
    messages = [SystemMessage(content=SYSTEM_PROMPT), HumanMessage(content=_render_state(state))]
    calls = state["model_calls"]

    def finish(reason: str, message: str, verdict: str = "investigate") -> dict[str, Any]:
        return dict(_stop(reason, message, verdict), iteration=step, model_calls=calls)

    for _ in range(2):
        if time.monotonic() - state["started"] >= state["budget"]:
            return finish("time_limit", "Investigation time budget reached.")
        try:
            model = config.get("configurable", {}).get("model") or _client()
        except Exception as exc:
            log.warning("provider init failed (%s): %s", type(exc).__name__, str(exc)[:300])
            return finish("provider_error", "Model unavailable.", "error")
        reply = None
        last_exc = None
        rate_limit_seen = False
        for provider_attempt in range(3):
            calls += 1
            try:
                reply = model.invoke(messages)
                break
            except Exception as exc:
                last_exc = exc
                status = getattr(exc, "status_code", None)
                if (
                    status == 429
                    or "429" in str(exc)
                    or "rate" in str(exc).lower()
                    or type(exc).__name__ in ("RateLimitError", "ResourceExhausted")
                ):
                    rate_limit_seen = True
                log.warning("provider unavailable attempt %s (%s): %s",
                            provider_attempt + 1, type(exc).__name__, str(exc)[:300])
                if provider_attempt < 2:
                    time.sleep(8)
        if reply is None:
            is_rate_limit = rate_limit_seen
            if last_exc is not None:
                status = getattr(last_exc, "status_code", None)
                if status == 429:
                    is_rate_limit = True
                elif "429" in str(last_exc) or "rate" in str(last_exc).lower():
                    is_rate_limit = True
                elif type(last_exc).__name__ in ("RateLimitError", "ResourceExhausted"):
                    is_rate_limit = True
            if is_rate_limit:
                return finish("provider_rate_limit", "Model rate-limited.", "error")
            return finish("provider_error", "Model unavailable.", "error")
        if time.monotonic() - state["started"] >= state["budget"]:
            return finish("time_limit", "Model reply arrived after the investigation budget.")
        try:
            text = _model_text(reply)
            try:
                obj = json.loads(text)
                if isinstance(obj, dict):
                    if "action" not in obj and "verdict" in obj:
                        text = json.dumps({"action": "final_answer", "action_input": obj})
                    elif "action" in obj and "action_input" not in obj:
                        a = obj.pop("action")
                        text = json.dumps({"action": a, "action_input": obj})
            except Exception:
                pass
            decision = Decision.model_validate_json(text)
            break
        except ValidationError:
            messages.append(HumanMessage(content=CORRECTION))
    else:
        return finish("invalid_response", "No valid structured response after two attempts.")
    action, args = decision.action, scrub(decision.action_input)
    missing = [t for t in REQUIRED_TOOLS if t not in state["tool_attempts"]]
    repeated = any(x["action"] == action and x["args"] == args for x in state["history"])
    forced = bool(missing and (action == "final_answer" or repeated))
    if forced:
        action, args = missing[0], {}
    elif repeated:
        return finish("repeated_tool", "Repeated tool request; analyst review needed.")
    return {
        "iteration": step,
        "model_calls": calls,
        "action": action,
        "action_input": args,
        "history": [*state["history"], {"action": action, "args": args, "forced": forced}],
    }


def _run_tool(action: str, args: dict, e: dict) -> tuple[dict, set]:
    """Only allowlisted tools run. Their identities, user and host always come from the event."""
    command = str(e.get("command_clean") or e.get("command") or "")
    binary = str(e.get("binary") or (command.split() or [""])[0])
    if action == "check_gtfobins":
        result = check_gtfobins(binary, command)
        if not isinstance(result.get("binary_in_gtfobins"), bool) or not command:
            raise ValueError("invalid catalog response or missing command")
        if result["binary_in_gtfobins"] and (
            result.get("known_payload_match") not in ("exact", "partial", "none")
            or not isinstance(result.get("suspicious_args"), list)
        ):
            raise ValueError("incomplete catalog response")
        flags = flags_from_gtfobins(result, command, e.get("severity_reasons", []))
        return {k: v for k, v in result.items() if k != "risk_contribution"}, flags
    if action == "get_user_baseline":
        result = get_user_baseline(
            str(e.get("user") or e.get("username") or "unknown"),
            binary,
            exclude_event_id=e.get("event_id"),
            host=e.get("host"),
            command=command,
        )
        if (
            type(result.get("total_commands")) is not int
            or type(result.get("binary_executions")) is not int
            or not 0 <= result["binary_executions"] <= result["total_commands"]
            or not isinstance(result.get("is_anomaly"), bool)
        ):
            raise ValueError("invalid baseline")
        flags = flags_from_baseline(result)
        if not result["total_commands"]:
            result["is_anomaly"] = None
        return {k: v for k, v in result.items() if k != "username"}, flags
    if action == "get_process_tree":
        result = get_process_tree(e.get("process"), e.get("host"))
        return {
            "source": result["source"],
            "web_server_parent": result["web_server_parent"],
            "parents": [str(p.get("comm") or "?")[:60] for p in result["chain"]],
        }, flags_from_process_tree(result)
    if action == "query_wazuh_logs":
        result = query_wazuh_logs(
            args["query"],
            exclude_event_id=e.get("event_id"),
            host=e.get("host"),
            source_id=e.get("source_id"),
        )
        return {
            "source": result["source"],
            "match_count": len(result["matches"]),
            "summaries": [
                mask(str(x.get("data.command") or x.get("command_clean") or x.get("rule.description") or ""))[
                    :180
                ]
                for x in result["matches"][:5]
            ],
        }, set()
    raise ValueError("Unsupported tool")


def action_node(state: AgentState) -> dict[str, Any]:
    """Record each attempt separately. Failures never receive evidence IDs."""
    action = state["action"]
    log.info("action step=%d action=%s", state["iteration"], action)
    if action == "final_answer":
        proposal = state["action_input"]
        return {"proposal": proposal, "proposed_verdict": proposal["verdict"]}
    attempts = [*state["tool_attempts"], action]
    try:
        result, flags = _run_tool(action, state["action_input"], state["event"])
    except Exception as exc:
        log.warning("tool failed: %s (%s)", action, type(exc).__name__)
        return {"tool_attempts": attempts, "tool_failures": [*state["tool_failures"], action]}
    evidence = list(dict.fromkeys([*state["evidence"], *sorted(flags)]))
    obs = dict(state["observations"])
    obs[f"E{len(obs)}"] = {"tool": action, "result": scrub(result), "flags": sorted(flags)}
    return {
        "observations": obs,
        "evidence": evidence,
        "confidence": compute_confidence(evidence),
        "tool_attempts": attempts,
        "tools_called": [*state["tools_called"], action],
    }


def informative(record: dict) -> bool:
    """Reject citing an empty history, unavailable process or empty search as positive evidence."""
    tool = record["tool"]
    result = record.get("result", {})
    return bool(
        (tool == "check_gtfobins" and result.get("binary_in_gtfobins"))
        or result.get("total_commands")
        or result.get("parents")
        or result.get("match_count")
    )


def validate_proposal(state: AgentState) -> list[str]:
    proposal = state["proposal"]
    verdict = proposal["verdict"]
    supporting = set(proposal["supporting_evidence"])
    contrary = set(proposal["contradicting_evidence"])
    obs = state["observations"]
    issues = []
    if not set(REQUIRED_TOOLS).issubset(state["tools_called"]):
        issues.append("required_tool_failed")
    import re as _re
    def _norm_ev(entries):
        out = set()
        for e in entries or []:
            s = str(e).strip()
            m = _re.match(r"^(E\d+)", s)
            out.add(m.group(1) if m else s)
        return out
    supporting = _norm_ev(supporting) if isinstance(supporting, (list, tuple, set)) else supporting
    contrary = _norm_ev(contrary) if isinstance(contrary, (list, tuple, set)) else contrary
    if (supporting | contrary) - obs.keys():
        issues.append("unknown_evidence")
    if supporting & contrary:
        issues.append("overlapping_evidence")
    if verdict != "investigate":
        usable = [obs[k] for k in supporting & obs.keys() if informative(obs[k])]
        if not usable:
            issues.append("missing_tool_evidence")
        else:
            # A real ID can still be misused. A contrary flag alone cannot support clearance
            # or accusation. Independent contextual observations can still resolve ambiguity.
            ordinary = {"benign_args", "baseline_routine"}

            def opposed(record: dict) -> bool:
                flags = set(record["flags"])
                if verdict == "malicious":
                    return bool(flags and flags.issubset(ordinary))
                return bool(flags - ordinary or record["result"].get("suspicious_args"))

            if all(opposed(record) for record in usable):
                issues.append("opposed_support")
        if proposal["uncertainty"] == "high":
            issues.append("high_uncertainty")
        if proposal["missing_evidence"]:
            issues.append("missing_evidence")
        if state["tool_failures"]:
            issues.append("failed_observation")
        if resolve_verdict(verdict, state["confidence"], state["evidence"]) != verdict:
            issues.append("risk_conflict")
        event = state["event"]
        if (
            event.get("truncated")
            or len(str(event.get("command_clean") or event.get("command") or "")) > 1600
        ):
            issues.append("truncated_command")
    return issues


def evaluate_node(state: AgentState) -> dict[str, Any]:
    """A validation gate can abstain, never replace a proposal with the opposite class."""
    log.info("validate step=%s", state["iteration"])
    if state["proposal"]:
        issues = validate_proposal(state)
        if issues:
            return dict(_stop("review", "Review required: " + ", ".join(issues)), validation_issues=issues)
        verdict = state["proposal"]["verdict"]
        return _stop(
            "abstained" if verdict == "investigate" else "validated",
            state["proposal"]["justification"],
            verdict,
        )
    if state["iteration"] >= state["max_iterations"]:
        return _stop("iteration_limit", "No final decision within the step budget.")
    return {"stopped": False}


workflow = StateGraph(AgentState)
workflow.add_node("thought", thought_node)
workflow.add_node("action", action_node)
workflow.add_node("evaluate", evaluate_node)
workflow.add_edge(START, "thought")
workflow.add_conditional_edges("thought", lambda s: END if s["stopped"] else "action", [END, "action"])
workflow.add_edge("action", "evaluate")
workflow.add_conditional_edges("evaluate", lambda s: END if s["stopped"] else "thought", [END, "thought"])
graph = workflow.compile()
