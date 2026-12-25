import json
import logging
import re
import threading
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.graph import END, START, StateGraph

from src.layer2.llm import get_llm
from .prompts import SYSTEM_PROMPT
from src.layer2.scoring import (
    HIGH_THRESHOLD,
    LOW_THRESHOLD,
    REQUIRED_TOOLS,
    compute_confidence,
    explain,
    flags_from_baseline,
    flags_from_gtfobins,
    flags_from_process_tree,
    resolve_verdict,
    verdict_from_confidence,
)
from .state import AgentDecision, AgentState
from src.layer2.tools.baseline import get_user_baseline
from src.layer2.tools.gtfobins import check_gtfobins
from src.layer2.tools.process_tree import get_process_tree
from src.layer2.tools.wazuh_logs import query_wazuh_logs

log = logging.getLogger("lotl_aria.layer2")

llm: Any = None
_llm_lock = threading.Lock()

MAX_COMMAND_CHARS = 1000
MAX_FIELD_CHARS = 300
MAX_THOUGHT_CHARS = 400
MAX_RESULT_CHARS = 800
MAX_HISTORY_ITEMS = 6

_TAG_RE = re.compile(r"</?\s*untrusted_(?:command|tool_output)\s*>", re.I)


def _event_value(event: dict, *keys: str) -> Any:
    for key in keys:
        if key in event:
            return event[key]
    return None


def _clip(value: Any, limit: int) -> str:
    """Turn a value into text, remove our own delimiter tags and cut it to `limit` chars."""
    text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
    text = _TAG_RE.sub("[tag-removed]", text)
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


def _render_process(process: Any) -> Any:
    """Compact, clipped view of the pid / ppid / parent chain (None when Layer 1 had no process data)."""
    if not isinstance(process, dict):
        return None
    chain = [f'{_clip(item.get("comm") or "?", 40)}({item.get("pid")})'
             for item in (process.get("chain") or [])[:6] if isinstance(item, dict)]
    return {"pid": process.get("pid"), "ppid": process.get("ppid"),
            "comm": _clip(process.get("comm") or "", 40), "parents": chain}


def _render_state(state: AgentState) -> str:
    """Build the JSON the model sees. Attacker-controlled text is delimited and truncated."""
    event = state["event"]
    provenance = event.get("provenance") if isinstance(event.get("provenance"), dict) else {}
    command = _event_value(event, "command_clean", "command") or ""
    view_event = {
        "event_id": event.get("event_id"),
        "host": event.get("host"),
        "user": _clip(event.get("user") or "", MAX_FIELD_CHARS),
        "effective_user": _clip(event.get("effective_user") or "", MAX_FIELD_CHARS),
        "cwd": _clip(event.get("cwd") or "", MAX_FIELD_CHARS),
        "source": event.get("source"),
        "binary": _clip(event.get("binary") or "", MAX_FIELD_CHARS),
        "severity": event.get("severity"),
        "severity_reasons": event.get("severity_reasons", []),
        "obfuscation_flags": event.get("obfuscation_flags", []),
        "injection_detected": bool(provenance.get("injection_hints")),
        "process": _render_process(event.get("process")),
        "untrusted_command": f"<untrusted_command>{_clip(command, MAX_COMMAND_CHARS)}</untrusted_command>",
    }
    history = []
    for entry in state["history"][-MAX_HISTORY_ITEMS:]:
        if "tool" in entry:
            result = _clip(entry.get("result"), MAX_RESULT_CHARS)
            history.append({"tool": entry["tool"],
                            "result": f"<untrusted_tool_output>{result}</untrusted_tool_output>"})
        else:
            history.append({"thought": _clip(entry.get("thought", ""), MAX_THOUGHT_CHARS),
                            "action": entry.get("action"),
                            "action_input": _clip(entry.get("action_input", {}), MAX_FIELD_CHARS)})
    view = {
        "event": view_event,
        "iteration": state["iteration"],
        "tools_called": state["tools_called"],
        "evidence": state["evidence"],
        "confidence": state["confidence"],
        "history": history,
    }
    return json.dumps(view, ensure_ascii=False, default=str)


def _model_text(response: Any) -> str:
    content = getattr(response, "content", response)
    if isinstance(content, str) and not content:
        additional_kwargs = getattr(response, "additional_kwargs", {})
        if isinstance(additional_kwargs, dict):
            reasoning_content = additional_kwargs.get("reasoning_content")
            if reasoning_content:
                content = str(reasoning_content)
    if isinstance(content, list):
        if not content:
            return ""
        first_block = content[0]
        if isinstance(first_block, dict):
            return str(first_block.get("text", ""))
        return str(first_block)
    return str(content)


def _extract_json_object(text: str) -> str:
    """Extract a JSON object from model output, ignoring surrounding text."""
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match is None:
        raise json.JSONDecodeError("No JSON object found", text, 0)
    return match.group(0)


MAX_DECISION_ATTEMPTS = 2


def _parse_decision(raw_text: str) -> AgentDecision:
    """Turn the model text into a validated decision (raises ValueError or TypeError when invalid)."""
    data = json.loads(_extract_json_object(raw_text))
    if not isinstance(data, dict):
        raise TypeError("LLM response must be a JSON object")
    return AgentDecision.model_validate(data)


def _already_done(history: list[dict], action: str, action_input: dict) -> bool:
    """True when the same tool was already asked with the same arguments."""
    wanted = json.dumps(action_input, sort_keys=True, default=str)
    return any(entry.get("action") == action
               and json.dumps(entry.get("action_input", {}), sort_keys=True, default=str) == wanted
               for entry in history if "thought" in entry)


def thought_node(state: AgentState) -> dict[str, Any]:
    """Ask the model for the next ReAct thought and action (two attempts, then give up)."""
    global llm
    if llm is None:
        with _llm_lock:
            if llm is None:
                llm = get_llm()
    messages = [
        SystemMessage(content=SYSTEM_PROMPT),
        HumanMessage(content=_render_state(state)),
    ]
    decision = None
    error: Exception | None = None
    for _ in range(MAX_DECISION_ATTEMPTS):
        response = llm.invoke(messages)
        if isinstance(response, AgentDecision):  # a model wrapper that already validates
            decision = response
            break
        raw_text = _model_text(response)
        log.debug("RAW LLM OUTPUT: %s", raw_text)
        try:
            decision = _parse_decision(raw_text)
            break
        except (TypeError, ValueError) as exc:
            error = exc
            messages = [*messages, HumanMessage(
                content=f"Your previous reply was invalid ({_clip(str(exc), 200)}). "
                        "Reply again with ONLY the JSON object.")]

    if decision is None:
        thought = f"Unable to parse the model response: {error}"
        return {
            "thought": thought,
            "action": "final_answer",
            "action_input": {},
            "proposed_action": "final_answer",
            "final_answer": "Investigation stopped because the model returned invalid JSON.",
            "stopped": True,
            "iteration": state["iteration"] + 1,
            "history": [{"thought": thought, "action": "final_answer", "action_input": {}}],
        }

    action = decision.action
    action_input = decision.action_input.model_dump(exclude_none=True)
    thought = decision.thought
    if action == "final_answer":
        action_input = {
            **action_input,
            "verdict": decision.verdict or action_input.get("verdict"),
            "reasoning": decision.reasoning or action_input.get("reasoning"),
        }
        missing = [tool for tool in REQUIRED_TOOLS if tool not in state["tools_called"]]
        if missing:  # the required tools must run before any final answer
            action, action_input = missing[0], {}
            thought += f" [system: {missing[0]} must run before a final answer]"
    elif _already_done(state["history"], action, action_input):
        missing = [tool for tool in REQUIRED_TOOLS if tool not in state["tools_called"]]
        if missing:
            action, action_input = missing[0], {}
            thought += f" [system: {missing[0]} must run first]"
        else:  # the model is looping: close the investigation from the evidence collected so far
            verdict = verdict_from_confidence(state["confidence"])
            action, action_input = "final_answer", {
                "verdict": verdict,
                "reasoning": explain(state["evidence"], state["confidence"], verdict),
            }
            thought += " [system: repeated tool call, finishing with the evidence collected]"
    return {
        "thought": thought,
        "action": action,
        "action_input": action_input,
        "proposed_action": action,
        "iteration": state["iteration"] + 1,
        "history": [{"thought": thought, "action": action, "action_input": action_input}],
    }


def _run_tool(action: str, action_input: dict, event: dict) -> tuple[dict, set]:
    """Run one read-only tool. Event data wins over model-supplied arguments."""
    command = str(_event_value(event, "command_clean", "command") or action_input.get("command") or "")
    if action == "check_gtfobins":
        binary = str(event.get("binary") or action_input.get("binary") or "")
        if not binary and command:
            binary = command.split(maxsplit=1)[0]
        result = check_gtfobins(binary, command)
        return result, flags_from_gtfobins(result, command, event.get("severity_reasons", []))
    if action == "get_user_baseline":
        username = str(_event_value(event, "user", "username") or action_input.get("username") or "")
        binary = str(event.get("binary") or action_input.get("binary") or "")
        result = get_user_baseline(
            username,
            binary,
            exclude_event_id=event.get("event_id"),
            host=event.get("host"),
            command=command or None,
        )
        return result, flags_from_baseline(result)
    if action == "get_process_tree":
        result = get_process_tree(event.get("process"), event.get("host"))
        return result, flags_from_process_tree(result)
    if action == "query_wazuh_logs":
        query = str(action_input.get("query") or command)
        return query_wazuh_logs(query, exclude_event_id=event.get("event_id"), host=event.get("host")), set()
    raise ValueError(f"Unknown read-only tool: {action}")


def action_node(state: AgentState) -> dict[str, Any]:
    """Execute one supported read-only investigation tool (or finish with the final answer)."""
    action = state["action"]
    if action == "final_answer":
        answer = state["action_input"]
        verdict = resolve_verdict(answer.get("verdict", "investigate"), state["confidence"], state["evidence"])
        reasoning = str(answer.get("reasoning") or state["thought"]
                        or explain(state["evidence"], state["confidence"], verdict))
        return {
            "verdict": verdict,
            "reasoning": reasoning,
            "final_answer": reasoning,
            "stopped": True,
        }

    try:
        result, flags = _run_tool(action, state["action_input"], state["event"])
    except Exception as error:  # a failing tool must not crash the whole investigation
        result, flags = {"error": str(error)}, set()

    evidence = list(state["evidence"])
    evidence += [flag for flag in sorted(flags) if flag not in evidence]
    tools_called = list(state["tools_called"])
    if action not in tools_called and action in (*REQUIRED_TOOLS, "get_process_tree", "query_wazuh_logs"):
        tools_called.append(action)
    return {
        "observation": result,
        "evidence": evidence,
        "tools_called": tools_called,
        "confidence": compute_confidence(set(evidence)),
        "history": [{"tool": action, "result": result}],
    }


def evaluate_node(state: AgentState) -> dict[str, Any]:
    """Stop when the model answered, a threshold is reached (after the required tools) or the limit is hit."""
    iteration = state["iteration"]
    confidence = state["confidence"]
    log.info("Iteration %s: confidence = %s", iteration, confidence)
    if state["stopped"]:
        return {"stopped": True}

    tools_ready = all(tool in state["tools_called"] for tool in REQUIRED_TOOLS)
    by_threshold = tools_ready and (confidence >= HIGH_THRESHOLD or confidence <= LOW_THRESHOLD)
    by_limit = iteration >= state["max_iterations"]
    if not (by_threshold or by_limit):
        return {"stopped": False}

    verdict = resolve_verdict(verdict_from_confidence(confidence), confidence, state["evidence"])
    reasoning = explain(state["evidence"], confidence, verdict)
    return {"stopped": True, "verdict": verdict, "reasoning": reasoning, "final_answer": reasoning}


def route_after_evaluate(state: AgentState) -> str:
    return END if state["stopped"] else "thought"


workflow = StateGraph(AgentState)
workflow.add_node("thought", thought_node)
workflow.add_node("action", action_node)
workflow.add_node("evaluate", evaluate_node)
workflow.add_edge(START, "thought")
workflow.add_edge("thought", "action")
workflow.add_edge("action", "evaluate")
workflow.add_conditional_edges("evaluate", route_after_evaluate, {"thought": "thought", END: END})
graph = workflow.compile()
