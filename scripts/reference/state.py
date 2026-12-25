import operator
from typing import Annotated, Any, Literal, TypedDict

from pydantic import BaseModel, Field

from src.layer2.scoring import compute_confidence, flags_from_event


class ActionInput(BaseModel):
    """Arguments the model may pass; any other key it adds is ignored."""

    binary: str | None = None
    username: str | None = None
    command: str | None = None
    query: str | None = None
    verdict: str | None = None
    reasoning: str | None = None


class AgentDecision(BaseModel):
    """One validated ReAct step returned by the model."""

    thought: str = ""
    action: Literal["check_gtfobins", "get_user_baseline", "get_process_tree", "query_wazuh_logs", "final_answer"]
    action_input: ActionInput = Field(default_factory=ActionInput)
    verdict: str | None = None
    reasoning: str | None = None


class AgentState(TypedDict):
    event: dict
    evidence: list[str]
    tools_called: list[str]
    history: Annotated[list[dict], operator.add]
    confidence: float
    proposed_action: str
    iteration: int
    max_iterations: int
    thought: str
    action: str
    action_input: dict[str, Any]
    observation: Any
    final_answer: str
    verdict: str
    reasoning: str
    stopped: bool


def create_initial_state(event: dict | None = None) -> AgentState:
    event = event or {}
    evidence = flags_from_event(event)
    return {
        "event": event,
        "evidence": evidence,
        "tools_called": [],
        "history": [],
        "confidence": compute_confidence(evidence),
        "proposed_action": "",
        "iteration": 0,
        "max_iterations": 10,
        "thought": "",
        "action": "",
        "action_input": {},
        "observation": None,
        "final_answer": "",
        "verdict": "investigate",
        "reasoning": "",
        "stopped": False,
    }
