"""V4 separates observations, a structured model proposal and the validated decision."""

import time
from typing import Any, Literal, TypedDict
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .scoring import compute_confidence, flags_from_event

Tool = Literal["check_gtfobins", "get_user_baseline", "get_process_tree", "query_wazuh_logs"]


class Proposal(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    verdict: Literal["malicious", "benign", "investigate"]
    uncertainty: Literal["low", "medium", "high"]
    supporting_evidence: list[str] = Field(max_length=12)
    contradicting_evidence: list[str] = Field(max_length=12)
    missing_evidence: list[str] = Field(max_length=8)
    benign_hypothesis: str = Field(min_length=1, max_length=400)
    malicious_hypothesis: str = Field(min_length=1, max_length=400)
    justification: str = Field(min_length=1, max_length=800)


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal[
        "check_gtfobins", "get_user_baseline", "get_process_tree", "query_wazuh_logs", "final_answer"
    ]
    action_input: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def check_shape(self) -> "Decision":
        if self.action == "final_answer":
            self.action_input = Proposal.model_validate(self.action_input).model_dump()
        elif self.action == "query_wazuh_logs":
            query = self.action_input.get("query")
            if (
                set(self.action_input) != {"query"}
                or not isinstance(query, str)
                or not 1 <= len(query.strip()) <= 200
            ):
                raise ValueError("one search phrase required")
            self.action_input = {"query": query.strip()}
        elif self.action_input:
            raise ValueError("event supplies arguments")
        return self


class AgentState(TypedDict):
    event: dict[str, Any]
    iteration: int
    max_iterations: int
    model_calls: int
    started: float
    budget: float
    action: str
    action_input: dict[str, Any]
    history: list[dict[str, Any]]
    evidence: list[str]
    observations: dict[str, dict[str, Any]]
    tool_attempts: list[str]
    tools_called: list[str]
    tool_failures: list[str]
    confidence: float
    proposal: dict[str, Any]
    proposed_verdict: str | None
    validation_issues: list[str]
    stop_reason: str
    stopped: bool
    verdict: str
    reasoning: str


def create_initial_state(event: dict | None = None) -> AgentState:
    event = event or {}
    flags = flags_from_event(event)
    return AgentState(
        event=event,
        iteration=0,
        max_iterations=10,
        model_calls=0,
        started=time.monotonic(),
        budget=120.0,
        action="",
        action_input={},
        history=[],
        evidence=flags,
        observations={"E0": {"tool": "event", "flags": flags}},
        tool_attempts=[],
        tools_called=[],
        tool_failures=[],
        confidence=compute_confidence(flags),
        proposal={},
        proposed_verdict=None,
        validation_issues=[],
        stop_reason="",
        stopped=False,
        verdict="investigate",
        reasoning="",
    )
