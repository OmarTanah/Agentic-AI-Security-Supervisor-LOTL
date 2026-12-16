"""Layer 1 to Layer 2 agent entry point."""

import argparse
import json
import os
from typing import Any

from dotenv import load_dotenv

from .graph import graph
from .scoring import VALID_VERDICTS
from .state import create_initial_state


def _structured_answer(result: dict[str, Any]) -> dict[str, Any]:
    """Convert the completed graph state into the public agent response."""
    verdict = str(result.get("verdict") or "investigate").lower()
    if verdict not in (*VALID_VERDICTS, "error"):
        verdict = "investigate"
    risk = None if verdict == "error" else float(result["confidence"])
    return {
        "verdict": verdict,
        "risk_score": risk,
        "confidence": risk,
        **{
            k: result[k]
            for k in (
                "proposal",
                "proposed_verdict",
                "observations",
                "validation_issues",
                "model_calls",
                "tool_attempts",
                "tool_failures",
                "tools_called",
                "stop_reason",
            )
        },
        "trace": [{"action": x["action"], "forced": x["forced"]} for x in result["history"]],
        "reasoning": str(result.get("reasoning") or result.get("final_answer") or ""),
        "evidence": list(result.get("evidence") or []),
        "iterations": int(result.get("iteration", 0)),
    }


def _error_answer(message: str) -> dict[str, Any]:
    return _structured_answer(
        dict(
            create_initial_state(),
            verdict="error",
            stop_reason="configuration_or_runtime_error",
            reasoning=message,
        )
    )


def run_agent(event: dict, *, model: Any = None) -> dict:
    """Run the Layer 2 investigation for one normalized Layer 1 event."""
    load_dotenv()
    if model is None and not (os.getenv("GROQ_API_KEY") or os.getenv("GOOGLE_API_KEY")):
        return _error_answer(
            "GROQ_API_KEY or GOOGLE_API_KEY is missing. Set one in the environment or a .env file."
        )

    try:
        initial_state = create_initial_state(event)
        # Each loop is 3 graph steps (thought, action, evaluate); leave headroom above max_iterations.
        config = {"recursion_limit": 3 * initial_state["max_iterations"] + 5}
        if model is not None:
            config["configurable"] = {"model": model}
        result = graph.invoke(initial_state, config=config)
        return _structured_answer(result)
    except Exception as error:
        return _error_answer(f"Agent investigation failed ({type(error).__name__}).")


def main() -> None:
    """Load an event file and print the agent's structured result."""
    parser = argparse.ArgumentParser(description="Run the LOTL-ARIA Layer 2 agent")
    parser.add_argument("event_file", help="Path to a normalized event JSON file")
    args = parser.parse_args()
    with open(args.event_file, encoding="utf-8") as event_file:
        event = json.load(event_file)
    print(json.dumps(run_agent(event), indent=2))


if __name__ == "__main__":
    main()
