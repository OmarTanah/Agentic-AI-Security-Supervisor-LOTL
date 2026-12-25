"""Paired, isolated six-way comparison. Default uses a scripted model, never a provider."""

import argparse
import hashlib
import json
import math
import os
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

from langchain_core.messages import AIMessage, SystemMessage, HumanMessage
from scripts.evaluate import DATASET_PATH, _metrics, _build_alert, sample_entries
from scripts.reference import graph as legacy
from scripts.reference.state import create_initial_state as legacy_state
from src.common.store import close_all_stores
from src.layer1.normalizer import normalize
from src.layer2.agent import run_agent
from src.layer2.graph import _run_tool, _render_state, _model_text
from src.layer2.llm import get_llm, get_model_names
from src.layer2.prompts import CONTROL_PROMPT
from src.layer2.scoring import compute_confidence, verdict_from_confidence, resolve_verdict, VALID_VERDICTS
from src.layer2.state import create_initial_state

MODES = ("rules", "llm", "fixed", "v3", "proposal", "v4")


class ScriptedModel:
    """Smoke fixture only: always proposes benign. Never inspects ground truth or command contents."""

    def invoke(self, messages: list) -> AIMessage:
        if messages[0].content == CONTROL_PROMPT:
            return AIMessage(content='{"verdict":"benign"}')
        view = json.loads(messages[1].content)
        done = view.get("tools_called") or [r["tool"] for r in view.get("observations", {}).values()]
        for action in ("check_gtfobins", "get_user_baseline"):
            if action not in done:
                return AIMessage(content=json.dumps({"action": action, "action_input": {}}))
        return AIMessage(
            content=json.dumps(
                {
                    "action": "final_answer",
                    "action_input": {
                        "verdict": "benign",
                        "supporting_evidence": ["E0", "E1"],
                        "contradicting_evidence": [],
                        "missing_evidence": [],
                        "uncertainty": "low",
                        "benign_hypothesis": "Demo normal use",
                        "malicious_hypothesis": "Demo possible misuse",
                        "justification": "Scripted proposal for plumbing test.",
                    },
                }
            )
        )


class Meter:
    """Count application-level invocations (SDK retries excluded)."""

    def __init__(self, model: Any):
        self.model = model
        self.calls = 0

    def invoke(self, messages: list) -> Any:
        self.calls += 1
        return self.model.invoke(messages)


def control(event: dict, mode: str, model: Meter) -> dict:
    """Fixed policies use the same local tools and supplied context for every case."""
    state = create_initial_state(event)
    if mode != "llm":
        for i, name in enumerate(
            ("check_gtfobins", "get_user_baseline", "get_process_tree", "query_wazuh_logs"), 1
        ):
            result, flags = _run_tool(name, {"query": event["command_clean"][:200]}, event)
            state["observations"][f"E{i}"] = {"tool": name, "result": result, "flags": sorted(flags)}
            state["evidence"].extend(sorted(flags))
            state["tool_attempts"].append(name)
    if mode == "rules":
        score = compute_confidence(state["evidence"])
        verdict = resolve_verdict(verdict_from_confidence(score), score, state["evidence"])
    else:
        text = _render_state(state)
        if mode == "llm":
            text = json.dumps(
                {"command": json.loads(text)["event"]["untrusted_command"], "source": event["source"]}
            )
        response = model.invoke([SystemMessage(content=CONTROL_PROMPT), HumanMessage(content=text)])
        verdict = json.loads(_model_text(response))["verdict"]
        if verdict not in VALID_VERDICTS:
            raise ValueError("Invalid control verdict")
    return {"verdict": verdict, "tool_attempts": state["tool_attempts"]}


def measure(event: dict, mode: str, model: Meter) -> dict:
    if mode == "v4":
        return run_agent(event, model=model)
    if mode == "v3":
        # Reference only, confined to this standalone benchmark and the bundled synthetic cases.
        with patch.object(legacy, "llm", model):
            r = legacy.graph.invoke(legacy_state(event), config={"recursion_limit": 35})
        tools = [i for i in r["history"] if "tool" in i]
        return {
            "verdict": r["verdict"],
            "tool_attempts": [i["tool"] for i in tools],
            "tool_failures": [i["tool"] for i in tools if "error" in i["result"]],
        }
    return control(event, mode, model)


def summarize(rows: list[dict]) -> dict:
    pairs = [(r["actual"], r["predicted"]) for r in rows]
    metrics = _metrics(pairs)
    n = len(pairs)
    resolved = (
        metrics["TP"]
        + metrics["TN"]
        + metrics["FP"]
        + sum(x == "malicious" and y == "benign" for x, y in pairs)
    )
    benign = sum(a == "benign" for a, _ in pairs)
    return {
        "Matrix": {
            truth: {prediction: pairs.count((truth, prediction)) for prediction in (*VALID_VERDICTS, "error")}
            for truth in ("benign", "malicious")
        },
        **metrics,
        "Cases": n,
        "Coverage": resolved / n,
        "Abstentions": sum(y == "investigate" for x, y in pairs),
        "FPR": metrics["FP"] / benign if benign else None,
        "ResolvedAccuracy": (metrics["TP"] + metrics["TN"]) / resolved if resolved else None,
        "BenignOnMalicious": sum(x == "malicious" and y == "benign" for x, y in pairs),
        "MeanModelCalls": statistics.mean(r["calls"] for r in rows),
        "ToolAttempts": sum(len(r["tools"]) for r in rows),
        "ToolFailures": sum(len(r["failed"]) for r in rows),
        "InvalidReferences": sum("unknown_evidence" in r["issues"] for r in rows),
        "RiskConflicts": sum("risk_conflict" in r["issues"] for r in rows),
        "P95ms": sorted(r["ms"] for r in rows)[math.ceil(0.95 * n) - 1],
        "MedianMs": statistics.median(r["ms"] for r in rows),
        "Consistency": statistics.mean(
            len({r["predicted"] for r in rows if r["case"] == case}) == 1
            for case in {r["case"] for r in rows}
        )
        if len({r["run"] for r in rows}) > 1
        else None,
    }


def compare(
    limit: int | None = None, seed: int = 42, runs: int = 1, provider: str = "mock", delay: float = 0
) -> dict:
    if runs < 1 or delay < 0 or provider not in ("mock", "groq", "gemini"):
        raise ValueError("invalid experiment configuration")
    raw = DATASET_PATH.read_bytes()
    entries = sample_entries(json.loads(raw), limit, seed)
    if not entries:
        raise ValueError("empty fixture")
    backend = ScriptedModel() if provider == "mock" else get_llm(only=provider)
    model_name = (
        "scripted-always-benign"
        if provider == "mock"
        else next(n for n in get_model_names() if n.startswith(provider + ":"))
    )
    rows = []
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(
            os.environ,
            {
                "LANGSMITH_TRACING": "false",
                "LANGCHAIN_TRACING_V2": "false",
                "PYTHON_DOTENV_DISABLED": "1",
                "ARIA_LOCAL_LOGS_ONLY": "1",
                "ARIA_DB_PATH": str(Path(tmp) / "cold.db"),
            },
        ),
    ):
        try:
            for run in range(1, runs + 1):
                for entry in entries:
                    case = hashlib.sha256(json.dumps([entry["user"], entry["command"]]).encode()).hexdigest()[
                        :16
                    ]
                    event = normalize(_build_alert(entry, case))
                    if not event:
                        raise ValueError("fixture cannot be normalized")
                    for mode in ("rules", "llm", "fixed", "v3", "v4"):
                        meter = Meter(backend)
                        start = time.perf_counter()
                        try:
                            result = measure(event, mode, meter)
                        except Exception as exc:
                            result = {"verdict": "error", "stop_reason": type(exc).__name__}
                        row = {
                            "case": case,
                            "run": run,
                            "mode": mode,
                            "actual": entry["ground_truth"],
                            "predicted": result["verdict"],
                            "calls": meter.calls,
                            "tools": result.get("tool_attempts", []),
                            "failed": result.get("tool_failures", []),
                            "issues": result.get("validation_issues", []),
                            "stop_reason": result.get("stop_reason"),
                            "ms": round((time.perf_counter() - start) * 1000, 3),
                        }
                        rows.append(row)
                        if mode == "v4":
                            proposal = result.get("proposed_verdict") or (
                                "error" if result["verdict"] == "error" else "investigate"
                            )
                            rows.append(dict(row, mode="proposal", predicted=proposal))
                        if meter.calls and delay:
                            time.sleep(delay)
        finally:
            close_all_stores()
    return {
        "provider": provider,
        "model": model_name,
        "synthetic_model": provider == "mock",
        "warning": "Scripted plumbing check only, no accuracy claim."
        if provider == "mock"
        else "Cold history; normalized fixture; no real Indexer.",
        "seed": seed,
        "runs": runs,
        "cases_per_run": len(entries),
        "dataset_sha256": hashlib.sha256(raw).hexdigest(),
        "summary": {m: summarize([r for r in rows if r["mode"] == m]) for m in MODES},
        "rows": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=["mock", "groq", "gemini"], default="mock")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--delay", type=float, default=0)
    parser.add_argument("--out", type=Path, default=Path("reports/comparison.json"))
    args = parser.parse_args()
    report = compare(args.limit, args.seed, args.runs, args.provider, args.delay)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(report["warning"])
    print("Provider", report["model"], "cases per run", report["cases_per_run"], "runs", report["runs"])
    for mode, s in report["summary"].items():
        print(
            f"{mode:10} errors={s['Errors']} review={s['Abstentions']} calls/case={s['MeanModelCalls']:.2f}",
            end=" ",
        )
        if not report["synthetic_model"]:
            print(f"F1={s['F1-Score']:.3f} coverage={s['Coverage']:.3f}", end="")
        print()
    print("Report:", args.out)


if __name__ == "__main__":
    main()
