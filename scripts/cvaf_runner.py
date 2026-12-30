import os

os.environ["ARIA_DB_PATH"] = "data/cvaf/cvaf_audit.db"

import argparse
import json
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

CVAF_DIR = Path("data/cvaf")
DB_PATH = "data/cvaf/cvaf_audit.db"
INGEST_PATH = CVAF_DIR / "cvaf_ingest.json"
FULL_EVENTS_PATH = CVAF_DIR / "cvaf_full_events.json"
RESULTS_PATH = CVAF_DIR / "cvaf_results.json"
PARTIAL_RESULTS_PATH = CVAF_DIR / "cvaf_results_partial.json"
EXPECTED_INGEST = 78947
EXPECTED_FULL = 30
MALICIOUS_COUNT = 15
BENIGN_COUNT = 15


def sort_events_by_ts(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort normalized events by ts, falling back to timestamp when needed."""
    def event_ts(event: dict[str, Any]) -> float:
        value = event.get("ts")
        if value is None:
            value = event.get("timestamp")
        if value is None:
            raise ValueError("Event is missing ts and timestamp")
        return float(value)

    return sorted(events, key=event_ts)


def calculate_metrics(results: list[dict[str, Any]]) -> dict[str, int | float]:
    """Calculate pilot-compatible metrics, keeping investigate out of FN."""
    true_positive = sum(
        row["label"] == "malicious" and row["verdict"] == "malicious" for row in results
    )
    true_negative = sum(
        row["label"] == "benign" and row["verdict"] == "benign" for row in results
    )
    false_positive = sum(
        row["label"] == "benign" and row["verdict"] == "malicious" for row in results
    )
    false_negative = sum(
        row["label"] == "malicious" and row["verdict"] == "benign" for row in results
    )
    unresolved = sum(row["verdict"] == "investigate" for row in results)
    precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0
    recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    return {
        "TP": true_positive,
        "TN": true_negative,
        "FP": false_positive,
        "FN": false_negative,
        "unresolved": unresolved,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "coverage": (true_positive + true_negative) / EXPECTED_FULL,
        "abstention_rate": unresolved / EXPECTED_FULL,
        "benign_on_malicious": true_negative / BENIGN_COUNT,
    }


def is_rate_limit(result: dict[str, Any]) -> bool:
    """Return whether the agent explicitly reported an HTTP 429 provider response."""
    return result.get("stop_reason") == "provider_rate_limit"


def _read_events(path: Path, expected_count: int, kind: str) -> list[dict[str, Any]]:
    """Read and validate one JSON event collection."""
    events = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(events, list):
        raise ValueError(f"{path} must contain a JSON list")
    if len(events) != expected_count:
        raise RuntimeError(f"Expected {expected_count} {kind} events, found {len(events)}")
    return sort_events_by_ts(events)


def _normalize_agent_result(result: Any) -> dict[str, Any]:
    """Ensure every case result has a usable verdict and stop reason."""
    if not isinstance(result, dict):
        return {
            "verdict": "error",
            "stop_reason": "invalid_agent_result",
            "validation_issues": [],
        }
    if not result.get("verdict"):
        result["verdict"] = "error"
    if not result.get("stop_reason"):
        result["stop_reason"] = "missing_stop_reason"
    return result


def _evaluate_case(
    run_agent: Callable[[dict[str, Any]], dict[str, Any]], event: dict[str, Any]
) -> dict[str, Any]:
    """Run one event through Layer 2 and turn thrown errors into explicit outcomes."""
    try:
        result = run_agent(event)
    except Exception as error:
        result = {
            "verdict": "error",
            "stop_reason": f"runner_exception_{type(error).__name__}",
            "validation_issues": [],
        }
    return _normalize_agent_result(result)


def main() -> int:
    """Ingest CVAF baselines, evaluate the 30-event set, and save metrics/results."""
    parser = argparse.ArgumentParser(description="Run the CVAF two-phase agent evaluation")
    parser.add_argument("--delay", type=float, default=30, help="Seconds between evaluation events")
    args = parser.parse_args()
    if args.delay < 0:
        parser.error("--delay must be non-negative")

    CVAF_DIR.mkdir(parents=True, exist_ok=True)
    Path(DB_PATH).unlink(missing_ok=True)
    ingest_events = _read_events(INGEST_PATH, EXPECTED_INGEST, "ingest")
    full_events = _read_events(FULL_EVENTS_PATH, EXPECTED_FULL, "full")

    from src.common.store import Store

    ingest_started = time.perf_counter()
    store = Store()
    try:
        for event in ingest_events:
            store.save_event(event, now=event["ts"])
    finally:
        store.close()
    ingest_elapsed = time.perf_counter() - ingest_started
    print(f"ingest: {len(ingest_events)} rows saved", flush=True)
    print(f"ingest elapsed: {ingest_elapsed:.1f}s", flush=True)
    if ingest_elapsed > 300:
        print("WARN: ingest slow", flush=True)

    connection = sqlite3.connect(DB_PATH)
    try:
        event_count = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        print("events rows:", event_count, flush=True)
        for uid in ("1004", "1005", "1006"):
            user_count = connection.execute(
                "SELECT COUNT(*) FROM events WHERE user=?", (uid,)
            ).fetchone()[0]
            print(f"user {uid}: {user_count} rows", flush=True)
    finally:
        connection.close()
    if event_count != EXPECTED_INGEST:
        print("ABORT: ingest incomplete", flush=True)
        return 1

    from src.layer2.agent import run_agent
    from src.layer2.llm import get_model_names

    model_names = get_model_names()
    print("models:", model_names, flush=True)
    if not model_names:
        print("ABORT: no configured LLM providers", flush=True)
        return 1

    results: list[dict[str, Any]] = []
    repeated_rate_limit = False
    for index, event in enumerate(full_events, start=1):
        result = _evaluate_case(run_agent, event)
        if is_rate_limit(result):
            print(f"HTTP 429 on case {index}; retrying once after 60 seconds", flush=True)
            time.sleep(60)
            result = _evaluate_case(run_agent, event)
            repeated_rate_limit = is_rate_limit(result)

        row = {
            "label": event["ground_truth"],
            "verdict": result.get("verdict", "error"),
            "stop_reason": result.get("stop_reason", "missing_stop_reason"),
            "validation_issues": result.get("validation_issues"),
            "risk_score": result.get("risk_score"),
            "proposed_verdict": result.get("proposed_verdict"),
            "command": event.get("command_clean"),
            "source_file": event.get("source_file"),
        }
        results.append(row)
        PARTIAL_RESULTS_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
        command = str(row["command"] or "")
        print(
            f"[{index}/{EXPECTED_FULL}] {command[:60]} -> verdict={row['verdict']} "
            f"stop={row['stop_reason']} issues={row['validation_issues']}",
            flush=True,
        )

        if repeated_rate_limit:
            print("ABORT: consecutive HTTP 429 responses; saved partial results", flush=True)
            return 1
        time.sleep(args.delay)

    RESULTS_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    PARTIAL_RESULTS_PATH.unlink(missing_ok=True)
    metrics = calculate_metrics(results)
    print("\nmetric                 value", flush=True)
    for key, value in metrics.items():
        rendered = f"{value:.4f}" if isinstance(value, float) else str(value)
        print(f"{key:<22} {rendered}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
