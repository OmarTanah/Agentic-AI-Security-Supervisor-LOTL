import os

os.environ["ARIA_DB_PATH"] = "data/pilot/pilot_audit.db"

import argparse
import json
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

DB_PATH = "data/pilot/pilot_audit.db"
PILOT_DIR = Path("data/pilot")
INGEST_PATH = PILOT_DIR / "pilot_ingest.json"
FULL_EVENTS_PATH = PILOT_DIR / "pilot_full_events.json"
EXPECTED_INGEST = 410
EXPECTED_FULL = 20


def sort_events_by_ts(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort normalized events by ts, falling back to timestamp when needed."""
    def event_ts(event: dict[str, Any]) -> float:
        value = event.get("ts")
        if value is None:
            value = event.get("timestamp")
        return float(value)

    return sorted(events, key=event_ts)


def calculate_metrics(results: list[dict[str, Any]]) -> dict[str, int | float]:
    """Calculate pilot metrics using the fixed 20-event evaluation denominator."""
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
        "benign_on_malicious": true_negative / 10,
    }


def is_rate_limit(result: dict[str, Any]) -> bool:
    """Return whether the agent explicitly reported an HTTP 429 provider response."""
    return result.get("stop_reason") == "provider_rate_limit"


def load_partial_results(
    path: Path, events: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Load a saved prefix only when its labels and commands match the current input."""
    if not path.exists():
        return []
    results = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(results, list) or len(results) > len(events):
        raise ValueError("Partial results do not match the current events")
    for result, event in zip(results, events):
        if (
            not isinstance(result, dict)
            or result.get("label") != event.get("ground_truth")
            or result.get("command") != event.get("command_clean")
        ):
            raise ValueError("Partial results prefix does not match the current events")
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the two-phase LOTL pilot evaluation")
    parser.add_argument("--delay", type=float, default=15, help="Seconds between evaluation events")
    args = parser.parse_args()
    if args.delay < 0:
        parser.error("--delay must be non-negative")

    PILOT_DIR.mkdir(parents=True, exist_ok=True)
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    root_path = str(Path(__file__).resolve().parents[1])
    if root_path not in sys.path:
        sys.path.insert(0, root_path)

    ingest_events = sort_events_by_ts(json.loads(INGEST_PATH.read_text(encoding="utf-8")))
    full_events = sort_events_by_ts(json.loads(FULL_EVENTS_PATH.read_text(encoding="utf-8")))
    if len(ingest_events) != EXPECTED_INGEST:
        raise RuntimeError(f"Expected {EXPECTED_INGEST} ingest events, found {len(ingest_events)}")
    if len(full_events) != EXPECTED_FULL:
        raise RuntimeError(f"Expected {EXPECTED_FULL} full events, found {len(full_events)}")

    from src.common.store import Store

    store = Store()
    try:
        for event in ingest_events:
            store.save_event(event, now=event["ts"])
    finally:
        store.close()
    print(f"ingest: {len(ingest_events)} rows saved", flush=True)

    connection = sqlite3.connect(DB_PATH)
    try:
        event_count = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        user_count = connection.execute(
            "SELECT COUNT(*) FROM events WHERE user='1000'"
        ).fetchone()[0]
    finally:
        connection.close()
    print("events rows:", event_count, flush=True)
    print("events user=1000:", user_count, flush=True)
    if event_count != EXPECTED_INGEST:
        print("ABORT: ingest incomplete", flush=True)
        return

    from src.layer2.agent import run_agent

    partial_results_path = PILOT_DIR / "pilot_results_partial.json"
    results = load_partial_results(partial_results_path, full_events)
    for index, row in enumerate(results, start=1):
        command = str(row.get("command") or "")
        print(
            f"[{index}/{EXPECTED_FULL}] {command[:60]} -> verdict={row.get('verdict')} "
            f"stop={row.get('stop_reason')} issues={row.get('validation_issues')}",
            flush=True,
        )
    repeated_rate_limit = False
    for index, event in enumerate(full_events[len(results):], start=len(results) + 1):
        try:
            result = run_agent(event)
        except Exception as error:
            result = {
                "verdict": "error",
                "stop_reason": f"runner_exception_{type(error).__name__}",
                "validation_issues": [],
            }
        if not isinstance(result, dict):
            result = {
                "verdict": "error",
                "stop_reason": "invalid_agent_result",
                "validation_issues": [],
            }
        if not result.get("verdict"):
            result["verdict"] = "error"
        if not result.get("stop_reason"):
            result["stop_reason"] = "missing_stop_reason"

        if is_rate_limit(result):
            print(f"HTTP 429 on case {index}; retrying once after 60 seconds", flush=True)
            time.sleep(60)
            try:
                result = run_agent(event)
            except Exception as error:
                result = {
                    "verdict": "error",
                    "stop_reason": f"runner_exception_{type(error).__name__}",
                    "validation_issues": [],
                }
            if not isinstance(result, dict):
                result = {
                    "verdict": "error",
                    "stop_reason": "invalid_agent_result",
                    "validation_issues": [],
                }
            if not result.get("verdict"):
                result["verdict"] = "error"
            if not result.get("stop_reason"):
                result["stop_reason"] = "missing_stop_reason"
            repeated_rate_limit = is_rate_limit(result)

        row = {
            "label": event["ground_truth"],
            "verdict": result.get("verdict", "error"),
            "stop_reason": result.get("stop_reason", "missing_stop_reason"),
            "validation_issues": result.get("validation_issues"),
            "risk_score": result.get("risk_score"),
            "proposed_verdict": result.get("proposed_verdict"),
            "command": event.get("command_clean"),
        }
        results.append(row)
        partial_results_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
        command = str(row["command"] or "")
        print(
            f"[{index}/{EXPECTED_FULL}] {command[:60]} -> verdict={row['verdict']} "
            f"stop={row['stop_reason']} issues={row['validation_issues']}",
            flush=True,
        )

        if repeated_rate_limit:
            print("ABORT: consecutive HTTP 429 responses; saved partial results", flush=True)
            break
        time.sleep(args.delay)

    if repeated_rate_limit:
        return

    (PILOT_DIR / "pilot_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    partial_results_path.unlink(missing_ok=True)
    metrics = calculate_metrics(results)
    print("\nmetric                 value", flush=True)
    for key, value in metrics.items():
        rendered = f"{value:.4f}" if isinstance(value, float) else str(value)
        print(f"{key:<22} {rendered}", flush=True)


if __name__ == "__main__":
    main()
