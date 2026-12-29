"""Evaluate Layer 2 verdicts against the command dataset (normalizer -> agent)."""

import argparse
import json
import os
import random
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT_PATH = Path(__file__).resolve().parents[1]
if str(ROOT_PATH) not in sys.path:
    sys.path.insert(0, str(ROOT_PATH))

from src.common.store import close_all_stores
from src.layer1.normalizer import normalize
from src.layer2.agent import run_agent
from src.layer2.llm import get_model_names


DATASET_PATH = ROOT_PATH / "tests" / "fixtures" / "evaluation_dataset.json"
UNRESOLVED = ("investigate", "error")


def _metrics(results: list[tuple[str, str]]) -> dict[str, float | int]:
    """Calculate confusion-matrix counts and metrics.

    FN = every malicious case not judged "malicious"; FP = every benign case judged "malicious".
    "investigate" and "error" verdicts are counted separately as Unresolved.
    Accuracy = (TP + TN) / all cases, so an unresolved case always counts as a miss.
    """
    true_positives = sum(actual == predicted == "malicious" for actual, predicted in results)
    true_negatives = sum(actual == predicted == "benign" for actual, predicted in results)
    false_positives = sum(actual == "benign" and predicted == "malicious" for actual, predicted in results)
    false_negatives = sum(actual == "malicious" and predicted != "malicious" for actual, predicted in results)
    unresolved = sum(predicted in UNRESOLVED for _, predicted in results)
    errors = sum(predicted == "error" for _, predicted in results)
    precision = (
        true_positives / (true_positives + false_positives) if true_positives + false_positives else 0.0
    )
    recall = true_positives / (true_positives + false_negatives) if true_positives + false_negatives else 0.0
    f1_score = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    accuracy = (true_positives + true_negatives) / len(results) if results else 0.0
    return {
        "TP": true_positives,
        "TN": true_negatives,
        "FP": false_positives,
        "FN": false_negatives,
        "Unresolved": unresolved,
        "Errors": errors,
        "Precision": precision,
        "Recall": recall,
        "F1-Score": f1_score,
        "Accuracy": accuracy,
    }


def _print_metrics(title: str, metrics: dict[str, float | int]) -> None:
    print(f"\n{title}:")
    for name in (
        "TP",
        "TN",
        "FP",
        "FN",
        "Unresolved",
        "Errors",
        "Accuracy",
        "Precision",
        "Recall",
        "F1-Score",
    ):
        value = metrics[name]
        print(f"{name}: {value:.4f}" if isinstance(value, float) else f"{name}: {value}")


def _build_alert(entry: dict[str, str], alert_id: str) -> dict[str, Any]:
    """Raw alert in the same shape Wazuh produces; no severity and no label is included.

    A command that starts with "sudo " arrives like a sudo-decoder alert (the decoder drops the word
    "sudo"); every other command arrives like an auditd EXECVE alert.
    """
    command = entry["command"]
    alert: dict[str, Any] = {
        "id": alert_id,
        "agent": {"name": "evaluation-host"},
        "data": {"srcuser": entry["user"]},
    }
    if command.startswith("sudo "):
        alert["data"]["command"] = command[len("sudo ") :].strip()
    else:
        alert["data"]["audit"] = {"execve": {"a0": command}}
    alert["decoder"] = {"name": "sudo" if command.startswith("sudo ") else "auditd"}
    return alert


def sample_entries(entries: list[dict], limit: int | None, seed: int) -> list[dict]:
    """Deterministic interleaving, including for prefixes of the class-sorted V3 fixture."""
    if limit is not None and limit <= 0:
        raise ValueError("limit must be positive")
    rng = random.Random(seed)
    buckets = [[e for e in entries if e["ground_truth"] == label] for label in ("benign", "malicious")]
    if sum(map(len, buckets)) != len(entries):
        raise ValueError("unknown label")
    for bucket in buckets:
        rng.shuffle(bucket)
    ordered = []
    while any(buckets):
        for bucket in buckets:
            if bucket:
                ordered.append(bucket.pop())
    return ordered[:limit]


def _run_once(entries: list[dict[str, str]], run_number: int, delay: float) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    for index, entry in enumerate(entries, start=1):
        # A raw alert only: no severity or label is passed, the normalizer computes everything.
        event = normalize(_build_alert(entry, f"eval-{run_number}-{index}"))

        result = run_agent(event) if event is not None else {}
        verdict = str(result.get("verdict", "error"))

        print("Stop reason:", result.get("stop_reason"))
        print("Risk score:", result.get("risk_score"))
        print("Proposed verdict:", result.get("proposed_verdict"))
        print("Validation issues:", result.get("validation_issues"))
        print("Tool failures:", result.get("tool_failures"))
        
        results.append((entry["ground_truth"], verdict))
        status = "Correct" if verdict == entry["ground_truth"] else "Incorrect"
        print(
            f"[run {run_number}][{index}/{len(entries)}] {entry['command']} -> Verdict: {verdict} ({status})"
        )
        if index < len(entries):
            time.sleep(delay)
    return results


def evaluate(
    dataset_path: Path = DATASET_PATH, limit: int | None = None, delay: float = 0.0, runs: int = 1
) -> dict[str, Any]:
    """Run the agent `runs` times over the dataset on a throw-away SQLite database."""
    with dataset_path.open(encoding="utf-8") as dataset_file:
        dataset: list[dict[str, str]] = json.load(dataset_file)
    entries = sample_entries(dataset, limit, 42)
    print(f"Models (primary, fallback): {', '.join(get_model_names())}")
    print(f"Dataset: {len(entries)} commands, {runs} run(s)")

    all_metrics: list[dict[str, float | int]] = []
    if runs < 1 or delay < 0 or not get_model_names():
        raise ValueError("Provide a model key, runs >= 1 and delay >= 0. Offline: python -m scripts.compare")
    prior_local = os.environ.get("ARIA_LOCAL_LOGS_ONLY")
    os.environ["ARIA_LOCAL_LOGS_ONLY"] = "1"
    previous_db = os.environ.get("ARIA_DB_PATH")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
        os.environ["ARIA_DB_PATH"] = str(Path(temp_dir) / "evaluation.db")
        try:
            for run_number in range(1, runs + 1):
                metrics = _metrics(_run_once(entries, run_number, delay))
                _print_metrics(f"Run {run_number} metrics", metrics)
                all_metrics.append(metrics)
        finally:
            if prior_local is None:
                os.environ.pop("ARIA_LOCAL_LOGS_ONLY", None)
            else:
                os.environ["ARIA_LOCAL_LOGS_ONLY"] = prior_local
            close_all_stores()  # Windows cannot delete the temporary directory while the database is open
            if previous_db is None:
                os.environ.pop("ARIA_DB_PATH", None)
            else:
                os.environ["ARIA_DB_PATH"] = previous_db

    summary: dict[str, Any] = {"runs": all_metrics}
    print("\nMean +/- std over runs:")
    for name in ("Accuracy", "Precision", "Recall", "F1-Score", "Unresolved"):
        values = [float(metrics[name]) for metrics in all_metrics]
        summary[name] = {"mean": statistics.mean(values), "std": statistics.pstdev(values)}
        print(f"{name}: {summary[name]['mean']:.4f} +/- {summary[name]['std']:.4f}")
    return summary


def main() -> None:
    for stream in (sys.stdout, sys.stderr):  # a Windows console may not be able to print every character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset",
        type=Path,
        default=DATASET_PATH,
        help="Path to the JSON dataset file (default: tests/fixtures/evaluation_dataset.json)",
    )
    parser.add_argument("--limit", type=int, help="Evaluate a seeded stratified sample")
    parser.add_argument("--delay", type=float, default=0.0, help="Seconds between cases (default: 0)")
    parser.add_argument("--runs", type=int, default=1, help="Number of repetitions (default: 1)")
    args = parser.parse_args()
    evaluate(dataset_path=args.dataset, limit=args.limit, delay=args.delay, runs=args.runs)


if __name__ == "__main__":
    main()
