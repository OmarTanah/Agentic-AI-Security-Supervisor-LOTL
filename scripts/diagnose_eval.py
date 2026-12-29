"""Offline diagnosis: what the tools actually receive and return. No API calls."""
import json
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()
os.environ["ARIA_LOCAL_LOGS_ONLY"] = "1"

from scripts.evaluate import _build_alert
from src.layer1.normalizer import normalize
from src.layer2.graph import _run_tool
from src.layer2.scoring import compute_confidence, flags_from_event, resolve_verdict

TOOLS = ("check_gtfobins", "get_user_baseline", "get_process_tree", "query_wazuh_logs")
DATA = json.loads(Path("tests/fixtures/lotl_aria_bench_100.json").read_text())


def pick(substr):
    for entry in DATA:
        if substr in entry["command"]:
            return entry
    return DATA[0]


for substr in ("crontab -l", "-exec /bin/sh"):
    entry = pick(substr)
    print("=" * 70)
    print("COMMAND:", entry["command"], "| truth:", entry["ground_truth"])
    print("dataset parent_process:", entry.get("parent_process"))
    alert = _build_alert(entry, "diag")
    print("alert:", json.dumps(alert))
    event = normalize(alert)
    if event is None:
        print("!! normalize() returned None -- Layer 1 filtered this event out")
        continue
    print("event keys:", sorted(event.keys()))
    for key in ("user", "binary", "host", "command_clean", "severity", "severity_reasons"):
        if key in event:
            print(f"  {key} = {event[key]!r}")
    print("  process =", event.get("process", "<ABSENT>"))

    evidence = list(flags_from_event(event))
    print("flags_from_event:", evidence)
    for name in TOOLS:
        try:
            result, flags = _run_tool(
                name, {"query": str(event.get("command_clean", ""))[:200]}, event
            )
            print(f"  {name}: flags={sorted(flags)}")
            print(f"    result={json.dumps(result, default=str)[:300]}")
            evidence.extend(sorted(flags))
        except Exception as exc:
            print(f"  {name}: RAISED {type(exc).__name__}: {exc}")

    unique = sorted(set(evidence))
    score = compute_confidence(set(unique))
    print("evidence:", unique)
    print("score:", score)
    print("resolve('malicious'):", resolve_verdict("malicious", score, unique))
    print("resolve('benign'):", resolve_verdict("benign", score, unique))