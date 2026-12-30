"""Build normalized CVAF baseline-ingest and full-context event subsets."""

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.layer1.normalizer import normalize
from src.layer1.process_context import ProcessTracker

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BATCH = (
    Path.home()
    / "Downloads"
    / "cvaf-ds-v2"
    / "CVAF-DS-v2"
    / "data"
    / "ubuntu"
    / "20261017T123430Z_day1"
)
ATTACK_SCENARIOS = ("S02", "S04", "S05", "S09", "S14")
AUDIT_RE = re.compile(r"type=(\w+) msg=audit\(([0-9.]+):(\d+)\):\s*(.*)$")
KV_RE = re.compile(r'(?<![\w.])([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|(\S+))')
PROCTITLE_RE = re.compile(r"(?:^|\s)proctitle=(?:\"([^\"]*)\"|(\S+))")


def decode_audit_value(value: str) -> str:
    """Decode auditd's hex-encoded values, replacing NUL separators with spaces."""
    if len(value) % 2 == 0 and value and re.fullmatch(r"[0-9A-Fa-f]+", value):
        try:
            return bytes.fromhex(value).replace(b"\x00", b" ").decode("utf-8", "replace")
        except ValueError:
            pass
    return value


def parse_audit_line(line: str, host: str, source_file: Path) -> dict[str, Any] | None:
    """Parse one raw audit line and retain its source location."""
    match = AUDIT_RE.match(line)
    if match is None:
        return None
    record_type, timestamp, serial, body = match.groups()
    fields: dict[str, str] = {}
    for field_match in KV_RE.finditer(body):
        key, quoted, bare = field_match.groups()
        fields[key] = quoted if quoted is not None else bare
    return {
        "type": record_type,
        "ts": float(timestamp),
        "timestamp_key": timestamp,
        "serial": serial,
        "body": body,
        "fields": fields,
        "host": host,
        "source_file": str(source_file.resolve()),
        "raw": line.rstrip("\n"),
    }


def _read_labels(batch: Path) -> dict[tuple[str, str, str, str], tuple[str, str]]:
    """Load per-event labels keyed by host, log file, timestamp, and serial."""
    labels: dict[tuple[str, str, str, str], tuple[str, str]] = {}
    labels_path = batch / "labels_v2.csv"
    with labels_path.open(newline="", encoding="utf-8") as file:
        for row in csv.DictReader(file):
            key = (row["host"], row["file"], row["timestamp"], row["serial"])
            value = (row["tag"], row["run_id"])
            prior = labels.setdefault(key, value)
            if prior != value:
                raise ValueError(f"Conflicting labels for {key}: {prior} vs {value}")
    return labels


def _record_key(record: dict[str, Any]) -> tuple[str, str, str, str]:
    """Return a stable event identity that remains unique across serial resets."""
    return (
        record["host"],
        record["source_file"],
        record.get("timestamp_key", str(record["ts"])),
        record["serial"],
    )


def _read_records(
    batch: Path, labels: dict[tuple[str, str, str, str], tuple[str, str]]
) -> list[dict[str, Any]]:
    """Group all raw records from both hosts and attach their labels and command data."""
    records: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for log_dir in sorted(batch.glob("raw_audit*")):
        if not log_dir.is_dir():
            continue
        host = "victim" if log_dir.name == "raw_audit" else log_dir.name.removeprefix("raw_audit_")
        for source_file in sorted(log_dir.glob("audit.log*")):
            if source_file.suffix == ".tar":
                continue
            with source_file.open(errors="replace", encoding="utf-8") as file:
                for line in file:
                    parsed = parse_audit_line(line, host, source_file)
                    if parsed is None:
                        continue
                    label_key = (
                        host,
                        source_file.name,
                        parsed["timestamp_key"],
                        parsed["serial"],
                    )
                    label = labels.get(label_key)
                    if label is None:
                        raise ValueError(f"Missing label for audit record {label_key}")
                    event_key = (
                        host,
                        parsed["source_file"],
                        parsed["timestamp_key"],
                        parsed["serial"],
                    )
                    record = records.get(event_key)
                    if record is None:
                        record = {
                            "host": host,
                            "source_file": parsed["source_file"],
                            "timestamp_key": parsed["timestamp_key"],
                            "serial": parsed["serial"],
                            "ts": parsed["ts"],
                            "tag": label[0],
                            "run_id": label[1],
                            "syscall": None,
                            "argv": [],
                            "proctitle": "",
                            "raw_lines": [],
                        }
                        records[event_key] = record
                    elif record["source_file"] != parsed["source_file"]:
                        raise ValueError(
                            f"Audit serial reused across files on {host}: {parsed['serial']}"
                        )
                    elif (record["tag"], record["run_id"]) != label:
                        raise ValueError(f"Conflicting labels for audit event {label_key}")
                    record["ts"] = min(record["ts"], parsed["ts"])
                    record["raw_lines"].append(parsed["raw"])
                    fields = parsed["fields"]
                    if parsed["type"] == "SYSCALL":
                        record["syscall"] = {
                            field: fields.get(field)
                            for field in ("pid", "ppid", "exe", "comm", "uid", "auid", "syscall")
                        }
                    elif parsed["type"] == "EXECVE" and not record["argv"]:
                        argc = int(fields.get("argc", "0")) if fields.get("argc", "").isdigit() else 0
                        record["argv"] = [
                            decode_audit_value(fields[f"a{index}"])
                            for index in range(argc)
                            if f"a{index}" in fields
                        ]
                    elif parsed["type"] == "PROCTITLE":
                        title = PROCTITLE_RE.search(parsed["body"])
                        if title:
                            record["proctitle"] = decode_audit_value(
                                title.group(1) if title.group(1) is not None else title.group(2)
                            )

    result = []
    for record in records.values():
        if record["syscall"] is None:
            continue
        if not record["argv"] and record["proctitle"]:
            record["argv"] = record["proctitle"].split()
        record["command_raw"] = " ".join(record["argv"]).strip()
        if record["command_raw"]:
            result.append(record)
    return result


def _event_id(record: dict[str, Any]) -> str:
    """Create a stable event identifier from host and raw audit identity."""
    material = (
        f"{record['host']}|{record.get('timestamp_key', record['ts'])}|{record['serial']}"
    ).encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:16]


def normalize_record(
    record: dict[str, Any], tag: str, include_source_file: bool = False
) -> dict[str, Any]:
    """Normalize one parsed audit event and attach stable CVAF label fields."""
    syscall = record["syscall"] or {}
    argv = record["argv"]
    execve = {"argc": str(len(argv))}
    execve.update({f"a{index}": value for index, value in enumerate(argv)})
    audit = {
        "id": f"{record.get('timestamp_key', record['ts'])}:{record['serial']}",
        "pid": syscall.get("pid"),
        "ppid": syscall.get("ppid"),
        "exe": syscall.get("exe"),
        "comm": syscall.get("comm"),
        "uid": syscall.get("uid"),
        "auid": syscall.get("auid"),
        "execve": execve,
    }
    alert = {
        "id": _event_id(record),
        "timestamp": record["ts"],
        "agent": {"name": record["host"], "id": record["host"]},
        "data": {"audit": audit},
        "full_log": "\n".join(record["raw_lines"]),
    }
    normalized = normalize(alert)
    if normalized is None:
        raise ValueError(f"Audit event has no command: {record['host']}:{record['serial']}")

    label = "malicious" if tag == "attack" else "benign" if tag == "benign" else tag
    event = {
        "event_id": _event_id(record),
        "timestamp": record["ts"],
        "ts": record["ts"],
        "host": normalized["host"],
        "user": str(syscall["auid"]) if syscall.get("auid") is not None else "unknown",
        "binary": normalized["binary"],
        "command_raw": normalized["command_raw"],
        "command_clean": normalized["command_clean"],
        "source": "auditd",
        "severity": normalized["severity"],
        "ground_truth": label,
    }
    if include_source_file:
        event["source_file"] = record["source_file"]
        event["audit_serial"] = record["serial"]
    return event


def _attack_priority(record: dict[str, Any]) -> int:
    """Prefer a scenario's defining command over setup and shell wrapper events."""
    command = record["command_raw"].lower()
    executable = str((record.get("syscall") or {}).get("exe") or "").lower()
    scenario = record.get("scenario")
    indicators_by_scenario = {
        "S02": ("sudo", "su "),
        "S04": ("/etc/shadow", "shadow"),
        "S05": ("useradd", "adduser", "usermod", "passwd"),
        "S09": ("ssh", "scp", "sftp"),
        "S14": ("truncate", "shred", "/var/log", "auth.log", "syslog"),
    }
    indicators = indicators_by_scenario.get(scenario, ()) if isinstance(scenario, str) else ()
    return sum(token in command or token in executable for token in indicators)


def select_full_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Select three attack events per scenario and five benign events per session."""
    attack_by_scenario: dict[str, list[dict[str, Any]]] = defaultdict(list)
    benign_by_run: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        if record["tag"] == "attack" and record.get("scenario") in ATTACK_SCENARIOS:
            attack_by_scenario[record["scenario"]].append(record)
        elif record["tag"] == "benign":
            benign_by_run[record["run_id"]].append(record)

    selected: list[dict[str, Any]] = []
    for scenario in ATTACK_SCENARIOS:
        candidates = sorted(
            attack_by_scenario[scenario],
            key=lambda row: (-_attack_priority(row), row["ts"], row["host"], row["serial"]),
        )
        selected_scenario: list[dict[str, Any]] = []
        seen_runs: set[str] = set()
        for candidate in candidates:
            if candidate["run_id"] not in seen_runs:
                selected_scenario.append(candidate)
                seen_runs.add(candidate["run_id"])
            if len(selected_scenario) == 3:
                break
        if len(selected_scenario) < 3:
            used = {_record_key(row) for row in selected_scenario}
            selected_scenario.extend(
                row
                for row in candidates
                if _record_key(row) not in used
            )
            selected_scenario = selected_scenario[:3]
        if len(selected_scenario) != 3:
            raise ValueError(f"Expected three attack events for {scenario}")
        selected.extend(selected_scenario)

    benign_runs = sorted(benign_by_run)
    if not benign_runs:
        raise ValueError("No benign sessions found")
    per_run, remainder = divmod(15, len(benign_runs))
    for run_index, run_id in enumerate(benign_runs):
        candidates = sorted(
            benign_by_run[run_id], key=lambda row: (row["ts"], row["host"], row["serial"])
        )
        count = per_run + (run_index < remainder)
        if len(candidates) < count:
            raise ValueError(f"Not enough benign events in session {run_id}")
        for index in range(count):
            position = min(
                len(candidates) - 1,
                int((index + 0.5) * len(candidates) / count),
            )
            selected.append(candidates[position])

    return sorted(selected, key=lambda row: (row["ts"], row["host"], row["serial"]))


def _tracker_alert(record: dict[str, Any]) -> dict[str, Any]:
    """Build the minimal alert shape ProcessTracker needs for one syscall."""
    syscall = record["syscall"] or {}
    return {
        "id": _event_id(record),
        "agent": {"name": record["host"], "id": record["host"]},
        "data": {
            "audit": {
                "id": f"{record.get('timestamp_key', record['ts'])}:{record['serial']}",
                "pid": syscall.get("pid"),
                "ppid": syscall.get("ppid"),
                "exe": syscall.get("exe"),
                "comm": syscall.get("comm"),
                "uid": syscall.get("uid"),
                "auid": syscall.get("auid"),
            }
        },
        "full_log": "\n".join(record["raw_lines"]),
    }


def _build_full_events(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Reconstruct selected event process chains from every syscall in the batch."""
    selected = select_full_records(records)
    selected_by_key = {_record_key(record): record for record in selected}
    tracker = ProcessTracker()
    full_events: list[dict[str, Any]] = []
    for record in sorted(records, key=lambda row: (row["ts"], row["host"], row["serial"])):
        tracker.observe(_tracker_alert(record), now=record["ts"])
        key = _record_key(record)
        if key not in selected_by_key:
            continue
        event = normalize_record(record, record["tag"], include_source_file=True)
        context_event = {
            **event,
            "audit_serial": f"{record.get('timestamp_key', record['ts'])}:{record['serial']}",
        }
        context = tracker.context_for(context_event, now=record["ts"])
        if not context:
            raise RuntimeError(f"No process context for {record['host']}:{record['serial']}")
        process = {
            field: context.get(field)
            for field in ("pid", "ppid", "exe", "comm", "uid", "auid", "chain")
        }
        if not process["chain"]:
            raise RuntimeError(f"No parent chain for {record['host']}:{record['serial']}")
        event["process"] = process
        full_events.append(event)
    return full_events


def main() -> None:
    """Build the two CVAF JSON datasets at the requested output directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", type=Path, default=DEFAULT_BATCH)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "data" / "cvaf")
    args = parser.parse_args()
    batch = args.batch.expanduser().resolve()
    if not batch.is_dir():
        raise FileNotFoundError(f"CVAF batch directory does not exist: {batch}")

    labels = _read_labels(batch)
    records = _read_records(batch, labels)
    ground_truth_path = batch / "ground_truth_v2.jsonl"
    ground_truth = [
        json.loads(line)
        for line in ground_truth_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    scenarios = {run["run_id"]: run.get("scenario") for run in ground_truth}
    for record in records:
        record["scenario"] = scenarios.get(record["run_id"])

    ingest = [
        normalize_record(record, record["tag"])
        for record in records
        if record["tag"] in {"benign", "background"}
    ]
    ingest.sort(key=lambda row: (row["timestamp"], row["host"], row["event_id"]))
    full_events = _build_full_events(records)

    if len(ingest) <= 1000:
        raise RuntimeError(f"Expected over 1000 ingest events, found {len(ingest)}")
    if len(full_events) != 30:
        raise RuntimeError(f"Expected 30 full events, found {len(full_events)}")
    if Counter(row["ground_truth"] for row in full_events) != {
        "malicious": 15,
        "benign": 15,
    }:
        raise RuntimeError("Full events do not contain 15 malicious and 15 benign labels")
    if len({row["user"] for row in full_events}) < 3:
        raise RuntimeError("Full events contain fewer than three distinct users")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "cvaf_ingest.json").write_text(
        json.dumps(ingest, indent=2), encoding="utf-8"
    )
    (args.output_dir / "cvaf_full_events.json").write_text(
        json.dumps(full_events, indent=2), encoding="utf-8"
    )
    print(f"wrote {len(ingest)} ingest events and {len(full_events)} full events")


if __name__ == "__main__":
    main()
