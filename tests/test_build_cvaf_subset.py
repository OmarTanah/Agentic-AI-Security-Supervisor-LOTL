from collections import Counter

from scripts.build_cvaf_subset import (
    decode_audit_value,
    normalize_record,
    parse_audit_line,
    select_full_records,
)


def test_decode_audit_value_decodes_hex_and_preserves_plain_text():
    assert decode_audit_value("62617368002d63") == "bash -c"
    assert decode_audit_value("bash") == "bash"


def test_parse_audit_line_preserves_quoted_fields_and_timestamp(tmp_path):
    source = tmp_path / "audit.log"
    parsed = parse_audit_line(
        'type=SYSCALL msg=audit(12.5:9): pid=42 ppid=1 auid=1002 '
        'exe="/usr/bin/bash" comm="bash"',
        "victim",
        source,
    )

    assert parsed is not None
    assert parsed["ts"] == 12.5
    assert parsed["timestamp_key"] == "12.5"
    assert parsed["serial"] == "9"
    assert parsed["fields"]["auid"] == "1002"
    assert parsed["fields"]["exe"] == "/usr/bin/bash"


def test_normalize_record_uses_raw_auid_and_deterministic_event_id(tmp_path):
    record = {
        "host": "victim",
        "source_file": str(tmp_path / "audit.log"),
        "serial": "9",
        "ts": 12.5,
        "syscall": {
            "pid": "42",
            "ppid": "1",
            "exe": "/usr/bin/id",
            "comm": "id",
            "uid": "1002",
            "auid": "1002",
        },
        "argv": ["id", "-u"],
        "raw_lines": [],
    }

    event = normalize_record(record, "attack", include_source_file=True)

    assert event["event_id"] == normalize_record(
        record, "attack", include_source_file=True
    )["event_id"]
    assert event["user"] == "1002"
    assert event["command_raw"] == "id -u"
    assert event["ground_truth"] == "malicious"
    assert event["source"] == "auditd"
    assert event["source_file"] == record["source_file"]
    assert event["audit_serial"] == "9"
    later_event = normalize_record(
        {**record, "ts": 13.5, "timestamp_key": "13.5"},
        "attack",
        include_source_file=True,
    )
    assert event["event_id"] != later_event["event_id"]


def test_select_full_records_balances_scenarios_and_benign_runs():
    records = []
    scenarios = ("S02", "S04", "S05", "S09", "S14")
    for scenario in scenarios:
        for run_number in range(1, 4):
            run_id = f"{scenario}-{run_number:03}"
            records.append({
                "tag": "attack",
                "scenario": scenario,
                "run_id": run_id,
                "ts": float(run_number),
                "command_raw": f"{scenario} action",
                "host": "victim",
                "serial": f"{scenario}-{run_number}",
            })
    for run_id in ("BEN-A", "BEN-B", "BEN-C"):
        for index in range(6):
            records.append({
                "tag": "benign",
                "scenario": None,
                "run_id": run_id,
                "ts": float(index),
                "command_raw": "ls",
                "host": "victim",
                "serial": f"{run_id}-{index}",
            })

    selected = select_full_records(records)

    assert len(selected) == 30
    assert sum(row["tag"] == "attack" for row in selected) == 15
    assert sum(row["tag"] == "benign" for row in selected) == 15
    assert Counter(row["scenario"] for row in selected if row["tag"] == "attack") == {
        scenario: 3 for scenario in scenarios
    }
    assert {
        run_id: sum(row["run_id"] == run_id for row in selected if row["tag"] == "benign")
        for run_id in ("BEN-A", "BEN-B", "BEN-C")
    } == {"BEN-A": 5, "BEN-B": 5, "BEN-C": 5}
