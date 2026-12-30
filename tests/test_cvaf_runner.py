import os

import pytest

_previous_db_path = os.environ.get("ARIA_DB_PATH")
from scripts import cvaf_runner

if _previous_db_path is None:
    os.environ.pop("ARIA_DB_PATH", None)
else:
    os.environ["ARIA_DB_PATH"] = _previous_db_path


def test_sort_events_by_ts_uses_timestamp_fallback():
    events = [
        {"event_id": "later", "timestamp": 3.0},
        {"event_id": "first", "ts": 1.0},
        {"event_id": "middle", "timestamp": 2.0},
    ]

    assert [event["event_id"] for event in cvaf_runner.sort_events_by_ts(events)] == [
        "first",
        "middle",
        "later",
    ]


def test_calculate_metrics_counts_investigate_separately():
    results = (
        [{"label": "malicious", "verdict": "malicious"} for _ in range(5)]
        + [{"label": "malicious", "verdict": "benign"} for _ in range(2)]
        + [{"label": "malicious", "verdict": "investigate"} for _ in range(3)]
        + [{"label": "malicious", "verdict": "error"}]
        + [{"label": "benign", "verdict": "benign"} for _ in range(6)]
        + [{"label": "benign", "verdict": "malicious"}]
        + [{"label": "benign", "verdict": "investigate"} for _ in range(3)]
        + [{"label": "benign", "verdict": "error"} for _ in range(9)]
    )

    metrics = cvaf_runner.calculate_metrics(results)

    assert {key: metrics[key] for key in ("TP", "TN", "FP", "FN", "unresolved")} == {
        "TP": 5,
        "TN": 6,
        "FP": 1,
        "FN": 2,
        "unresolved": 6,
    }
    assert metrics["precision"] == pytest.approx(5 / 6)
    assert metrics["recall"] == pytest.approx(5 / 7)
    assert metrics["f1"] == pytest.approx(2 * (5 / 6) * (5 / 7) / ((5 / 6) + (5 / 7)))
    assert metrics["coverage"] == pytest.approx(11 / 30)
    assert metrics["abstention_rate"] == pytest.approx(6 / 30)
    assert metrics["benign_on_malicious"] == pytest.approx(6 / 15)


def test_is_rate_limit_matches_only_provider_rate_limit():
    assert cvaf_runner.is_rate_limit({"stop_reason": "provider_rate_limit"})
    assert not cvaf_runner.is_rate_limit({"stop_reason": "provider_error"})


def test_read_events_checks_expected_size_and_sorts(tmp_path):
    source = tmp_path / "events.json"
    source.write_text(
        '[{"event_id":"later","ts":2},{"event_id":"first","ts":1}]',
        encoding="utf-8",
    )

    events = cvaf_runner._read_events(source, 2, "ingest")

    assert [event["event_id"] for event in events] == ["first", "later"]
    with pytest.raises(RuntimeError, match="Expected 3"):
        cvaf_runner._read_events(source, 3, "ingest")


def test_normalize_agent_result_marks_missing_fields_as_errors():
    assert cvaf_runner._normalize_agent_result(None) == {
        "verdict": "error",
        "stop_reason": "invalid_agent_result",
        "validation_issues": [],
    }
    assert cvaf_runner._normalize_agent_result({"verdict": "benign"}) == {
        "verdict": "benign",
        "stop_reason": "missing_stop_reason",
    }


def test_evaluate_case_records_exceptions_explicitly():
    def fail(_event):
        raise RuntimeError("offline")

    result = cvaf_runner._evaluate_case(fail, {})

    assert result == {
        "verdict": "error",
        "stop_reason": "runner_exception_RuntimeError",
        "validation_issues": [],
    }
