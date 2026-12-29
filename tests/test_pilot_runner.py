import json

import pytest


@pytest.fixture
def pilot_runner(monkeypatch):
    monkeypatch.setenv("ARIA_DB_PATH", "test-pilot.db")
    from scripts import pilot_runner

    return pilot_runner


def test_sort_events_by_ts_uses_timestamp_fallback(pilot_runner):
    events = [
        {"event_id": "later", "timestamp": 3.0},
        {"event_id": "first", "ts": 1.0},
        {"event_id": "middle", "timestamp": 2.0},
    ]

    assert [event["event_id"] for event in pilot_runner.sort_events_by_ts(events)] == [
        "first",
        "middle",
        "later",
    ]


def test_calculate_metrics_keeps_errors_out_of_unresolved(pilot_runner):
    results = []
    results.extend({"label": "malicious", "verdict": "malicious"} for _ in range(6))
    results.extend({"label": "malicious", "verdict": "benign"} for _ in range(2))
    results.append({"label": "malicious", "verdict": "investigate"})
    results.append({"label": "malicious", "verdict": "error"})
    results.extend({"label": "benign", "verdict": "benign"} for _ in range(7))
    results.append({"label": "benign", "verdict": "malicious"})
    results.extend({"label": "benign", "verdict": "investigate"} for _ in range(2))

    metrics = pilot_runner.calculate_metrics(results)

    assert {key: metrics[key] for key in ("TP", "TN", "FP", "FN", "unresolved")} == {
        "TP": 6,
        "TN": 7,
        "FP": 1,
        "FN": 2,
        "unresolved": 3,
    }
    assert metrics["precision"] == pytest.approx(6 / 7)
    assert metrics["recall"] == pytest.approx(6 / 8)
    assert metrics["f1"] == pytest.approx(0.8)
    assert metrics["coverage"] == pytest.approx(13 / 20)
    assert metrics["abstention_rate"] == pytest.approx(3 / 20)
    assert metrics["benign_on_malicious"] == pytest.approx(7 / 10)


def test_is_rate_limit_matches_only_explicit_http_429(pilot_runner):
    assert pilot_runner.is_rate_limit({"stop_reason": "provider_rate_limit"})
    assert not pilot_runner.is_rate_limit({"stop_reason": "provider_error"})


def test_load_partial_results_accepts_only_matching_event_prefix(pilot_runner, tmp_path):
    events = [
        {"ground_truth": "benign", "command_clean": "ls"},
        {"ground_truth": "malicious", "command_clean": "bash -c id"},
    ]
    partial_path = tmp_path / "partial.json"
    partial_path.write_text(
        json.dumps([{"label": "benign", "command": "ls", "verdict": "error"}]),
        encoding="utf-8",
    )

    assert pilot_runner.load_partial_results(partial_path, events) == [
        {"label": "benign", "command": "ls", "verdict": "error"}
    ]

    partial_path.write_text(
        json.dumps([{"label": "benign", "command": "other", "verdict": "error"}]),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="does not match"):
        pilot_runner.load_partial_results(partial_path, events)
