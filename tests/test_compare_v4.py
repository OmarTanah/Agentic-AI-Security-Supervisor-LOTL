import json
import pytest
from scripts.evaluate import sample_entries, DATASET_PATH, _build_alert
from src.wazuh_forwarder import wanted


def test_balanced_reproducible_sample():
    entries = json.loads(DATASET_PATH.read_text())
    sample = sample_entries(entries, 10, 42)
    assert sample == sample_entries(entries, 10, 42)
    assert sum(e["ground_truth"] == "malicious" for e in sample) == 5
    assert all(wanted(_build_alert(e, "id")) for e in sample)
    with pytest.raises(ValueError):
        sample_entries(entries, 0, 42)


def test_six_modes_isolated(tmp_path, monkeypatch):
    from scripts.compare import compare

    monkeypatch.setenv("ARIA_DB_PATH", str(tmp_path / "never.db"))
    monkeypatch.setattr("requests.get", lambda *a, **k: pytest.fail("unexpected network"))
    report = compare(limit=4, seed=3, runs=2)
    assert report["provider"] == "mock" and report["synthetic_model"]
    assert len(report["rows"]) == 48
    assert not (tmp_path / "never.db").exists()
    assert set(report["summary"]) == {"rules", "llm", "fixed", "v3", "proposal", "v4"}
    assert report["summary"]["v4"]["Errors"] == 0
    assert report["summary"]["proposal"]["Coverage"] == 1
    assert report["summary"]["v4"]["RiskConflicts"] == 2
    assert report["summary"]["v4"]["Coverage"] == 0.5
    assert report["summary"]["v4"]["MeanModelCalls"] == 3
    assert report["summary"]["rules"]["MeanModelCalls"] == 0
    assert report["summary"]["v3"]["Errors"] == 0
    assert report["summary"]["v4"]["InvalidReferences"] == 0
    assert len({r["case"] for r in report["rows"]}) == 4


def test_report_distinguishes_false_negatives_and_abstentions():
    from scripts.compare import summarize

    data = [
        {
            "case": str(i),
            "run": 1,
            "actual": x,
            "predicted": y,
            "calls": 0,
            "tools": [],
            "failed": [],
            "issues": [],
            "ms": 1,
        }
        for i, (x, y) in enumerate(
            [("malicious", "benign"), ("malicious", "investigate"), ("benign", "benign")]
        )
    ]
    r = summarize(data)
    assert r["BenignOnMalicious"] == 1 and r["FN"] == 2
    assert r["Abstentions"] == 1 and r["Coverage"] == 2 / 3 and r["ResolvedAccuracy"] == 0.5
