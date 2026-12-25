from scripts.evaluate import _build_alert, _metrics
from src.layer1.normalizer import normalize


def test_fn_counts_every_malicious_case_not_judged_malicious() -> None:
    results = [("malicious", "malicious"), ("malicious", "benign"), ("malicious", "investigate"),
               ("malicious", "error"), ("benign", "benign"), ("benign", "malicious"), ("benign", "investigate")]

    metrics = _metrics(results)

    assert (metrics["TP"], metrics["FN"], metrics["TN"], metrics["FP"]) == (1, 3, 1, 1)
    assert metrics["Unresolved"] == 3 and metrics["Errors"] == 1
    assert metrics["Recall"] == 0.25 and metrics["Precision"] == 0.5


def test_accuracy_counts_unresolved_cases_as_misses() -> None:
    results = [("malicious", "malicious"), ("benign", "benign"), ("malicious", "investigate"), ("benign", "malicious")]

    assert _metrics(results)["Accuracy"] == 0.5
    assert _metrics([])["Accuracy"] == 0.0


def test_alerts_have_the_same_shape_as_wazuh_and_carry_no_label() -> None:
    sudo_alert = _build_alert({"command": "sudo find . -exec /bin/sh \\;", "user": "bob", "ground_truth": "malicious"}, "a1")
    plain_alert = _build_alert({"command": "ls -la", "user": "bob", "ground_truth": "benign"}, "a2")

    assert "malicious" not in str(sudo_alert) and "benign" not in str(plain_alert)
    assert normalize(sudo_alert)["source"] == "sudo" and normalize(sudo_alert)["command_clean"].startswith("find ")
    assert normalize(plain_alert)["source"] == "auditd" and normalize(plain_alert)["command_clean"] == "ls -la"
