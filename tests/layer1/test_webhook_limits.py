import json

from src.common.store import Store
from src.layer1.normalizer import normalize
from src.layer1.webhook import AgentDispatcher, MAX_BATCH, create_app

HEADERS = {"X-ARIA-Token": "right"}


def _client(tmp_path, monkeypatch, dispatch):
    monkeypatch.setenv("ARIA_WEBHOOK_TOKEN", "right")
    return create_app(Store(str(tmp_path / "audit.db")), dispatch).test_client()


def _alert(command="find /", host="web1"):
    return {"agent": {"name": host}, "data": {"audit": {"execve": {"a0": command}}}}


def test_batches_over_the_limit_are_refused(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch, [].append)

    response = client.post("/wazuh/event", json=[_alert()] * (MAX_BATCH + 1), headers=HEADERS)

    assert response.status_code == 413


def test_a_batch_at_the_limit_is_accepted(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch, [].append)

    response = client.post(
        "/wazuh/event", json=[_alert(f"find /{n}") for n in range(MAX_BATCH)], headers=HEADERS
    )

    assert response.status_code == 202 and len(response.get_json()) == MAX_BATCH


def test_oversized_bodies_are_refused(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch, [].append)
    body = json.dumps({"agent": {"name": "h"}, "data": {"command": "x" * (300 * 1024)}})

    response = client.post("/wazuh/event", data=body, content_type="application/json", headers=HEADERS)

    assert response.status_code == 413


def test_a_full_agent_queue_gives_503_and_the_retry_is_not_dropped_as_a_duplicate(
    tmp_path, monkeypatch
) -> None:
    accepted = []
    state = {"full": True}

    def dispatch(event):
        if state["full"]:
            return False
        accepted.append(event)
        return True

    client = _client(tmp_path, monkeypatch, dispatch)

    first = client.post("/wazuh/event", json=_alert(), headers=HEADERS)
    state["full"] = False
    retry = client.post("/wazuh/event", json=_alert(), headers=HEADERS)

    assert first.status_code == 503 and first.headers["Retry-After"] == "5"
    assert first.get_json()["reason"] == "agent_queue_full"
    assert retry.status_code == 202 and len(accepted) == 1


def test_the_worker_pool_is_fixed_and_the_queue_is_bounded() -> None:
    dispatcher = AgentDispatcher(Store(":memory:"), workers=0, max_queue=2)
    assert dispatcher.submit(normalize(_alert("find /1"))) == "accepted"
    assert dispatcher.submit(normalize(_alert("find /2"))) == "accepted"
    assert dispatcher.submit(normalize(_alert("find /3"))) == "full"
    dispatcher.close()
    dispatcher.store.close()


def test_syscall_and_execve_records_are_joined_into_the_process_context(tmp_path, monkeypatch) -> None:
    dispatched = []
    client = _client(tmp_path, monkeypatch, dispatched.append)
    parent = (
        "type=SYSCALL msg=audit(1700000000.100:1): ppid=1 pid=500 auid=33 uid=33 "
        'comm="nginx" exe="/usr/sbin/nginx"'
    )
    child = (
        "type=SYSCALL msg=audit(1700000001.100:777): ppid=500 pid=900 auid=33 uid=33 "
        'comm="find" exe="/usr/bin/find"'
    )
    client.post("/wazuh/event", json={"agent": {"name": "web1"}, "full_log": parent}, headers=HEADERS)
    client.post("/wazuh/event", json={"agent": {"name": "web1"}, "full_log": child}, headers=HEADERS)
    execve = {
        "agent": {"name": "web1"},
        "data": {"audit": {"id": "777", "execve": {"a0": "find", "a1": "/"}}},
    }

    response = client.post("/wazuh/event", json=execve, headers=HEADERS)

    assert response.status_code == 202
    process = dispatched[-1]["process"]
    assert process["pid"] == 900 and process["ppid"] == 500
    assert process["chain"][0]["comm"] == "nginx"


def test_layer1_does_not_import_layer2_at_import_time() -> None:
    import subprocess
    import sys

    code = "import sys, src.layer1.webhook; print(any(name.startswith('src.layer2') for name in sys.modules))"
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=__import__("os").getcwd(),
        env={**__import__("os").environ, "PYTHONPATH": __import__("os").pathsep.join(sys.path)},
    )

    assert result.stdout.strip() == "False", result.stderr
