from src.layer2 import agent as agent_module


def test_run_agent_returns_structured_answer(monkeypatch) -> None:
    monkeypatch.setenv("GOOGLE_API_KEY", "test-key")
    monkeypatch.setattr(
        agent_module.graph,
        "invoke",
        lambda state, config=None: {
            **state,
            "verdict": "malicious",
            "confidence": 0.9,
            "reasoning": "Suspicious sudo usage.",
            "evidence": ["payload_exact", "baseline_anomaly"],
            "iteration": 3,
        },
    )

    result = agent_module.run_agent({"command_clean": "sudo find"})

    assert {k: result[k] for k in ("verdict", "confidence", "reasoning", "evidence", "iterations")} == {
        "verdict": "malicious",
        "confidence": 0.9,
        "reasoning": "Suspicious sudo usage.",
        "evidence": ["payload_exact", "baseline_anomaly"],
        "iterations": 3,
    }


def test_run_agent_passes_a_recursion_limit(monkeypatch) -> None:
    monkeypatch.setenv("GOOGLE_API_KEY", "test-key")
    seen = {}

    def fake_invoke(state, config=None):
        seen["config"] = config
        return {**state, "verdict": "investigate"}

    monkeypatch.setattr(agent_module.graph, "invoke", fake_invoke)

    agent_module.run_agent({})

    assert seen["config"]["recursion_limit"] == 35


def test_run_agent_reports_missing_api_key(monkeypatch) -> None:
    monkeypatch.setattr(agent_module, "load_dotenv", lambda: None)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    result = agent_module.run_agent({})

    assert result["verdict"] == "error"
    assert "GROQ_API_KEY or GOOGLE_API_KEY is missing" in result["reasoning"]


def test_run_agent_works_with_a_groq_key_only(monkeypatch) -> None:
    monkeypatch.setattr(agent_module, "load_dotenv", lambda: None)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "gsk-test")
    monkeypatch.setattr(
        agent_module.graph, "invoke", lambda state, config=None: {**state, "verdict": "benign"}
    )

    assert agent_module.run_agent({})["verdict"] == "benign"
