"""Never let the local .env route tests to actual models or the Wazuh indexer."""

import pytest


@pytest.fixture(autouse=True)
def isolated_test_settings(monkeypatch, tmp_path):
    for name in (
        "GOOGLE_API_KEY",
        "GROQ_API_KEY",
        "ARIA_WEBHOOK_TOKEN",
        "ARIA_DASHBOARD_TOKEN",
        "ARIA_VERDICT_LOG",
        "WAZUH_INDEXER_USER",
        "WAZUH_INDEXER_PASSWORD",
        "WAZUH_INDEXER_URL",
        "LANGSMITH_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ARIA_DB_PATH", str(tmp_path / "test-only.db"))
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setenv("LANGSMITH_TRACING", "false")
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "false")
    monkeypatch.setenv("ARIA_LOCAL_LOGS_ONLY", "1")
    monkeypatch.setenv("ARIA_SECURE_COOKIES", "0")
    from src.common.store import close_all_stores

    yield
    close_all_stores()
