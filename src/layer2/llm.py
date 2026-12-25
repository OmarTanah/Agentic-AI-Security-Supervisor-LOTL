import os

from dotenv import load_dotenv
from langchain_core.runnables import Runnable
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_groq import ChatGroq
from pydantic import SecretStr

LLM_TIMEOUT_S = 20


def _configured() -> list[tuple[str, str]]:
    """Providers that have an API key, in priority order: (provider, model name)."""
    load_dotenv()
    providers = []
    if os.getenv("GROQ_API_KEY"):
        providers.append(("groq", os.getenv("ARIA_GROQ_MODEL") or "openai/gpt-oss-120b"))
    if os.getenv("GOOGLE_API_KEY"):
        providers.append(("gemini", os.getenv("ARIA_GEMINI_MODEL") or "gemini-3.5-flash-lite"))
    return providers


def get_model_names() -> list[str]:
    """Models that will be used, in fallback order (logged by the evaluation script)."""
    return [f"{provider}:{model}" for provider, model in _configured()]


def get_llm(only: str | None = None) -> Runnable:
    """Create the Groq primary model with a Gemini fallback (either one alone also works)."""
    models = []
    for provider, name in _configured():
        if only and provider != only:
            continue
        if provider == "groq":
            models.append(
                ChatGroq(
                    model=name,
                    temperature=0.1,
                    api_key=SecretStr(os.environ["GROQ_API_KEY"]),
                    timeout=LLM_TIMEOUT_S,
                    max_retries=1,
                )
            )
        else:
            models.append(
                ChatGoogleGenerativeAI(
                    model=name, api_key=os.environ["GOOGLE_API_KEY"], timeout=LLM_TIMEOUT_S, max_retries=1
                )
            )
    if not models:
        raise RuntimeError(
            "No LLM key found. Set GROQ_API_KEY and/or GOOGLE_API_KEY in the environment or a .env file."
        )
    return models[0].with_fallbacks(models[1:]) if len(models) > 1 else models[0]
