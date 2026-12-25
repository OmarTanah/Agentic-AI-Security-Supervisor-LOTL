from src.layer2 import llm as llm_module


def _clean_env(monkeypatch, groq=None, google=None):
    monkeypatch.setattr(llm_module, "load_dotenv", lambda: None)
    for name, value in (("GROQ_API_KEY", groq), ("GOOGLE_API_KEY", google)):
        monkeypatch.delenv(name, raising=False)
        if value:
            monkeypatch.setenv(name, value)


def test_groq_is_primary_and_gemini_is_the_fallback(monkeypatch) -> None:
    _clean_env(monkeypatch, groq="gsk-test", google="g-test")

    names = llm_module.get_model_names()

    assert names[0].startswith("groq:") and names[1].startswith("gemini:")
    assert llm_module.get_llm() is not None


def test_a_missing_key_never_breaks_the_other_provider(monkeypatch) -> None:
    _clean_env(monkeypatch, google="g-test")
    assert [n.split(":")[0] for n in llm_module.get_model_names()] == ["gemini"]
    assert llm_module.get_llm() is not None

    _clean_env(monkeypatch, groq="gsk-test")
    assert [n.split(":")[0] for n in llm_module.get_model_names()] == ["groq"]
    assert llm_module.get_llm() is not None


def test_no_key_at_all_gives_a_clear_error(monkeypatch) -> None:
    _clean_env(monkeypatch)
    try:
        llm_module.get_llm()
    except RuntimeError as error:
        assert "GROQ_API_KEY" in str(error)
    else:
        raise AssertionError("expected RuntimeError")
