# LOTL-ARIA Agent Rules

## Role
You are a senior Python developer building a cybersecurity research prototype.
You write clean, testable, and secure code. You never guess; you ask for clarification.

## Tech Stack (Do NOT deviate)
- Python 3.10+
- LangGraph (for the ReAct state machine)
- LangChain: `langchain-groq` (primary) and `langchain-google-genai` (fallback) for the LLM connection
- Flask (webhook and read-only dashboard)
- SQLite (for audit logging)
- Pytest (for unit tests)

## Architecture Rules
- Layer 1 (`src/layer1/`) is stable. Change it only together with tests in `tests/layer1/`.
- Layer 2 lives in `src/layer2/`. Code shared by both layers (the SQLite store) lives in `src/common/`.
- Layer 1 must not import Layer 2 at import time.
- The Agent is INVESTIGATION-ONLY. It has read-only tools. It CANNOT execute actions.
- Every tool must be a pure function with docstrings and type hints.
- Every state transition is logged with `logging` (INFO), and every final verdict is stored in the `verdicts` table of the SQLite audit database.

## Coding Standards
- Use strict type hints (`from typing import TypedDict, List`).
- Write a Pytest test for every new function BEFORE integrating it.
- Never hardcode API keys or tokens. Use `.env`.
- Keep prompts in a separate `prompts.py` file, not inside the graph logic.

## Verification (MANDATORY)
Before saying you are done:
1. Run `pytest tests -v`
2. Run `python -m src.layer2.agent` with the mock event in `tests/fixtures/mock_event.json`
3. Show me the full output.

## Environment gotchas

- Always invoke the venv interpreter explicitly: `.venv/bin/python ...`. Do not rely on `python` on PATH.
- `.env` is loaded with `load_dotenv(override=False)` — shell-exported variables shadow `.env`. Before an evaluation run, `unset ARIA_GROQ_MODEL ARIA_GEMINI_MODEL` and confirm with `get_model_names()`. To force a single provider, `export GROQ_API_KEY=""` (the empty string is truthy for `.env` precedence purposes; `unset` would let `load_dotenv` reload it).
- Evaluation runs must set `ARIA_DB_PATH` to a non-production file (`data/pilot/pilot_audit.db` or a temp path). Delete any pre-existing file first.
- `/tmp` is `tmpfs` on Lubuntu — files in `/tmp` are lost on reboot. Pilot data and results live in `data/pilot/`.
- Temporary diagnostic `print()` statements in `graph.py` are noted in `SESSION_HANDOFF.md` under "temporary prints" and must be removed before commit unless explicitly noted.
- Layer 2 provider retries: `thought_node` retries each LLM call up to 3 times with an 8s sleep. Do not remove the `provider_rate_limit` classification on final failure — a test asserts it.