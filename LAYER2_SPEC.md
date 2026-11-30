# 🧠 LOTL-ARIA: Layer 2 Specification

## 1. Objective
Build an autonomous, read-only ReAct Agent using LangGraph that investigates high-signal events, gathers context via tools, and outputs a structured verdict.

## 2. Context
The Agent iteratively reasons (Thought → Action → Observation) to build context, acting like a Tier-1 SOC analyst.

## 3. Data
- **Input:** Normalized events from Layer 1.
- **Tools:** SQLite, `psutil`, GTFOBins catalogs, Wazuh Indexer.
- **LLM Providers:** Groq, Google Gemini.

## 4. Requirements
- **LangGraph State Machine:** `thought_node`, `action_node`, `observation_node`, `evaluate_node`.
- **Pydantic Output:** Must use `llm.with_structured_output()` to guarantee JSON schema.
- **Skill Loading:** Must dynamically load rules from `skills/lotl-investigation/SKILL.md`.
- **Tools:** `check_gtfobins`, `get_user_baseline`, `get_process_tree`, `query_wazuh_logs`.
- **LLM Fallback Chain:** Seamlessly try the next model if one fails.

## 5. Edge Cases
- **Infinite Loops:** Force final answer at `iteration >= 10`.
- **The GTFOBins Trap:** The Skill file handles the Dual-Use rule.

## 6. Constraints
- **Strictly Read-Only:** Agent cannot execute actions.
- **Deterministic Tools:** Use `rapidfuzz`.

## 7. Done When
- 22 tests passing.
- `python -m src.layer2.agent tests/fixtures/mock_event.json` outputs `verdict: malicious`.
- F1-Score ≥ 85%.