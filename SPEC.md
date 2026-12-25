> Historical project roadmap. For V4 implementation, see LAYER1_SPEC.md and LAYER2_SPEC.md. Layers 3 and 4 are not implemented. No response actions are enabled and performance targets remain unverified.

# 📋 LOTL-ARIA: Project Specification

## 1. Objective
Build an autonomous SOC Tier-1 analyst that detects, investigates, and responds to Linux Living-off-the-Land (LOTL) attacks using a ReAct LLM agent.

## 2. Context
Traditional ML models (like LOTLDetector) are black boxes. They detect but cannot explain or investigate. LOTL attacks are dangerous because attackers use legitimate binaries. We need an agent that can look at context (user history, process tree) to decide if a binary is abused.

## 3. Data
- **Ingestion:** `auditd` and `sudo` logs via Wazuh.
- **Agent Memory:** SQLite `audit.db` storing past events and user baselines.
- **Knowledge Base:** `data/gtfobins.json` and `data/gtfobins_payloads.json`.

## 4. Requirements (The 4 Layers)
- **Layer 1 (Ingestion):** Asynchronous Flask webhook, de-obfuscation, deduplication, and GTFOBins filtering.
- **Layer 2 (Agent):** LangGraph ReAct loop using Pydantic structured outputs. Investigates the event using read-only tools.
- **Layer 3 (Safety Gate - Deferred to Semester 2):** Will intercept Layer 2's proposed actions, check for prompt injection and policy violations, and require human approval for high-impact actions. *(For Semester 1, Layer 2 connects directly to Layer 4 for pipeline validation).*
- **Layer 4 (Execution & Documentation):** Takes the final verdict and proposed action from Layer 2. Executes the action (e.g., `block_ip`, `disable_user`) and generates a comprehensive incident report saved to the SQLite database.

## 5. Edge Cases
- **Prompt Injection:** Handled by Layer 3 in the future. For now, Layer 1 tags untrusted provenance.
- **The GTFOBins Trap:** Flagging `systemctl status` as malicious. (Handled by the `SKILL.md` Dual-Use rule).

## 6. Constraints
- **Deterministic Tools:** Tools must use `rapidfuzz`, not LLM guesses.
- **No Hardcoded Secrets:** Load API keys from `.env`.
- **Action Execution:** Must be cross-platform (Linux `iptables`, Windows `netsh`).

## 7. Done When
- Precision ≥ 85%, Recall ≥ 95%, F1-Score ≥ 85%.
- 100% of `pytest` cases passing.
- End-to-end pipeline: Wazuh log -> Agent Verdict -> Executed Action -> Report Generated.