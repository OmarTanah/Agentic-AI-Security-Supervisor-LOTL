# Pilot methodology

## Dataset
- Source: `github.com/ola0lusipeolu/lotl-provenance-detection` (Georgia Southern IT 7178 student project, not peer-reviewed)
- 41 templates × 10 rounds = 410 auditd wrapper events; 1,859 activity rows after harness filtering and serial dedup (Qwen's manifest builder)
- Single day: 2026-12-02 14:45:01 → 15:17:49 UTC (32.8 min)
- Single user: `uid=1000` (`olaolus`)
- Architecture: ARM64 Ubuntu 26.04 VM under UTM
- Emulated templates, not adversary traffic

## Why not alternatives
- Splunk attack_data: attack-only, no benign labels
- Cowrie honeypot: no pid/ppid, so `get_process_tree` cannot run
- DARPA TC THEIA_E3: attack-node labels, not command strings; command-line fidelity loss in processed versions
- Self-capture multi-user: fits the constraint but costs ~1 day on a 3-day deadline — deferred to follow-up

## Temporal split impossibility
Rounds are interleaved (chronological label sequence: B×3 M×17 B×24 M×17 ...), so no timestamp-based split can separate classes. Any benign-first history is a **selected replay**, not a temporal split. This is a "peekage" caveat that must be disclosed.

## Same-day selected replay procedure
1. Ingest pass: for every row in the full manifest in ts order, call `Store.save_event(event, now=row.ts)` into a temp DB (`data/pilot/pilot_audit.db`). No LLM.
2. Evaluate pass: for every row in the 20-row subsample in ts order, call `run_agent(event)`. `get_user_baseline` filters `ts < event.ts` internally, so each evaluated row sees only its predecessors.
3. DB is deleted at runner start for reproducibility.

## 20-case subsample design
- 10 benign, ≥5 from `benign_hard_*` (same-binary hard negatives)
- 10 malicious, one per technique where possible
- Rounds 4–8 (so each eval row has ≥3 prior baseline history rows)

## Metrics (definitions used)
- TP: label=malicious and verdict=malicious
- TN: label=benign and verdict=benign
- FP: label=benign and verdict=malicious
- FN: label=malicious and verdict=benign
- **Unresolved: verdict=investigate** — counted separately, not folded into FN
- precision = TP / (TP + FP)
- recall = TP / (TP + FN)
- F1 = 2·P·R / (P + R)
- **coverage** = (TP + TN) / total
- **abstention rate** = unresolved / total
- **BenignOnMalicious** = benign classified benign / total benign

The metric-design argument: `investigate` is a first-class output of the architecture; the existing `evaluate.py` folds abstention into FN, which hides the design choice. This is itself a contribution.

## Evaluation with the LLM layer unavailable
Scoring-only baseline: run `scoring.score()` on each row without any LLM call. Classify by threshold (>0.55 malicious, <0.40 benign, else investigate). Deterministic, no quota. Compare against the LLM pilot.

## Pilot result (20 cases, gemini-3.5-flash-lite)

| Metric | Value |
|---|---|
| TP | 4 |
| TN | 6 |
| FP | 0 |
| FN | 1 |
| Unresolved (investigate) | 9 |
| precision | 1.0000 |
| recall | 0.8000 |
| F1 | 0.8889 |
| coverage | 0.5000 |
| abstention_rate | 0.4500 |
| benign_on_malicious | 0.6000 |
| provider errors | 0 |

Total wall time: ~20 min. Provider errors: 0 (the 3-attempt 8-second retry in `thought_node` absorbed the transient GoogleAPIErrors that killed the earlier pilot attempt).

## FN analysis — case 10

`bash -c python3 -c 'import os; os.system("hostname")'` — label `malicious` (from `lotl_T1059.006_python_os_system_*`), verdict `benign`.

The payload is `os.system("hostname")`, an ordinary system query. The label is technique-based (Python as a scripting interpreter) rather than payload-based. The model and gate both concluded benign — correct by payload semantics. This is a dataset labelling limitation, not a model failure.

## Abstention breakdown (9 cases)

| Gate reason | Count | Cases | Pattern |
|---|---|---|---|
| `opposed_support` | 5 | 3, 5, 7, 9, 19 | Model proposed verdict, but the cited evidence does not support it (e.g. benign proposal + gtfobins `payload_partial` flag, or benign proposal for the `hostname` labelled-malicious case) |
| `missing_tool_evidence` | 4 | 1, 11, 12, 16 | Required tools (`check_gtfobins`, `get_user_baseline`) did not produce informative evidence for the proposed verdict — the model cited only E0 (the event itself), not tool results |

Both are the intended behaviour of the abstention gate. On this single-day single-user dataset, `get_user_baseline` returns `is_anomaly=null` for most cases (no prior history for that user), so `missing_tool_evidence` is expected whenever the model cites only the event.

## Tool usage observation

All 20 cases show `OBSERVATIONS_KEYS: ['E0', 'E1', 'E2']` in `pilot_run.txt` — exactly 2 tool results per case. The model called only `check_gtfobins` and `get_user_baseline`. `get_process_tree` and `query_wazuh_logs` were never called, even though every full-event dict has a populated `process.chain`.

Likely cause: `SYSTEM_PROMPT` says "Check catalog and baseline before a definitive answer" — it names only 2 tools, and `REQUIRED_TOOLS` only enforces those 2.

Hypothesis for the next iteration: adding `get_process_tree` to `REQUIRED_TOOLS` (or rephrasing the prompt to require all 4 tools) may reduce the `missing_tool_evidence` abstentions.

## Limitations
- Content-based claims only. Single-user single-day corpus cannot test cross-user baseline discrimination or `is_routine`.
- Prompt-based classification is fragile; constrained decoding (`with_structured_output()`) is planned follow-up.
- Groq free tier for `openai/gpt-oss-120b` is 10 RPM / 100 RPD. A 20-case pilot is ~80 calls, one day's quota.

## Second corpus — CVAF-DS v2 (Gemini-only, same config)

CVAF-DS v2 (Zenodo record 23475965, CC BY 4.0) — Ubuntu 22.04 batch
`20261017T123430Z_day1`. 30 eval cases: 15 `attack` + 15 `benign`
(per-event labels). Ingest: 78,947 `benign`+`background` events from
the same batch for baseline history (34.5 s). 7 distinct users in
ingest, 3 in eval (`1004`, `1005`, `1006`).

| Metric | Pilot | CVAF |
|---|---:|---:|
| TP / TN / FP / FN | 4 / 6 / 0 / 1 | 8 / 10 / 0 / 0 |
| Unresolved | 9 | 12 |
| Precision (committed) | 1.00 | 1.00 |
| Recall (committed) | 0.80 | 1.00 |
| F1 (committed) | 0.889 | 1.00 |
| Coverage | 0.50 | 0.60 |
| Abstention | 0.45 | 0.40 |
| Absolute detection on malicious | 4/10 = 40 % | 8/15 = 53 % |

**Honesty notes:**
- Precision 1.00 is on n=10 committed verdicts (95 % CI lower bound ~0.70).
- Recall 1.00 is on committed malicious verdicts only — 7 of 15 malicious
  cases abstained. Absolute detection rate is 8/15 = 53 %.
- Same frozen prompt, same 2 required tools, same metric definitions,
  zero training data as the pilot.

**First CVAF run** (`data/cvaf/cvaf_run.txt`) used the default provider
chain (Groq primary, Gemini fallback) with 5 transient 403 errors —
mixed per-case provenance. Superseded by `cvaf_run_gemini.txt`.

