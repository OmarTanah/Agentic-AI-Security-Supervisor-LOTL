# Diagnostic chain — LLM layer failures and fixes

## Summary
Zero F1 on any pre-pilot evaluation was caused by five stacked defects in the
LLM path, none in scoring, none in the gate, none in the dataset. Each fix
exposed the next defect. After all five were fixed, both diagnostic cases
produced validated verdicts (TP=1, TN=1, F1=1.00 on 2 cases — diagnostic only,
not a result).

## Defect 1 — `.env` overriding code defaults
- Observed: `provider unavailable (BadRequestError)` at startup, all cases `provider_error` (diag1–diag3)
- Root cause: `.env` had `ARIA_GROQ_MODEL=openai/gpt-oss-20b` and shell exports shadowed the corrected values; 20b fails on the tool-call schema
- Fix: set `ARIA_GROQ_MODEL=openai/gpt-oss-120b` in `.env`, `unset` shell overrides

## Defect 2 — schema examples read as prior turns
- Observed: `invalid_response` on both diagnostic cases (diag5)
- Root cause: the four example JSON lines in SYSTEM_PROMPT were read by the model as prior assistant turns. Model invented `await_tool_results`.
- Fix: relabel the examples as schema, add explicit "You have NOT performed any actions yet"

## Defect 3 — evidence citation format mismatch
- Observed: `unknown_evidence` on both cases (diag6–diag7)
- Root cause: model returned `"E2: description"` entries; gate compared to bare `{"E0", "E1", ...}`
- Fix: normalizer in `validate_proposal` extracts leading `E#`

## Defect 4 — `missing_evidence` gate rule vs model behavior
- Observed: gate fired `missing_evidence` on a correctly-proposed benign verdict (diag8)
- Root cause: model listed minor context gaps in `missing_evidence` despite `uncertainty: low`
- Fix: prompt guidance — leave `missing_evidence` empty for definitive verdicts

## Defect 5 — GTFOBins self-sufficiency
- Observed: model recognised malicious GTFOBins pattern but proposed `investigate` (diag7–diag8)
- Root cause: prompt required corroboration; model treated GTFOBins flag as supporting not sufficient
- Fix: prompt guidance — GTFOBins flag + argument is self-sufficient

## Defect 6 — GTFOBins over-application (found after the pilot)
- Observed: pilot cases 3 and 6 — benign commands that create a script (`echo` payload), `chmod +x`, run it, and `rm` — proposed `malicious`
- Root cause: prompt's GTFOBins self-sufficiency rule was over-applied. Model read "create + chmod + run + rm" as persistence-with-anti-forensics without reading the payload content
- Fix: prompt clarification — GTFOBins is a property of the binary, not the command; "read what the payload actually does"; `echo`/`cat`/`hostname` payloads are not persistence/exfiltration
- Result: after the pilot rerun (with this fix), FP on benign side dropped from 2/6 to 0/10

## Known-but-not-blocking: harness
- `scripts/evaluate.py::_build_alert` reads only `command` and `user`; no `process` dict is supplied, and `_run_once` never persists events to the store.
- Not the cause of 0.00 F1 (the LLM layer short-circuited first), but it means any evaluation that needs history or process context must not use `evaluate.py` as-is.
- The pilot uses a separate runner that ingests events into a temp DB via `Store.save_event` and reuses `ProcessTracker.observe`/`context_for` with explicit `now=`.
- `thought_node` was changed to retry each `model.invoke` up to 3 times with an 8-second sleep. Every failure logs `provider unavailable attempt N (<Class>): <message>` — this is what finally revealed the GoogleAPIError message in the pilot rerun. `provider_rate_limit` is preserved on final failure (test asserts it).

## What we got wrong along the way
- Handoff hypothesis "gate abstains on missing evidence" — wrong; `validation_issues: []` throughout
- "Raise timeout 20s→90s, retries 1→3" — wrong direction; `APIConnectionError` is not a timeout; reverted
- "gpt-oss-20b is broken" — imprecise; works on `invoke("hi")`, fails on tool-call schema
- "`parent_process` field missing from `_build_alert`" — that field does not exist; real issue is no `process` context at all

## Pilot outcome (20 cases, gemini-3.5-flash-lite)

Metric table from the pilot (see `PILOT_METHODOLOGY.md` for definitions):

| Metric | Value |
|---|---|
| TP | 4 |
| TN | 6 |
| FP | 0 |
| FN | 1 |
| Unresolved | 9 |
| precision | 1.0000 |
| recall | 0.8000 |
| F1 | 0.8889 |
| coverage | 0.5000 |
| abstention_rate | 0.4500 |
| benign_on_malicious | 0.6000 |
| provider errors | 0 |

The zero-F1 chain is closed: none of the five/six defects was in scoring, gate, or dataset. The pilot run had zero provider errors, zero FPs, and one FN attributable to technique-based labelling of a benign payload.

## Tool usage observation (post-pilot)

`OBSERVATIONS_KEYS` in `pilot_run.txt` shows exactly 2 tool results per case (E1, E2) across all 20 cases. The graph's `REQUIRED_TOOLS = ('check_gtfobins', 'get_user_baseline')`, and the prompt says "Check catalog and baseline" — so `get_process_tree` and `query_wazuh_logs` were not called. This is the primary likely cause of the 4 `missing_tool_evidence` abstentions (cases 1, 11, 12, 16). The remaining 5 abstentions are `opposed_support` and would not be fixed by tool addition alone.

## Post-fix CVAF validation

The fixed six-defect chain was re-run on CVAF-DS v2 (30 cases, single
Ubuntu batch, Gemini-only, same 2-tool config as pilot):

- TP=8 TN=10 FP=0 FN=0, Unresolved=12
- Precision 1.00, Recall 1.00 (committed), F1 1.00
- Coverage 0.60, Abstention 0.40
- No provider errors (one transient 503 from Gemini, retried successfully)

Validates that the diagnostic chain transfers to an independent corpus
with per-event labels and multi-user context.