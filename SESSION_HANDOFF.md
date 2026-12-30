# Session handoff — 2026-12-30

Read this first before resuming work.

## What was accomplished this session

- Diagnosed and fixed five stacked defects in the LLM layer that caused 0.00 F1 on all pre-pilot evaluations (see `DIAGNOSTIC_CHAIN.md`)
- Built a 20-case pilot from real auditd telemetry (`github.com/ola0lusipeolu/lotl-provenance-detection`, 410 wrapper events, 1,859 activity rows) and ran it on `gemini-3.5-flash-lite`
- **Pilot result: precision 1.00, recall 0.80, F1 0.889 on 10 definitive verdicts; coverage 50%, abstention 45%, zero provider errors, zero FPs, one FN attributable to dataset labeling**
- Code state: pytest 185/185 passing

## Current state

### Code

- `src/layer2/llm.py`: `LLM_TIMEOUT_S = 90`, `max_retries = 1` per attempt
- `src/layer2/graph.py`: `thought_node` retries `model.invoke` up to 3× with 8s sleep; preserves `provider_rate_limit` classification on final failure; `REQUIRED_TOOLS = ('check_gtfobins', 'get_user_baseline')`
- `src/layer2/prompts.py`: `SYSTEM_PROMPT` includes missing_evidence rule, GTFOBins self-sufficiency, and the "property of the BINARY not COMMAND" clarification; `CORRECTION` explains schema-vs-history
- **Temporary diagnostic prints still in `graph.py::evaluate_node`** — `FINAL_ANSWER_PROPOSAL` and `OBSERVATIONS_KEYS`. Remove before committing OR keep them; they are used by `evaluate.py` per-case diagnostics. **Decide before next commit.**
- `scripts/evaluate.py`: per-case prints added (Stop reason, Risk score, Proposed verdict, Validation issues, Tool failures). Useful for diagnostics, harmless for pilot.
- `scripts/build_pilot_events.py`: builds the three pilot JSONs from captures_v3
- `scripts/pilot_runner.py`: 20-case pilot with per-case JSON persistence, retry, resume-from-partial

### Environment

- `.env` (NOT COMMITTED): `ARIA_GROQ_MODEL=openai/gpt-oss-120b`, `ARIA_GEMINI_MODEL=gemini-3.5-flash-lite`
- `GROQ_API_KEY=""` in shell excludes Groq — `load_dotenv(override=False)` respects the pre-set env var
- `.gitignore` covers `.env`, `*.db`, `data/*.db`, `__pycache__/`
- `/tmp` is `tmpfs` on Lubuntu — pilot data lives in `data/pilot/`, not `/tmp`
- Wazuh is disabled (`systemctl disable wazuh-manager`) — queue had grown to 15 GB. Not used by any pilot path (offline mode / SQLite fallback throughout).

### Pilot artifacts (all in `data/pilot/`)

- `pilot_manifest_410.json` — 410 wrapper events (built from captures_v3)
- `pilot_ingest.json` — 410 events for `Store.save_event` ingest (no process dict)
- `pilot_full_events.json` — 20 eval events (with process dict populated)
- `pilot_results.json` — per-case verdicts and metrics
- `pilot_run.txt` — full pilot output (with per-case proposals)
- `diag_gemini.txt`, `diag_gemini_v3.txt` — 2-case diagnostics on Gemini
- `pilot_audit.db`, `ingest_test.db` — gitignored binaries

## Unresolved questions for next session

1. **Tool usage**: model calls only 2 of 4 tools (`check_gtfobins`, `get_user_baseline`) — `get_process_tree` and `query_wazuh_logs` never called. Likely the primary cause of the 4 `missing_tool_evidence` abstentions. Would adding `get_process_tree` to `REQUIRED_TOOLS` raise coverage? Costs ~20 min Gemini quota to rerun.
2. **Prompt freeze**: any prompt change requires a pilot rerun. Decide whether it is worth it before the seminar.
3. **Scoring-only baseline**: `scoring.score()` on all 20 cases (no LLM) is 5 min work and gives a comparison number for the seminar. Optional.

## Next session's first action

Decide between:

- **(A)** Add `get_process_tree` to `REQUIRED_TOOLS`, rerun pilot with `--delay 30`, expect coverage to rise (est. 20 min)
- **(B)** Freeze the code and pilot as-is, write the seminar using the current numbers

The pilot result above is already a defensible seminar number. Do not spend more than one more diagnostic round on it.

## Known corrections from this session (do not repeat)

- Do not claim "100% recall" — no such metric exists
- Do not cite old F1=0 as "caught all malicious"
- `_build_alert` in `evaluate.py` still does NOT provide `process` context — pilot bypasses it via `ProcessTracker`
- `evaluate.py` still does NOT write to the store — pilot ingests via `Store.save_event` in the runner
- Handoff hypothesis "gate abstains on missing evidence" was wrong (`validation_issues: []` throughout the diagnostic chain)
- "Raise timeout 20s→90s, retries 1→3" was wrong direction for `APIConnectionError` (which is not a timeout); the correct retry is 3 attempts × 8s sleep inside `thought_node`
- `gpt-oss-20b` works on plain `invoke`, fails on tool-call schema — not "broken"
- `parent_process` field does not exist — the issue was no `process` context at all
- Groq free tier is **10 RPM / 100 RPD** on `openai/gpt-oss-120b` (confirmed via the user's Groq API logs), not 30 RPM / 1000 RPD as older docs say
- Gemini free tier for `gemini-3.5-flash-lite` is **15 RPM / 500 RPD**

## Note
- pilot_run.txt was generated with diagnostic prints present; removed after

## CVAF-DS v2 — second-corpus pilot (completed)

- 30-case subset, CVAF-DS v2 Ubuntu batch `20261017T123430Z_day1`
- 15 attack + 15 benign, per-event labels, 7 users, real kernel auditd
- Gemini-only config (same as pilot: `export GROQ_API_KEY=""`, 2 tools,
  frozen prompt, no training)
- Result: TP=8 TN=10 FP=0 FN=0, Unresolved=12, precision=1.00,
  recall=1.00 (committed), F1=1.00, coverage=0.60, abstention=0.40,
  benign_on_malicious=0.667
- Reported file: `data/cvaf/cvaf_run_gemini.txt`
- Mixed-provider run (`cvaf_run.txt`) kept as evidence
- `scripts/cvaf_runner.py` mirrors `pilot_runner.py` metric definitions
- Ingest (78,947 rows, 30 MB) is gitignored; reproducible via
  `scripts/build_cvaf_subset.py` + Zenodo DOI

## GitHub PDF viewer note
GitHub's inline PDF viewer and "Download raw file" fetch from
raw.githubusercontent.com / objects.githubusercontent.com. On some networks
these are blocked (TLS reset) even though git push/pull to github.com works.
Symptom: "Unable to render code block" + download failing. Workaround: VPN,
or jsDelivr: https://cdn.jsdelivr.net/gh/OmarTanah/Agentic-AI-Security-Supervisor-LOTL@main/docs/research_paper.pdf