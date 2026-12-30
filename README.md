# LOTL-ARIA V4 · Evidence-grounded investigation

[دليل البدء والتجربة على ويندوز](START_HERE_AR.md) · [Decision contract](LAYER2_SPEC.md) · [Delivery contract](LAYER1_SPEC.md)

Research prototype, investigation only. No containment actions. Use Python 3.12 in a clean virtual environment.

```sh
python -m pip install -r requirements-dev.txt
python -m pytest tests -v
python -m scripts.demo
python -m scripts.compare --provider mock --out reports/offline.json
```

The two demos use synthetic inputs and a scripted always-benign proposal. They do not measure a real LLM. A live benchmark uses a single provider, no automatic fallback, and may incur costs. Use `python -m scripts.compare --provider groq --limit 10 --out reports/groq.json` or change groq to gemini. Compare with the same seed and cases. Results include false clearances, abstentions, consistency, cost proxies and timing. For production-path research the normal agent can fall back to Gemini. Restart services after changing the environment.

## 📖 Documentation
- [Download/View the Research Paper](docs/research_paper.pdf)
- [Download the Seminar 1 Presentation (PPTX)](docs/seminar1_presentation.pptx)
- [Download the Seminar 2 Presentation (PPTX)](docs/seminar2_presentation.pptx)

## 🔬 Technical Documentation
- [Diagnostic Chain](DIAGNOSTIC_CHAIN.md) — six LLM-layer defects found and fixed, with the raw `stop_reason` / `validation_issues` evidence
- [Pilot Methodology](PILOT_METHODOLOGY.md) — dataset, selected replay procedure, metric definitions, abstention-vs-F1 framing, and the CVAF-DS v2 second-corpus results
- [Session Handoff](SESSION_HANDOFF.md)

## 🏗️ Architecture
*(The following diagrams illustrate the target architecture for the completed project)*

### System Architecture
![System Architecture](diagrams/system_architecture.png)

### Process Flowchart
![Process Flowchart](diagrams/flowchart_diagram.png)

## 🚀 Current Progress
- [x] Literature Review (11 recent papers)
- [x] Identification of 3 Core Research Gaps (Context, Response, Safety)
- [x] System Architecture & Flowchart Design
- [x] **Layer 1: Data Ingestion & Normalization**
  - Wazuh integration (raw log forwarding)
  - Multi-layer De-obfuscation (Base64, Hex, ANSI-C)
  - Heuristic Severity Scoring
  - SQLite Audit Database & Deduplication
  - Authenticated Flask webhook with a bounded worker pool (no thread per event)
  - Process context from auditd (pid, ppid, parent chain) joined by record serial number
  - GTFOBins triage filter (excluded events are not classified)
- [x] **Layer 2: ReAct Agent Core**
  - LangGraph State Machine (Thought → Action → Observation)
  - LLM Integration (Groq primary model, Gemini fallback; either one works alone)
  - Independent risk score computed in code (`src/layer2/scoring.py`) from tool evidence
  - **Hybrid GTFOBins Tool:** RapidFuzz payload matching + capability checking
  - **Baseline Tool:** SQLite historical user context
  - **Process Tree Tool:** auditd-based lineage (works on Windows and Linux; psutil is only used for local events)
  - **Wazuh Log Query Tool:** Indexer/SQLite contextual lookups
  - Evaluation Script (Precision, Recall, F1-Score generation)
  - **Empirical evaluation on two independent corpora** — pilot (auditd, single-user) and CVAF-DS v2 (per-event labels, multi-user)
- [ ] **Layer 3: Deterministic Safety Gate** (Planned for Semester 2)

## 🛠️ Investigation Tools
The ReAct agent uses the following read-only tools:
1.  **`check_gtfobins(binary, command)`**: Compares the live command against known GTFOBins payloads using RapidFuzz.
2.  **`get_user_baseline(username, binary)`**: Checks SQLite for anomalies in user behavior.
3.  **`get_process_tree()`**: Parent chain of the command from the auditd SYSCALL records (and from the running system only when the event comes from this machine). A web server ancestor is evidence.
4.  **`query_wazuh_logs(query)`**: Queries the Wazuh Indexer (authenticated, certificate-checked) with a SQLite fallback that is clearly marked in the result.

## 📊 Evaluation Results

Both corpora evaluated under identical configuration: Gemini-3.5-flash-lite only, 2 required tools (`check_gtfobins`, `get_user_baseline`), frozen prompt, no training data.

| Metric | Pilot (n=20) | CVAF-DS v2 (n=30) |
|---|---:|---:|
| TP / TN / FP / FN | 4 / 6 / 0 / 1 | 8 / 10 / 0 / 0 |
| Unresolved (investigate) | 9 | 12 |
| Precision (committed) | 1.00 | 1.00 |
| Recall (committed) | 0.80 | 1.00 |
| F1 (committed) | 0.889 | 1.00 |
| Coverage | 0.50 | 0.60 |
| Abstention | 0.45 | 0.40 |
| Absolute detection (malicious) | 40 % | 53 % |

Full analysis in `PILOT_METHODOLOGY.md`; diagnostic chain in `DIAGNOSTIC_CHAIN.md`.

## ⚙️ How to Run (Full Prototype)

### 1. Prerequisites for live operation
- Python 3.12 (tested on Linux)
- Wazuh Manager installed and configured to forward events to `archives.json`.
- A Groq API key (`GROQ_API_KEY`) and/or a Google Gemini API key (`GOOGLE_API_KEY`). Groq is used first, Gemini is the fallback.
- A shared secret for the webhook (`ARIA_WEBHOOK_TOKEN`).

### 2. Installation
Extract the V4 archive and open its project folder. Use a new environment and database. Back up any existing database before upgrading. Existing V3 jobs cannot be reconstructed automatically. Create a virtual environment and install dependencies.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### 3. Environment Variables

Copy `.env.example` to `.env` and supply at least one model key for live use. Set distinct high-entropy secrets for `ARIA_WEBHOOK_TOKEN` and `ARIA_DASHBOARD_TOKEN`. The latter replaces shared-token dashboard login. The example uses SQLite history only. Set `ARIA_LOCAL_LOGS_ONLY=0` for approved Indexer access. Keep raw databases, spools and credentials private. Common secret masking is best effort. Commands and tool summaries sent to model providers may contain sensitive text. Review data-handling requirements before use.

Optional variables:

| Variable | Default | Purpose |
|---|---|---|
| `ARIA_HOST` | `127.0.0.1` | Interface the webhook binds to (keep local; require authenticated TLS across hosts) |
| `ARIA_DB_PATH` | `<project>/data/audit.db` | SQLite database path |
| `ARIA_VERDICT_LOG` | (unset) | JSON-lines file with every verdict, readable by a Wazuh `<localfile>` |
| `ARIA_URL` | `http://127.0.0.1:5000/wazuh/event` | Used by `wazuh_forwarder.py` |
| `ARIA_GROQ_MODEL` | `openai/gpt-oss-120b` | Groq model name |
| `ARIA_GEMINI_MODEL` | `gemini-3.5-flash-lite` | Gemini (fallback) model name |
| `ARIA_DASHBOARD_HOST` / `ARIA_DASHBOARD_PORT` | `127.0.0.1` / `5001` | Where the web dashboard listens |
| `WAZUH_INDEXER_URL` / `WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD` | `https://127.0.0.1:9200` / unset / unset | Wazuh Indexer used by `query_wazuh_logs` |
| `WAZUH_CA_CERT` | unset | Path of the Indexer CA certificate (certificates are always verified) |
| `WAZUH_ARCHIVES` | `/var/ossec/logs/archives/archives.json` | File tailed by `wazuh_forwarder.py` |
| `ARIA_FORWARDER_STATE` / `ARIA_FORWARDER_FALLBACK` | `data/forwarder_state.json` / `data/forwarder_failed.jsonl` | Forwarder position and undelivered events |

The webhook refuses to start without `ARIA_WEBHOOK_TOKEN`, and `wazuh_forwarder.py` sends it in the `X-ARIA-Token` header. At least one of `GROQ_API_KEY` or `GOOGLE_API_KEY` is required.

### 4. Local lab

Use separate terminals for `python -m src.layer1.webhook`, `python -m src.dashboard` and, on a Linux manager with archive read permissions, `python src/wazuh_forwarder.py`. The test client demo does not need these services. The live forwarder requires Wazuh archives. The dashboard at http://127.0.0.1:5001 uses ARIA_DASHBOARD_TOKEN. Use /health for process liveness and /ready for local worker and database readiness. Readiness does not contact the model or prove a key is valid.

Do not expose Flask development servers publicly. Start a single non-preloaded webhook process to keep process correlation consistent. Protect transport between machines with TLS. Set ARIA_SECURE_COOKIES=1 for HTTPS dashboard use. See LAYER1_SPEC.md for delivery semantics.

### 5. Evaluation

`python scripts/evaluate.py --runs 1 --limit 10` runs the live V4 path on a seeded, class-balanced subset with empty local history. The comparison CLI is documented at the top. The bundled 44 fixtures do not establish production accuracy. The reference baseline is for synthetic comparison only.

The pilot and CVAF-DS v2 evaluations reported above used dedicated runners — `scripts/pilot_runner.py` and `scripts/cvaf_runner.py` — which ingest prior history into the store via `Store.save_event(now=ts)` before evaluating later events. See `PILOT_METHODOLOGY.md` for the exact procedure. The subset builders are `scripts/build_pilot_events.py` and `scripts/build_cvaf_subset.py`.

## Platform support
- **Linux:** everything, including `wazuh_forwarder.py` and the Wazuh Manager.
- **Windows (not verified in this build):** the webhook, the agent, the dashboard, `scripts/evaluate.py` and the tests. The forwarder and Wazuh Manager run on Linux only. On Windows activate the environment with `.venv\Scripts\Activate.ps1` and keep the settings in the `.env` file.

## Known limitations

- **`evaluate.py` runs with empty history.** `scripts/evaluate.py::_build_alert` passes only `command` and `user`; it never persists events into the store. Every evaluated case has zero user history, so `get_user_baseline` reports `total_commands=0` and `is_routine` never fires. The pilot and CVAF runners bypass this by ingesting history explicitly (`Store.save_event`) before evaluation.
- **No process context in `evaluate.py` alerts.** `_build_alert` does not populate `process`, so `get_process_tree` returns `source:"none"`. Process-tree-aware evaluation must feed real auditd records through `ProcessTracker.observe`/`context_for` and `normalize()` before invoking `run_agent()`.
- **Prompt-based classification is fragile.** The agent uses plain `model.invoke(messages)` with a JSON-producing prompt; there is no `with_structured_output()`. Multiple prompt/normaliser fixes were required (see `DIAGNOSTIC_CHAIN.md`).
- **`get_process_tree` and `query_wazuh_logs` were not called during the pilot or CVAF evaluations.** `REQUIRED_TOOLS` lists only `check_gtfobins` and `get_user_baseline`, and the prompt names only those two. The process-tree evidence half of the architecture was available and its input was populated, but the model never invoked the tool. Adding `'get_process_tree'` to `REQUIRED_TOOLS` is a one-line change and a re-run — planned as next work.
- **Groq free tier is 10 RPM / 100 RPD** for `openai/gpt-oss-120b` (confirmed from the Groq API logs, not older docs). Gemini `gemini-3.5-flash-lite` is 15 RPM / 500 RPD. Both free tiers exhibit intermittent `APIConnectionError` / `GoogleAPIError` on large prompts due to queueing; a 3-attempt retry with 8s sleep is in `thought_node`.
- **Evaluation results are on small samples.** n=20 (pilot) and n=30 (CVAF-DS v2). Precision 1.00 is on 10 committed verdicts per corpus; the 95 % confidence interval is wide. The CVAF malicious commands also carry a collection-harness session marker as a prefix — a class-distinguishing signal that could not be excluded as a contributor to classification. Full honesty notes are in `PILOT_METHODOLOGY.md`.
- **Single-day, single-session corpora.** Neither corpus supports temporal cross-day baselines — the pilot is one 32.8-minute capture, CVAF-DS v2 is one batch. `is_routine` (identical command on ≥3 distinct days) cannot fire on this data.
- **No response capability.** Layers 3 and 4 — the deterministic Safety Gate and the containment/execution layer — are planned for Semester 2. The prototype is investigation-only.

## 👥 Team
- **Omar Tanah**
- **Louay Almarri**
- **Hamza Beirouti**

**Supervisors:** Dr. Waseem Juneidi, Eng. Ahmad Shekha
**Institution:** Syrian Private University - Faculty of Artificial Intelligence Engineering