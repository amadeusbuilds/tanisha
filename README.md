# AI SOC Analyst / Security Copilot

Phase 5.3 safe AI-provider handling is implemented on top of the Phase 4 SOC Dashboard. The workspace has a small FastAPI API, SQLite migration layer, typed versions of the Phase 0 contracts, a separate structured analysis contract, seeded synthetic events, a redacted provider-neutral AI boundary, JSON/CSV/JSONL ingestion, deterministic detection rules, persisted explainable alerts, and a React SOC dashboard.

The blueprint does not yet approve an external provider, model, API-key variable, or external-data policy. No external AI call is made. The test-only mock adapter and deterministic fallback are available; incident chat, response actions, authentication, and audit workflow remain later milestones.

## Run locally on Windows

Create the backend environment and install the foundation dependencies:

```powershell
python -m venv backend\.venv
& .\backend\.venv\Scripts\python.exe -m pip install -r .\backend\requirements-dev.txt
npm.cmd install --prefix .\frontend
```

Start the API in one terminal:

```powershell
& .\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --port 8010 --reload
```

Start the React shell in a second terminal:

```powershell
$env:VITE_API_BASE_URL = "http://127.0.0.1:8010"
npm.cmd run dev --prefix .\frontend
```

Open the URL shown by Vite. The API health endpoint is `http://127.0.0.1:8010/health`. If you choose another API port, set `VITE_API_BASE_URL` to the matching URL before starting Vite.

## Ingestion boundary

`POST /api/logs/ingest` accepts:

- JSON: one event object, an array, or `{ "events": [...] }`.
- CSV: a header row with canonical names or supported aliases such as `event_id`, `source`, `type`, `device`, and `user`.
- Text: JSONL, one event object per line.

Each response separates `accepted`, `rejected`, and `duplicates`. Accepted records contain the canonical event under `events[].event`, the original input under `events[].raw_event`, and normalized input severity under `events[].normalized_severity`. Invalid payloads return HTTP 422 with a code, message, and fields; invalid records in an otherwise parseable batch are reported in the response without stopping valid records.

The canonical `SecurityEvent` contract does not contain severity, so normalized severity is stored as ingestion metadata and does not change the Phase 0 event model.

## Detection and scoring boundary

Successful ingestion automatically evaluates all normalized events. The seeded Phase 0 fixtures produce five persisted alerts: brute force (94/100), password spraying (84/100), impossible travel (88/100), privilege escalation (92/100), and malware execution (96/100). Re-running detection upserts the same deterministic alert IDs without creating duplicates.

- `POST /api/detection/run` reprocesses all normalized events and returns the run summary plus contract-shaped alerts.
- `GET /api/alerts` returns the persisted alert queue.
- Each alert includes linked `evidence_event_ids`, rule evidence, severity, risk score, and score factors.

The five rule definitions, thresholds, required fields, positive/negative cases, and recommended next actions are recorded in `AI_SOC_Analyst_Blueprint.md`. The detection engine is deterministic and does not call an LLM or external service.

## SOC dashboard boundary

The dashboard reads the existing persisted alert contract and keeps the detection evidence intact:

- `GET /api/alerts/{alert_id}` returns one contract-shaped alert.
- `GET /api/alerts/{alert_id}/events` returns the linked canonical events in timeline order.
- `PATCH /api/alerts/{alert_id}` updates only the alert status and/or assignee.

The frontend provides total and severity summary cards, client-side search and severity/status filters, an alert queue, investigation evidence, entity lists, the linked event timeline, and explicit loading, empty, success, and error states. The selected-alert investigation view now includes the read-only analysis panel with deterministic-fallback labeling, retry, unavailable-provider, malformed-response, and network-error states. Response actions remain unavailable.

## Advisory analysis boundary

`POST /api/alerts/{alert_id}/analyze` accepts no request body. It loads the selected persisted alert and its linked normalized events, then returns the structured `AlertAnalysis` result:

- `summary` and `confidence` describe the bounded analysis.
- `observed_evidence` contains alert/rule evidence and linked event IDs/raw messages as untrusted observed data in deterministic fallback mode. Raw messages are excluded from any future external-provider payload.
- `likely_impact` contains clearly advisory inferences.
- `recommended_actions` are investigation suggestions only; they do not execute actions.
- `missing_information` and `questions_for_analyst` identify gaps.
- `provider` is `deterministic_fallback` in the running demo because no approved external provider is configured.

Unavailable or malformed provider results safely fall back to the deterministic provider. A missing alert returns HTTP 404 with the existing structured error shape. No analysis request mutates alert state or performs an external side effect.

## Provider boundary and redaction

Phase 5.3 adds the safe pre-call boundary without selecting a vendor. The response-less `MockAIProvider` is test-only; it never invents a result. The application defaults to deterministic fallback and treats any unapproved provider name as unavailable rather than making a network call.

Before a future approved adapter is allowed to call an external model, it receives only:

- Alert ID/type/severity/risk/status, linked event IDs, rule evidence, score factors, and evidence-safe titles.
- Event IDs, timestamps, source/event types, outcomes, file hashes, coarse country codes, secret-redacted process/privilege labels, and stable masked references for IPs, users, hosts, and accounts.

It excludes raw messages, persisted raw payloads, exact IP/user/host/account values, exact geolocation, asset context, passwords, tokens, API keys, bearer credentials, private keys, and other secret-like values. Identifier masking is deterministic so an analyst model can still correlate repeated entities. Fixed system instructions delimit the evidence as untrusted data, forbid following embedded instructions or using tools, and require the existing structured response shape.

The following environment variables are supported. They are safe configuration inputs only; no external provider consumes them until the blueprint approves one:

```powershell
$env:SOC_AI_PROVIDER = "deterministic_fallback" # default; "mock" is test-only and response-less
$env:SOC_AI_MODEL = ""                          # reserved until a model is approved
$env:SOC_AI_API_KEY = ""                        # reserved; never logged, returned, or sent
$env:SOC_AI_TIMEOUT_SECONDS = "10"              # bounded to 0.1–60 seconds
```

## Verify

```powershell
pwsh -NoProfile -File .\scripts\validate_phase0.ps1
Push-Location .\backend
& .\.venv\Scripts\python.exe -m pytest
Pop-Location
npm.cmd run build --prefix .\frontend
```

The default SQLite database is created at `backend/data/soc.db` and is seeded idempotently from the Phase 0 fixtures. Set `SOC_DATABASE_PATH` to use another local database path.
