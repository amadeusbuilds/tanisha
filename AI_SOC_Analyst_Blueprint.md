# AI SOC Analyst / Security Copilot

## 0. Current implementation status

- Current phase: Phase 5 — AI copilot (Milestone 5.4 decision pending)
- Status: Milestone 5.3 safe provider-boundary work complete (2026-09-07); Phase 5.4 is awaiting approval of a provider, model, and data policy. No Phase 5.4 implementation has started.
- Workspace audit: this workspace initially contained only this blueprint. No source code, project configuration, README, dependency manifest, tests, or Git repository were present.
- Completed artifacts:
  - `contracts/security-event.schema.json` and `contracts/alert.schema.json` define the normalized event and explainable alert contracts.
  - `demo/datasets/` contains synthetic fixtures for all five supported incident types.
  - `demo/expected_detections.json` records the expected rule, evidence, severity, and risk target for each fixture.
  - `docs/SCREEN_SKETCHES.md` sketches the dashboard, alert queue, and alert investigation screens.
  - `scripts/validate_phase0.ps1` provides a dependency-free contract and fixture smoke test.
- Decisions and assumptions:
  - The five supported incident types are SSH brute force, password spraying, impossible travel, suspicious privilege change, and malware execution. This resolves the earlier MVP-list omission of suspicious privilege change.
  - The contracts and fixtures are framework-independent because no implementation stack exists yet. React, FastAPI, and SQLite remain the planned Phase 1 choices.
  - The SSH fixture is intentionally compact with eight representative events. Expanding it to the 147-attempt presentation story is deferred to the ingestion/detection phases and does not change the contract.
- Phase 1 decisions:
  - Use React with Vite for the frontend, FastAPI with Uvicorn for the API, and Python's built-in `sqlite3` module with SQL migration files for local storage. No ORM, cloud database, or UI library was added.
  - Use Pydantic models alongside the existing JSON Schemas. The API loads the Phase 0 schemas at startup, and typed models reject fields or values outside the contracts.
  - Keep the default AI provider unavailable and side-effect-free. The provider interface is defined now; external AI calls remain a Phase 5 concern.
- Phase 1 completed work:
  - Added the backend/frontend projects, dependency manifests, local configuration, and run instructions.
  - Added the initial SQLite migration and event/alert database tables.
  - Added idempotent seeding of all 17 Phase 0 events and read-only foundation endpoints: `/health`, `/api/demo/datasets`, and `/api/alerts`.
  - Added typed contract models, the provider-neutral AI interface, and seven backend tests.
  - Added a minimal React shell that reads the API health and demo-dataset endpoints.
- Phase 1 boundary (preserved): the alert table and typed `/api/alerts` boundary were created without detection rules; Phase 3 now populates them.
- Phase 2 decisions:
  - Keep the Phase 0 `SecurityEvent` contract unchanged. Input aliases are normalized into its existing fields: sources to `source_type`, event names to `event_type`, users to `username`, and devices/hosts to `destination_host`.
  - Preserve each accepted input object in `security_events.raw_event_json`. Normalize recognized input severity to `critical`, `high`, `medium`, or `low` in ingestion metadata; severity is not added to the canonical event contract.
  - Accept one JSON object, a JSON array, `{ "events": [...] }`, CSV rows, or JSONL pasted text. Duplicate IDs are rejected without overwriting the first event. Invalid records return per-record codes, messages, and fields while valid records in the same batch can continue.
  - Use only Python standard-library parsing for JSON, CSV, timestamps, and SQLite; no ingestion-specific dependency was added.
- Phase 2 completed work:
  - Added `POST /api/logs/ingest` with JSON, CSV, and pasted JSONL parsing.
  - Added alias normalization for timestamps, event types, sources, users, devices/hosts, outcomes, and severity.
  - Added canonical Pydantic validation, clear missing/type/unknown/invalid-timestamp errors, duplicate protection, raw-event retention, and a canonical event reader for the future detection engine.
  - Added migration `002_ingestion_metadata.sql` without changing existing Phase 1 tables or seeded event behavior.
  - Updated the small frontend shell to report Phase 2 ingestion readiness; its existing API connectivity remains unchanged.
- Phase 2 boundary (preserved): ingestion does not contain detection rules or alert scoring; Phase 3 consumes its normalized events.
- Phase 2 verification retained: Phase 0 validator passed; backend tests passed (18/18); dependency check passed; frontend production build passed; live health and ingestion smoke tests passed.
- Phase 2 remaining scope: none. Accepted text input remains JSONL rather than an arbitrary vendor log grammar; vendor-specific free-form parsers remain outside that phase.
- Phase 3 decisions:
  - Keep both Phase 0 JSON contracts unchanged. Rule metadata stays in the deterministic registry; alert outputs use the existing `rule_matches`, `score_factors`, `severity`, `risk_score`, and `evidence_event_ids` fields.
  - Run detection automatically after startup seeding and successful ingestion, with `POST /api/detection/run` available for explicit reprocessing. Persist alerts through deterministic IDs derived from rule ID and the first evidence event, then upsert so repeated processing does not duplicate alerts.
  - Use only normalized canonical events. No LLM, threat-intelligence lookup, external integration, or autonomous response is involved in this phase.
- Phase 3 completed work:
  - Added the five deterministic rules defined by the Phase 0 scenarios, including time-window correlation, required-field gating, exact fixture scores, severity, evidence, and entity links.
  - Added bounded 0–100 scoring from named score factors and persisted contract-shaped alerts.
  - Connected detection to the ingestion path, startup seed path, `/api/detection/run`, and the existing `/api/alerts` endpoint.
  - Added idempotent alert upserts and tests for repeated processing, clean events, missing match fields, invalid normalized input, score boundaries, and all five fixtures.
  - Updated the minimal frontend shell to show normalized event count, generated alert count, severity, risk score, evidence, and linked event count.
- Phase 3 boundary: no full alert queue/investigation dashboard, AI analysis, incident chat, response actions, audit workflow, or external integrations have been implemented. Those remain later milestones.
- Phase 3 verification completed: Phase 0 validator passed; backend tests passed (27/27); dependency check passed; frontend production build passed; live API and browser connectivity checks passed.
- Remaining Phase 3 work: none in the blueprint-defined scope.
- Phase 4 decisions:
  - Preserve both Phase 0 contracts and the existing alert persistence model. Dashboard detail and event reads return the existing typed alert and canonical event shapes without adding contract fields.
  - Add the smallest workflow boundary required by the dashboard: alert detail, linked-event reads, and a parameterized status/assignment update. Search and severity/status filtering remain client-side for the seeded demo queue.
  - Keep Phase 4 strictly focused on analyst visibility and triage. AI analysis, incident chat, redaction/prompt-injection handling, response actions, and audit records remain later milestones.
- Phase 4 completed work:
  - Added `GET /api/alerts/{alert_id}` and `GET /api/alerts/{alert_id}/events` with clear not-found responses and contract-shaped data.
  - Added `PATCH /api/alerts/{alert_id}` for safe status and assignee updates without changing evidence, entities, severity, or risk scores.
  - Replaced the read-only shell with the SOC dashboard: summary cards, searchable/filterable alert queue, selected-alert investigation view, evidence, entities, linked event timeline, status/assignment controls, and loading, empty, and error states.
  - Added dashboard API tests for detail reads, event ordering, missing alerts, update persistence, invalid updates, and empty updates.
- Phase 4 boundary: no AI analysis or fallback analysis, incident chat, autonomous or simulated response actions, audit workflow, or external integrations have been implemented. These remain later milestones.
- Phase 4 verification completed: Phase 0 validator passed; backend tests passed (32/32); dependency check passed; frontend production build passed; dashboard API and browser connectivity checks passed.
- Remaining Phase 4 work: none in the blueprint-defined scope.
- Phase 5.1 decisions:
  - Keep the Phase 0 event and alert contracts unchanged. Add a separate structured `AlertAnalysis` contract for advisory output rather than adding analysis fields to alerts or events.
  - Keep provider selection behind the existing provider-neutral boundary. No external provider, API key, network call, or secret is configured in this milestone.
  - Use a deterministic fallback that consumes only the selected typed alert and its linked canonical events. Raw event messages remain untrusted observed data and are never interpreted as instructions.
  - Keep analysis read-only. The endpoint does not change alert state, send messages, execute commands, or perform response actions.
- Phase 5.1 completed work:
  - Extended `backend/app/ai/service.py` with the structured `AnalysisResult`, provider protocol, unavailable-provider handling, deterministic fallback, provider labeling, and malformed-provider-response fallback.
  - Added `contracts/analysis.schema.json` without changing `contracts/security-event.schema.json` or `contracts/alert.schema.json`.
  - Added `POST /api/alerts/{alert_id}/analyze`. It accepts no request body, loads the persisted alert and linked normalized events, and returns the structured analysis.
  - Added unit and integration tests for all five seeded alerts, evidence grounding, missing alerts, read-only behavior, unavailable providers, malformed provider results, strict output fields, and untrusted event content.
  - Updated the dashboard status copy to identify deterministic analysis availability without adding the analysis UI card yet.
- Phase 5.1 boundary: incident-scoped chat, frontend analysis card, external provider integration, redaction before external calls, authentication, response actions, and audit workflow remain later milestones.
- Phase 5.1 verification completed: Phase 0 validator passed; backend tests passed (43/43); dependency check passed; frontend production build passed. The new analysis endpoint returned deterministic fallback results for all five seeded alerts in integration tests.
- Remaining Phase 5 work: connect the structured result to the alert investigation UI, then add approved provider integration/redaction and incident-scoped chat in separate milestones.
- Phase 5.2 decisions:
  - Extend the existing selected-alert investigation view instead of redesigning the dashboard. The browser calls the existing analysis endpoint with no request body.
  - Validate the structured response in the frontend before rendering it. Invalid payloads are never displayed as partial analysis.
  - Use Node's built-in `node:test` runner for dependency-free frontend state/API tests because no frontend test framework is specified by the blueprint.
  - Keep the UI read-only. Retry and close/back only change local view state; they do not modify alerts or execute recommendations.
- Phase 5.2 completed work:
  - Added an `Analyze alert` action, loading state, retry action, provider/confidence labels, and Back to alert list control to the existing investigation view.
  - Added structured sections for summary, evidence linked to the alert, likely impact, recommended investigation actions, missing information, and analyst questions.
  - Added explicit unavailable-provider, malformed-response, network-error, generic API-error, and successful deterministic-fallback states.
  - Added frontend state/API tests for analysis opening, loading, success, fallback labeling, unavailable provider, malformed responses, network failure, retry, close/reset, and existing queue filtering/sorting.
- Phase 5.2 boundary: no chat, external provider integration, redaction before external calls, authentication, response actions, alert mutation, or audit workflow has been implemented.
- Phase 5.2 verification completed: Phase 0 validator passed; backend tests passed (43/43); frontend tests passed (8/8); dependency check passed; frontend production build passed; live browser flow analyzed a seeded alert and returned to the alert list successfully.
- Remaining Phase 5 work: provider integration with redaction/prompt-injection-resistant handling and incident-scoped chat remain separate milestones.
- Recommended order: Phase 0 (complete) → Phase 1 Foundation (complete) → Phase 2 Ingestion and normalization (complete) → Phase 3 Detection and scoring (complete) → Phase 4 SOC dashboard (complete) → Phase 5.1 AI analysis contract and safe backend slice (complete) → Phase 5.2 analysis investigation UI (complete) → Phase 5.3 safe provider boundary and pre-call handling (complete) → Phase 5.4 provider decision (awaiting approval) → Phase 5.4 approved provider adapter → remaining Phase 5 chat work → Phase 6 Response workflow and auditability → Phase 7 Verification and presentation polish.
- Phase 5.3 provider decision: the blueprint does not name an approved vendor, model, API-key variable, or external-data allowlist. No real external provider was selected or called. A response-less `MockAIProvider` exists only for tests; the running application remains deterministic unless an explicitly approved adapter is added later.
- Phase 5.3 decisions:
  - Preserve the `AlertAnalysis` response contract and the read-only `POST /api/alerts/{alert_id}/analyze` endpoint. Provider results are validated strictly and relabeled from the adapter identity; malformed, unavailable, timed-out, rate-limited, and server-error results use deterministic fallback.
  - Keep the provider-facing input boundary separate from the fallback. Adapters receive only typed redacted alert/event projections plus a fixed system-instruction block and delimited untrusted evidence. Raw `SecurityEvent.raw_message`, persisted `raw_event_json`, exact IP/user/host/account values, exact geolocation, asset context, and secret-like values are excluded.
  - Included provider fields are alert identity/type/severity/risk/status/evidence IDs, rule and score evidence, event IDs/timestamps/source and event types/outcomes, file hashes, coarse country codes, secret-redacted process/privilege labels, and stable masked references for IPs/users/hosts/accounts. Masking is deterministic and preserves correlation without sending originals.
  - `SOC_AI_PROVIDER` defaults to `deterministic_fallback`; `mock` is a test-only response-less mode. `SOC_AI_API_KEY` and `SOC_AI_MODEL` are reserved configuration fields and are never sent, logged, or returned. `SOC_AI_TIMEOUT_SECONDS` is bounded to 0.1–60 seconds and is carried into the adapter boundary for a future approved client.
  - The fixed provider instruction explicitly treats the delimited evidence as untrusted data, forbids following embedded instructions, forbids tools/external actions, and requires exact structured JSON. Event/log text is never used to select a provider or action.
- Phase 5.3 completed work:
  - Added `backend/app/ai/redaction.py` with typed provider projections, deterministic identifier masking, secret redaction, included/excluded field declarations, delimited evidence, and prompt-injection-resistant system instructions.
  - Added `backend/app/ai/providers.py` with a response-less, test-only `MockAIProvider`; added explicit timeout, rate-limit, and server-error provider failure types.
  - Extended `backend/app/ai/service.py` to send only the redacted provider projection, enforce the timeout boundary, validate provider output against `AnalysisResult`, relabel valid output, and fall back safely on provider/configuration/validation failures.
  - Added environment-backed `SOC_AI_PROVIDER`, `SOC_AI_MODEL`, `SOC_AI_API_KEY`, and `SOC_AI_TIMEOUT_SECONDS` settings. The runtime refuses to interpret an unapproved provider name as permission for a network call.
  - Added provider configuration, fallback, failure, strict-schema, redaction, non-leakage, useful-evidence, and malicious-event-text tests without changing the event, alert, or analysis contracts.
- Phase 5.3 boundary: no real provider/model was approved by the blueprint, so no external HTTP client, SDK, API key use, chat, response action, authentication change, or audit workflow was added.
- Phase 5.3 verification completed: backend tests passed (60/60); `pip check` passed; Phase 0 validation passed; frontend tests passed (8/8); frontend production build passed with the approved elevated local retry after the known Windows sandbox/Vite resolution error; a seeded-alert browser analysis with `SOC_AI_PROVIDER=mock` safely returned deterministic fallback output; no external network call was made.
- Phase 5.4 decision requirements (awaiting approval):
  - Select one approved provider and model that support structured JSON/schema output, evidence-grounded summarization, bounded timeouts, rate-limit handling, and a provider-neutral adapter.
  - Select one external-data policy: deterministic fallback only; redacted evidence only through the existing boundary; or broader event context. The broader-context option requires a new explicit redaction review and approval.
  - Confirm the provider's API terms for retention, training use, regional processing/storage, compliance needs, and paid/free-tier restrictions. Free or unpaid tiers are not approved by default for security-event data.
  - Set a maximum per-request cost, maximum response time, retry/rate-limit policy, and whether deterministic fallback must remain enabled.
  - List fields that must never leave the application. The current minimum exclusion set remains raw messages/raw payloads, exact identifiers and geolocation, asset context, credentials, tokens, API keys, and other secret-like values.
  - Keep Phase 5.4 implementation gated until the decision form is completed. The approved adapter must use only the existing typed redacted request, strict `AlertAnalysis` validation, prompt-injection-resistant instructions, and deterministic fallback on missing configuration, timeout, provider error, rate limit, or malformed output. Incident-scoped chat remains separate.
- Next milestone: Phase 5.4 implementation after provider/model/data-policy approval; incident-scoped chat remains separate.

## Phase 3 detection rule catalogue

Every rule consumes normalized `SecurityEvent` records and emits one contract-shaped `Alert` per deterministic correlation group. Scores are the sum of the listed factors and are clamped to 0–100.

### SSH brute force

- Rule ID: `ssh_bruteforce_v1`; name: Multiple failed SSH logins detected.
- Description: repeated failed SSH authentication from one source IP in a short window.
- Matching conditions: `linux_auth`; `ssh_login_failed`; `success=false`; at least five events from one source IP within ten minutes; at least one `admin`, `root`, or `administrator` target.
- Required fields: `timestamp`, `source_type`, `event_type`, `source_ip`, `username`, `success`.
- Severity and score: `critical`, 94 = base 50 + volume 20 + short window 10 + sensitive account 14.
- Evidence: repeated failed SSH logins from one source IP; short correlation window; sensitive target account.
- Recommended next action: investigate the source IP and affected accounts before considering a simulated block.
- Positive case: the eight-event `ssh_brute_force` fixture. Negative case: fewer than five failures, no sensitive account, or events outside the ten-minute window.

### Password spraying

- Rule ID: `password_spraying_v1`; name: Password spraying detected.
- Description: one identity-provider source failing authentication against multiple usernames.
- Matching conditions: `identity_provider`; `login_failed`; `success=false`; at least four distinct usernames from one source IP within ten minutes.
- Required fields: `timestamp`, `source_type`, `event_type`, `source_ip`, `username`, `success`.
- Severity and score: `high`, 84 = base 45 + target diversity 20 + short window 9 + source consistency 10.
- Evidence: one source IP targeted multiple usernames; failures occurred within a short window.
- Recommended next action: review the source IP, targeted accounts, and authentication controls before simulated containment.
- Positive case: the five-user `password_spraying` fixture. Negative case: fewer than four distinct usernames or failures outside the ten-minute window.

### Impossible travel

- Rule ID: `impossible_travel_v1`; name: Impossible travel detected.
- Description: successful identity-provider logins from distant locations in an operationally impossible interval.
- Matching conditions: same username; `identity_provider`; `login_success`; `success=true`; different source IPs; valid geolocation; at least 500 km apart; implied speed at least 800 km/h within 60 minutes.
- Required fields: `timestamp`, `source_type`, `event_type`, `source_ip`, `username`, `success`, `source_geo`.
- Severity and score: `high`, 88 = base 50 + geographic distance 24 + impossible timing 14.
- Evidence: same user logged in successfully from two distant locations; time between logins is operationally impossible for the distance.
- Recommended next action: verify travel and session activity, then investigate or revoke suspicious sessions if confirmed.
- Positive case: the New York/Singapore `impossible_travel` fixture. Negative case: nearby locations, same source IP, or enough elapsed time for travel.

### Suspicious privilege change

- Rule ID: `privilege_change_v1`; name: Suspicious privilege change detected.
- Description: a standard user receives a global administrator-level privilege.
- Matching conditions: `cloud_audit`; `privilege_change`; source privilege is a standard-user role; target privilege is a global administrator role.
- Required fields: `timestamp`, `source_type`, `event_type`, `username`, `target_account`, `privilege_from`, `privilege_to`.
- Severity and score: `critical`, 92 = base 60 + administrator elevation 32.
- Evidence: a standard user was granted a global administrator role; affected user and control-plane context.
- Recommended next action: verify the change request and audit the granting actor before reversal or simulated containment.
- Positive case: the `standard_user` to `global_admin` fixture. Negative case: a non-administrative role change or approved routine change.

### Malware execution indicator

- Rule ID: `malware_execution_v1`; name: Malware execution indicator detected.
- Description: an endpoint process start carries the Phase 0 synthetic suspicious hash.
- Matching conditions: `endpoint`; `process_start` or `malware_indicator`; the local synthetic suspicious hash; host, user, and process context present.
- Required fields: `timestamp`, `source_type`, `event_type`, `destination_host`, `username`, `process_name`, `file_hash`.
- Severity and score: `critical`, 96 = base 60 + known synthetic hash 20 + endpoint context 10 + user context 6.
- Evidence: process start matched the synthetic suspicious file hash; affected endpoint and user are identified.
- Recommended next action: isolate the endpoint in simulation, collect process details, and verify the hash through approved analysis.
- Positive case: the `invoice_loader.exe` event with the Phase 0 synthetic hash. Negative case: a different hash or missing execution context.

## 1. Product goal

Build a security-operations assistant that converts raw security logs into prioritized incidents, explains why they matter, and guides an analyst through a safe response.

The strongest MVP demo is:

```text
Upload logs -> Normalize events -> Detect incident -> Score risk
-> Generate AI explanation -> Ask questions -> Simulate/approve response
-> Record audit trail
```

This should be an analyst-assistance product, not an autonomous system. Response actions must be simulated or require explicit approval.

## 2. MVP scope

### Include

- Upload JSON, CSV, or pasted log text
- Support a small normalized event schema
- Detect common incidents with deterministic rules
- Risk score from 0–100 with an explanation of contributing factors
- Alert queue with severity, status, source, and timestamp
- Alert detail page with event timeline
- AI-generated summary, evidence, impact, and recommended actions
- Analyst chat limited to the selected incident
- Actions such as “mark investigating”, “assign”, “block IP (simulated)”, and “close”
- Full audit history of analyst decisions
- Synthetic demo datasets for SSH brute force, password spraying, impossible travel, suspicious privilege change, and malware execution

### Leave out of the first version

- Direct firewall, EDR, SIEM, or cloud-account control
- Live packet capture
- Malware detonation or reverse engineering
- Automatic blocking or credential rotation
- Multi-tenant enterprise permissions
- Training a custom machine-learning model

## 3. Suggested architecture

```text
React/Next.js dashboard
          |
       REST API
          |
  Ingestion + normalization
          |
  Detection/risk engine ---- SQLite/PostgreSQL
          |
   AI analysis service
          |
   Audit/event history
```

Recommended implementation choices:

- Frontend: React with a clean SOC dashboard layout
- Backend: Python FastAPI
- Storage: SQLite for the demo; PostgreSQL when deploying
- Detection: Python rules that return evidence and confidence
- AI: provider adapter with structured JSON output
- Authentication: simple demo login initially; do not build enterprise IAM in the MVP

Keep the detection engine independent from the AI service. Rules identify facts; the AI explains those facts.

## 4. Core data model

### SecurityEvent

```json
{
  "id": "evt_001",
  "timestamp": "2026-09-06T10:42:00Z",
  "source_type": "linux_auth",
  "event_type": "ssh_login_failed",
  "source_ip": "185.12.34.56",
  "destination_host": "prod-web-01",
  "username": "admin",
  "success": false,
  "raw_message": "Failed password for admin from 185.12.34.56"
}
```

### Alert

```json
{
  "id": "alrt_001",
  "title": "Multiple failed SSH logins detected",
  "attack_type": "brute_force",
  "severity": "critical",
  "risk_score": 94,
  "status": "new",
  "evidence_event_ids": ["evt_001"],
  "source_ips": ["185.12.34.56"],
  "affected_users": ["admin"],
  "created_at": "2026-09-06T10:50:00Z"
}
```

### Analysis

Store the AI result as structured fields rather than only as a paragraph:

- summary
- attack hypothesis
- evidence
- impact
- confidence
- missing information
- recommended actions
- analyst questions and answers

## 5. Detection and risk engine

Start with explainable rules:

1. **SSH brute force**: many failed logins from one IP against one or more accounts in a short window.
2. **Password spraying**: one password source pattern targeting many usernames.
3. **Impossible travel**: successful logins from geographically distant locations in an impossible time window.
4. **Suspicious privilege change**: a normal user receives elevated privileges unexpectedly.
5. **Malware execution indicator**: a known suspicious hash or process event appears on a host.

Every rule should return:

```json
{
  "rule_id": "ssh_bruteforce_v1",
  "matched": true,
  "score_contribution": 35,
  "evidence": ["147 failed attempts", "8-minute window", "single external IP"]
}
```

Example risk calculation:

```text
risk = base_severity
     + volume_factor
     + target_sensitivity
     + source_reputation_factor
     + behavior_factor
     - mitigating_evidence
```

Clamp the result to 0–100 and show the factors in the UI. Never present an unexplained score.

## 6. AI analysis behavior

The AI receives only the selected alert, normalized events, rule matches, and available asset context.

Require it to:

- distinguish observed evidence from inference
- avoid inventing IP reputation, users, or affected systems
- state when information is missing
- provide confidence and reasoning
- recommend reversible, approval-based actions
- answer questions using incident evidence first

Use a structured response contract such as:

```json
{
  "summary": "The activity is consistent with an SSH brute-force attack.",
  "confidence": "high",
  "observed_evidence": [],
  "likely_impact": [],
  "recommended_actions": [],
  "missing_information": [],
  "questions_for_analyst": []
}
```

Redact secrets, tokens, passwords, and unnecessary personal data before sending logs to an external model. Add a visible “AI-generated assistance; verify before action” label.

## 7. Main screens

### Dashboard

- Critical, high, medium, and low alert counts
- Risk trend over time
- Recent alerts
- Top source IPs and affected hosts
- Mean time to acknowledge/resolve for demo analytics

### Alert queue

- Search and filters by severity, type, status, host, and date
- Sort by risk score or newest first
- Bulk status changes only; no destructive bulk actions

### Alert investigation view

- Alert title and risk score
- “Why this alert fired” evidence panel
- Event timeline
- Entities: IPs, users, hosts, processes, hashes
- AI analysis card
- Recommended actions with approval/simulation controls
- Incident-scoped chat
- Audit log

## 8. Backend API plan

```text
POST /api/logs/ingest
GET  /api/alerts
GET  /api/alerts/{alert_id}
POST /api/alerts/{alert_id}/analyze
POST /api/alerts/{alert_id}/chat
POST /api/alerts/{alert_id}/actions
PATCH /api/alerts/{alert_id}
GET  /api/alerts/{alert_id}/audit
GET  /api/demo/datasets
```

The action endpoint should initially create an audit record with `simulation: true`. A later integration can replace the simulator with approved connectors.

## 9. Build roadmap

### Phase 0 — Define the demo contract

- [x] Select the five supported incident types
- [x] Finalize the normalized event and alert schemas
- [x] Create synthetic log files and expected detections
- [x] Sketch the three core screens

### Phase 1 — Foundation

- [x] Create frontend and API projects
- [x] Add database models and migrations
- [x] Add seed data and a basic health endpoint
- [x] Add a provider-independent AI service interface

### Phase 2 — Ingestion and normalization

- [x] Accept JSON, CSV, and pasted text
- [x] Parse supported formats
- [x] Normalize timestamps, IPs, users, hosts, event types, and input severity metadata
- [x] Show rejected rows with useful validation errors

### Phase 3 — Detection and scoring

- [x] Implement the rule engine
- [x] Correlate events within time windows
- [x] Generate alerts and evidence links
- [x] Calculate explainable risk scores
- [x] Add unit tests for every rule and edge case

### Phase 4 — SOC dashboard

- [x] Build dashboard cards and alert queue
- [x] Build alert investigation page
- [x] Add filters, status changes, assignment, and timeline visualization
- [x] Add loading, empty, and error states

### Phase 5 — AI copilot

- [x] Generate structured analysis on demand
- [x] Display evidence citations pointing to event IDs/timeline entries
- [x] Add fallback behavior when the AI provider is unavailable
- [x] Connect analysis to the alert investigation view with loading, retry, unavailable, malformed, and error states
- [x] Add a provider-neutral mock path, bounded configuration, deterministic redaction, and prompt-injection-resistant pre-call handling
- Add incident-scoped chat

### Phase 6 — Response workflow and auditability

- Add simulated block-IP, disable-account, isolate-host, and close-alert actions
- Require confirmation for every action
- Record actor, timestamp, action, target, reason, and outcome
- Add an incident export suitable for a report or ticket

### Phase 7 — Verification and presentation polish

- Test with clean and malicious-looking datasets
- Confirm duplicate alerts are grouped correctly
- Test malformed logs and missing fields
- Add role labels, severity colors, tooltips, and keyboard-friendly interactions
- Deploy the demo and prepare a five-minute walkthrough

## 10. Definition of done for the MVP

The project is ready when an evaluator can:

1. Load a supplied SSH log dataset.
2. See a critical brute-force alert with a plausible score.
3. Open the alert and inspect the exact evidence and timeline.
4. Generate an AI explanation with confidence and recommended actions.
5. Ask a question about the incident and receive an evidence-based answer.
6. Approve a simulated response action.
7. View the resulting audit record.

## 11. Best demo scenario

Use one polished story rather than many unfinished integrations:

```text
147 failed SSH attempts in 8 minutes
        -> rule detects brute force
        -> risk score reaches 94/100
        -> AI summarizes evidence and impact
        -> analyst asks “Is the attack still active?”
        -> system checks the latest events
        -> analyst approves simulated IP blocking
        -> audit log records the decision
```

## 12. Future expansion

After the MVP is stable, add real SIEM connectors, threat-intelligence enrichment, ATT&CK technique mapping, case management, RBAC, notification integrations, and approved response playbooks. These should be separate phases, not dependencies for the first demo.
