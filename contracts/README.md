# Phase 0 contracts

These JSON Schema files define the technology-neutral boundary between future ingestion, detection, storage, and the dashboard.

- `security-event.schema.json` is the normalized event shape. Only the identity, time, source, event type, and raw message are always required; incident-specific fields are optional.
- `alert.schema.json` is the deterministic detection result. `risk_score`, `rule_matches`, and `score_factors` keep the alert explainable.
- `analysis.schema.json` is the advisory Phase 5.1 analysis shape. It separates observed evidence, inferred impact, recommended investigation steps, missing information, analyst questions, and the provider label.

The schemas are versioned at the alert level with `schema_version: "1.0"`. Phase 1 may add implementation-specific database fields without changing this external contract unless the blueprint is updated first.
