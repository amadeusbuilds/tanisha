# Synthetic SOC demo data

Each file in `datasets/` is a JSON array of normalized `SecurityEvent` records. The expected detection contract is in `expected_detections.json`.

The five Phase 0 scenarios are:

- `ssh_brute_force.json` — repeated failed SSH logins from one source.
- `password_spraying.json` — one source targeting several usernames.
- `impossible_travel.json` — successful logins from distant locations in a short interval.
- `suspicious_privilege_change.json` — an unexpected standard-user to global-admin change.
- `malware_execution.json` — a process start with a synthetic suspicious hash.

The data contains no real credentials or secrets. It is suitable for local tests and demos only.
