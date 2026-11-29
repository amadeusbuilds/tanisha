CREATE TABLE IF NOT EXISTS security_events (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    source_type TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_ip TEXT,
    destination_host TEXT,
    username TEXT,
    success INTEGER CHECK (success IN (0, 1) OR success IS NULL),
    source_geo_json TEXT,
    process_name TEXT,
    file_hash TEXT,
    privilege_from TEXT,
    privilege_to TEXT,
    target_account TEXT,
    raw_message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    title TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    status TEXT NOT NULL,
    evidence_event_ids_json TEXT NOT NULL DEFAULT '[]',
    source_ips_json TEXT NOT NULL DEFAULT '[]',
    affected_users_json TEXT NOT NULL DEFAULT '[]',
    affected_hosts_json TEXT NOT NULL DEFAULT '[]',
    rule_matches_json TEXT NOT NULL DEFAULT '[]',
    score_factors_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    assigned_to TEXT
);
