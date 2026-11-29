from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.database import SQLiteDatabase
from app.detection.engine import clamp_score, detect_events, run_detection
from app.detection.rules import RULE_MATCHERS
from app.demo import load_dataset_events
from app.ingestion import ingest_records
from app.main import create_app
from app.models import SecurityEvent
from app.repository import list_alerts


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def ssh_fixture_events() -> list[SecurityEvent]:
    return load_dataset_events(PROJECT_ROOT, "ssh_brute_force")


def test_ssh_bruteforce_fixture_creates_contract_alert_with_explainable_score():
    alerts = detect_events(ssh_fixture_events())

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.id == "alrt_ssh_bruteforce_v1_evt_ssh_001"
    assert alert.title == "Multiple failed SSH logins detected"
    assert alert.attack_type == "brute_force"
    assert alert.severity == "critical"
    assert alert.risk_score == 94
    assert alert.evidence_event_ids == [
        "evt_ssh_001",
        "evt_ssh_002",
        "evt_ssh_003",
        "evt_ssh_004",
        "evt_ssh_005",
        "evt_ssh_006",
        "evt_ssh_007",
        "evt_ssh_008",
    ]
    assert alert.source_ips == ["203.0.113.56"]
    assert alert.affected_users == ["admin", "root"]
    assert alert.affected_hosts == ["prod-web-01"]
    assert alert.rule_matches[0].rule_id == "ssh_bruteforce_v1"
    assert alert.rule_matches[0].matched is True
    assert alert.rule_matches[0].score_contribution == 94
    assert len(alert.rule_matches[0].evidence) == 3
    assert sum(factor.contribution for factor in alert.score_factors) == 94


def test_ssh_bruteforce_does_not_alert_below_threshold_or_without_required_match_fields():
    events = ssh_fixture_events()
    assert detect_events(events[:4]) == []

    missing_source_ip = [event.model_copy(update={"source_ip": None}) for event in events]
    assert detect_events(missing_source_ip) == []


def test_invalid_normalized_event_is_rejected_before_detection():
    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(
            {
                "id": "evt_invalid_detection",
                "timestamp": "not-a-timestamp",
                "source_type": "linux_auth",
                "event_type": "ssh_login_failed",
                "raw_message": "invalid",
            }
        )


def test_detection_runner_reads_events_and_deduplicates_alerts(tmp_path):
    database = SQLiteDatabase(
        tmp_path / "detection.db",
        migration_dir=PROJECT_ROOT / "backend" / "migrations",
    )
    database.migrate()
    with database.session() as connection:
        raw_events = json.loads(
            (PROJECT_ROOT / "demo" / "datasets" / "ssh_brute_force.json").read_text(encoding="utf-8")
        )
        ingestion = ingest_records(connection, raw_events, "json")
        assert ingestion.accepted == 8

    first = run_detection(database)
    second = run_detection(database)

    assert first.new_alerts == 1
    assert first.existing_alerts == 0
    assert second.new_alerts == 0
    assert second.existing_alerts == 1
    assert second.alerts[0].id == first.alerts[0].id
    with database.session() as connection:
        assert len(list_alerts(connection)) == 1


def test_detection_api_runs_and_returns_alert_contract(client):
    response = client.post("/api/detection/run")

    assert response.status_code == 200
    payload = response.json()
    assert payload["processed_events"] == 17
    assert payload["matched_rules"] == 5
    assert payload["new_alerts"] == 0
    assert payload["existing_alerts"] == 5
    assert {alert["risk_score"] for alert in payload["alerts"]} == {84, 88, 92, 94, 96}


def test_all_phase0_scenarios_generate_expected_alerts_through_ingestion(tmp_path):
    application = create_app(database_path=tmp_path / "phase0-detection.db", seed_demo=False)

    with TestClient(application) as test_client:
        for dataset_path in sorted((PROJECT_ROOT / "demo" / "datasets").glob("*.json")):
            raw_events = json.loads(dataset_path.read_text(encoding="utf-8"))
            response = test_client.post("/api/logs/ingest", json={"events": raw_events})
            assert response.status_code == 200
            assert response.json()["accepted"] == len(raw_events)

        alerts = test_client.get("/api/alerts").json()

    expected_manifest = json.loads(
        (PROJECT_ROOT / "demo" / "expected_detections.json").read_text(encoding="utf-8")
    )
    assert len(alerts) == 5
    alerts_by_rule = {alert["rule_matches"][0]["rule_id"]: alert for alert in alerts}
    for detection in expected_manifest["expected_detections"]:
        expected = detection["expected_alert"]
        alert = alerts_by_rule[expected["rule_id"]]
        assert alert["attack_type"] == expected["attack_type"]
        assert alert["severity"] == expected["severity"]
        assert alert["risk_score"] == expected["risk_score_target"]
        assert alert["evidence_event_ids"] == expected["evidence_event_ids"]
        evidence = " ".join(alert["rule_matches"][0]["evidence"]).lower()
        for required_phrase in expected["required_evidence"]:
            assert required_phrase.lower() in evidence
        assert sum(factor["contribution"] for factor in alert["score_factors"]) == alert["risk_score"]


def test_clean_events_do_not_generate_false_alerts():
    ssh_events = ssh_fixture_events()[:4]
    spray_events = load_dataset_events(PROJECT_ROOT, "password_spraying")[:3]
    travel_events = load_dataset_events(PROJECT_ROOT, "impossible_travel")[:1]
    privilege_event = load_dataset_events(PROJECT_ROOT, "suspicious_privilege_change")[0].model_copy(
        update={"privilege_to": "developer"}
    )
    malware_event = load_dataset_events(PROJECT_ROOT, "malware_execution")[0].model_copy(
        update={"file_hash": "a" * 64}
    )

    assert detect_events([*ssh_events, *spray_events, *travel_events, privilege_event, malware_event]) == []


def test_every_rule_declares_phase3_metadata():
    assert len(RULE_MATCHERS) == 5
    for rule, matcher in RULE_MATCHERS:
        assert rule.rule_id
        assert rule.name
        assert rule.description
        assert rule.matching_conditions
        assert rule.required_fields
        assert rule.severity in {"critical", "high", "medium", "low"}
        assert 0 <= rule.risk_score <= 100
        assert rule.recommended_next_action
        assert rule.expected_positive_case
        assert rule.expected_negative_case
        assert callable(matcher)


def test_score_is_clamped_to_alert_contract_boundaries():
    assert clamp_score(-1) == 0
    assert clamp_score(0) == 0
    assert clamp_score(100) == 100
    assert clamp_score(101) == 100
