from __future__ import annotations

import json
import sqlite3
from copy import deepcopy
from pathlib import Path

import pytest

from app.main import create_app
from fastapi.testclient import TestClient


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def event_payload(event_id: str = "evt_ingest_001") -> dict:
    return {
        "id": event_id,
        "timestamp": "2026-09-06T12:00:00Z",
        "source_type": "linux_auth",
        "event_type": "ssh_login_failed",
        "source_ip": "203.0.113.99",
        "destination_host": "ingest-test-host",
        "username": "admin",
        "success": False,
        "raw_message": "Failed password for admin from 203.0.113.99",
    }


def test_valid_json_event_is_normalized_and_raw_payload_is_returned(client):
    raw_event = {
        "event_id": "evt_ingest_alias_001",
        "timestamp": "2026-09-06T07:00:00-05:00",
        "source": "SSH",
        "type": "failed password",
        "ip": "203.0.113.99",
        "device": "ingest-test-host",
        "user": "admin",
        "outcome": "failure",
        "message": "Failed password for admin from 203.0.113.99",
        "severity": "P1",
        "vendor_context": {"ticket": "raw-retained"},
    }

    response = client.post("/api/logs/ingest", json=raw_event)

    assert response.status_code == 200
    payload = response.json()
    assert payload["format"] == "json"
    assert payload["accepted"] == 1
    assert payload["rejected"] == 0
    assert payload["duplicates"] == 0
    assert payload["errors"] == []
    accepted = payload["events"][0]
    assert accepted["event"]["id"] == "evt_ingest_alias_001"
    assert accepted["event"]["source_type"] == "linux_auth"
    assert accepted["event"]["event_type"] == "ssh_login_failed"
    assert accepted["event"]["destination_host"] == "ingest-test-host"
    assert accepted["event"]["username"] == "admin"
    assert accepted["event"]["success"] is False
    assert accepted["normalized_severity"] == "critical"
    assert accepted["raw_event"] == raw_event


def test_csv_aliases_are_normalized(client):
    csv_payload = (
        "event_id,timestamp,source,type,ip,device,user,outcome,message,severity\n"
        "evt_ingest_csv_001,2026-09-06T12:01:00Z,idp,successful login,198.51.100.88,idp-prod," \
        "analyst@corp.example,success,Successful login,warning\n"
    )

    response = client.post(
        "/api/logs/ingest",
        content=csv_payload,
        headers={"content-type": "text/csv"},
    )

    assert response.status_code == 200
    accepted = response.json()["events"][0]
    assert accepted["event"]["source_type"] == "identity_provider"
    assert accepted["event"]["event_type"] == "login_success"
    assert accepted["event"]["username"] == "analyst@corp.example"
    assert accepted["normalized_severity"] == "medium"


def test_pasted_json_lines_are_accepted(client):
    first = event_payload("evt_ingest_text_001")
    second = event_payload("evt_ingest_text_002")
    second["event_type"] = "login_failed"
    pasted_text = f"{json.dumps(first)}\n{json.dumps(second)}\n"

    response = client.post(
        "/api/logs/ingest?format=text",
        content=pasted_text,
        headers={"content-type": "text/plain"},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["format"] == "text"
    assert payload["accepted"] == 2
    assert {item["event"]["id"] for item in payload["events"]} == {
        "evt_ingest_text_001",
        "evt_ingest_text_002",
    }


@pytest.mark.parametrize(
    ("mutation", "expected_code", "expected_field"),
    [
        (lambda event: event.pop("raw_message"), "missing_required_field", "raw_message"),
        (lambda event: event.__setitem__("success", ["not", "a", "boolean"]), "invalid_field_type", "success"),
        (lambda event: event.__setitem__("event_type", "unknown_event_type"), "unknown_event_type", "event_type"),
        (lambda event: event.__setitem__("timestamp", "not-a-timestamp"), "invalid_timestamp", "timestamp"),
    ],
)
def test_invalid_records_return_clear_validation_errors(client, mutation, expected_code, expected_field):
    raw_event = event_payload()
    mutation(raw_event)

    response = client.post("/api/logs/ingest", json=raw_event)

    assert response.status_code == 200
    payload = response.json()
    assert payload["accepted"] == 0
    assert payload["rejected"] == 1
    assert payload["duplicates"] == 0
    assert payload["errors"][0]["code"] == expected_code
    assert expected_field in payload["errors"][0]["fields"]


def test_duplicate_event_ids_are_rejected_without_overwriting_the_first_event(client):
    raw_event = event_payload("evt_ingest_duplicate_001")

    first_response = client.post("/api/logs/ingest", json=raw_event)
    second_response = client.post("/api/logs/ingest", json=deepcopy(raw_event))

    assert first_response.json()["accepted"] == 1
    second_payload = second_response.json()
    assert second_payload["accepted"] == 0
    assert second_payload["rejected"] == 0
    assert second_payload["duplicates"] == 1
    assert second_payload["errors"][0]["code"] == "duplicate"


def test_raw_event_and_normalized_severity_are_stored_in_sqlite(tmp_path):
    database_path = tmp_path / "ingestion.db"
    application = create_app(database_path=database_path)
    raw_event = event_payload("evt_ingest_storage_001")
    raw_event["severity"] = "high"

    with TestClient(application) as test_client:
        response = test_client.post("/api/logs/ingest", json=raw_event)

    assert response.status_code == 200
    with sqlite3.connect(database_path) as connection:
        row = connection.execute(
            "SELECT raw_event_json, ingestion_severity FROM security_events WHERE id = ?",
            ("evt_ingest_storage_001",),
        ).fetchone()

    assert row is not None
    assert json.loads(row[0]) == raw_event
    assert row[1] == "high"


def test_source_type_query_override_completes_a_record_without_source_type(client):
    raw_event = event_payload("evt_ingest_override_001")
    raw_event.pop("source_type")

    response = client.post(
        "/api/logs/ingest?source_type=endpoint",
        json=raw_event,
    )

    assert response.status_code == 200
    assert response.json()["events"][0]["event"]["source_type"] == "endpoint"


def test_all_phase0_datasets_ingest_into_canonical_events(tmp_path):
    application = create_app(database_path=tmp_path / "phase0-ingestion.db", seed_demo=False)
    total_accepted = 0

    with TestClient(application) as test_client:
        for dataset_path in sorted((PROJECT_ROOT / "demo" / "datasets").glob("*.json")):
            raw_events = json.loads(dataset_path.read_text(encoding="utf-8"))
            response = test_client.post(
                "/api/logs/ingest",
                json={"events": raw_events},
            )
            assert response.status_code == 200
            payload = response.json()
            assert payload["rejected"] == 0
            assert payload["duplicates"] == 0
            total_accepted += payload["accepted"]

    assert total_accepted == 17
