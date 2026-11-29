from __future__ import annotations


def test_health_reports_detection_and_seed_state(client):
    response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["phase"] == "dashboard"
    assert payload["database"] == "ready"
    assert payload["seed"] == {"datasets": 5, "events": 17}
    assert payload["detection"] == {
        "processed_events": 17,
        "matched_rules": 5,
        "new_alerts": 5,
        "existing_alerts": 0,
    }
    assert payload["contracts"]["security_event"].endswith("security-event.schema.json")


def test_alert_endpoint_returns_the_first_phase3_detection(client):
    response = client.get("/api/alerts")

    assert response.status_code == 200
    alerts = response.json()
    assert len(alerts) == 5
    assert {alert["attack_type"] for alert in alerts} == {
        "brute_force",
        "password_spraying",
        "impossible_travel",
        "privilege_escalation",
        "malware_execution",
    }
