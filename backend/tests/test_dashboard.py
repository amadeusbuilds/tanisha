from __future__ import annotations


def first_alert_id(client) -> str:
    alerts = client.get("/api/alerts").json()
    assert alerts
    return alerts[0]["id"]


def test_alert_detail_and_event_timeline_reuse_contract_fields(client):
    alert_id = first_alert_id(client)

    detail_response = client.get(f"/api/alerts/{alert_id}")
    events_response = client.get(f"/api/alerts/{alert_id}/events")

    assert detail_response.status_code == 200
    assert events_response.status_code == 200
    alert = detail_response.json()
    events = events_response.json()
    assert alert["id"] == alert_id
    assert alert["evidence_event_ids"] == [event["id"] for event in events]
    assert [event["timestamp"] for event in events] == sorted(event["timestamp"] for event in events)
    assert all(event["raw_message"] for event in events)


def test_alert_detail_and_timeline_return_clear_not_found_errors(client):
    missing_id = "alrt_missing_phase4"

    detail_response = client.get(f"/api/alerts/{missing_id}")
    events_response = client.get(f"/api/alerts/{missing_id}/events")

    assert detail_response.status_code == 404
    assert detail_response.json()["detail"]["code"] == "alert_not_found"
    assert events_response.status_code == 404
    assert events_response.json()["detail"]["code"] == "alert_not_found"


def test_alert_status_and_assignment_can_be_updated_without_changing_evidence(client):
    alert_id = first_alert_id(client)
    before = client.get(f"/api/alerts/{alert_id}").json()

    response = client.patch(
        f"/api/alerts/{alert_id}",
        json={"status": "investigating", "assigned_to": "analyst.demo"},
    )

    assert response.status_code == 200
    updated = response.json()
    assert updated["status"] == "investigating"
    assert updated["assigned_to"] == "analyst.demo"
    assert updated["evidence_event_ids"] == before["evidence_event_ids"]
    assert updated["risk_score"] == before["risk_score"]

    persisted = client.get(f"/api/alerts/{alert_id}").json()
    assert persisted["status"] == "investigating"
    assert persisted["assigned_to"] == "analyst.demo"


def test_alert_update_rejects_empty_or_invalid_updates(client):
    alert_id = first_alert_id(client)

    empty_response = client.patch(f"/api/alerts/{alert_id}", json={})
    invalid_response = client.patch(
        f"/api/alerts/{alert_id}",
        json={"status": "blocked"},
    )

    assert empty_response.status_code == 422
    assert empty_response.json()["detail"]["code"] == "empty_update"
    assert invalid_response.status_code == 422


def test_alert_update_returns_not_found_for_unknown_alert(client):
    response = client.patch(
        "/api/alerts/alrt_missing_phase4",
        json={"status": "closed"},
    )

    assert response.status_code == 404
    assert response.json()["detail"]["code"] == "alert_not_found"
