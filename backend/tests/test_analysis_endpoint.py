from __future__ import annotations


def test_analysis_endpoint_returns_structured_fallback_for_selected_alert(client):
    alert = client.get("/api/alerts").json()[0]

    response = client.post(f"/api/alerts/{alert['id']}/analyze")

    assert response.status_code == 200
    analysis = response.json()
    assert set(analysis) == {
        "summary",
        "confidence",
        "observed_evidence",
        "likely_impact",
        "recommended_actions",
        "missing_information",
        "questions_for_analyst",
        "provider",
    }
    assert analysis["provider"] == "deterministic_fallback"
    assert analysis["confidence"] in {"low", "medium", "high"}
    assert analysis["observed_evidence"]
    assert any(event_id in item for event_id in alert["evidence_event_ids"] for item in analysis["observed_evidence"])


def test_analysis_endpoint_covers_all_five_seeded_alerts(client):
    alerts = client.get("/api/alerts").json()

    assert len(alerts) == 5
    for alert in alerts:
        response = client.post(f"/api/alerts/{alert['id']}/analyze")

        assert response.status_code == 200
        analysis = response.json()
        assert analysis["provider"] == "deterministic_fallback"
        assert analysis["summary"]
        assert analysis["recommended_actions"]
        assert any(
            event_id in item
            for event_id in alert["evidence_event_ids"]
            for item in analysis["observed_evidence"]
        )


def test_analysis_endpoint_returns_clear_not_found_error(client):
    response = client.post("/api/alerts/alrt_missing_phase5/analyze")

    assert response.status_code == 404
    assert response.json()["detail"] == {
        "code": "alert_not_found",
        "message": "Alert not found: alrt_missing_phase5",
    }


def test_analysis_endpoint_is_read_only_for_alert_state(client):
    alert_id = client.get("/api/alerts").json()[0]["id"]
    before = client.get(f"/api/alerts/{alert_id}").json()

    response = client.post(f"/api/alerts/{alert_id}/analyze")

    after = client.get(f"/api/alerts/{alert_id}").json()
    assert response.status_code == 200
    assert after == before
