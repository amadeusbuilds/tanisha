from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.ai.service import AnalysisResult
from app.models import Alert, SecurityEvent


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_phase0_event_fixture_loads_through_typed_model():
    raw_events = json.loads(
        (PROJECT_ROOT / "demo" / "datasets" / "ssh_brute_force.json").read_text(encoding="utf-8")
    )

    event = SecurityEvent.model_validate(raw_events[0])

    assert event.id == "evt_ssh_001"
    assert event.event_type == "ssh_login_failed"
    assert event.success is False


def test_alert_model_rejects_risk_score_outside_contract():
    with pytest.raises(ValidationError):
        Alert.model_validate(
            {
                "schema_version": "1.0",
                "id": "alrt_invalid",
                "title": "Invalid score",
                "attack_type": "brute_force",
                "severity": "critical",
                "risk_score": 101,
                "status": "new",
                "evidence_event_ids": ["evt_ssh_001"],
                "created_at": "2026-09-06T10:50:00Z",
            }
        )


def test_phase5_analysis_schema_matches_structured_response_model():
    schema = json.loads(
        (PROJECT_ROOT / "contracts" / "analysis.schema.json").read_text(encoding="utf-8")
    )

    assert schema["title"] == "AlertAnalysis"
    assert set(schema["required"]) == set(AnalysisResult.model_fields)
    assert schema["properties"]["provider"]["pattern"] == "^[A-Za-z0-9_.-]+$"
