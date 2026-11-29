from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field

from ..database import SQLiteDatabase
from ..models import Alert, RuleMatch, ScoreFactor, SecurityEvent
from ..repository import alert_exists, list_security_events, upsert_alert
from .rules import DetectionCandidate, RULE_MATCHERS


class DetectionRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    processed_events: int = Field(ge=0)
    matched_rules: int = Field(ge=0)
    new_alerts: int = Field(ge=0)
    existing_alerts: int = Field(ge=0)
    alerts: list[Alert]


def clamp_score(score: int) -> int:
    return max(0, min(100, score))


def _alert_id(candidate: DetectionCandidate) -> str:
    anchor_event_id = sorted(candidate.events, key=lambda event: (event.timestamp, event.id))[0].id
    return f"alrt_{candidate.rule.rule_id}_{anchor_event_id}"


def _build_alert(candidate: DetectionCandidate) -> Alert:
    ordered_events = sorted(candidate.events, key=lambda event: (event.timestamp, event.id))
    event_ids = [event.id for event in ordered_events]
    score = clamp_score(sum(contribution for _, contribution, _ in candidate.score_factors))
    return Alert(
        schema_version="1.0",
        id=_alert_id(candidate),
        title=candidate.rule.name,
        attack_type=candidate.rule.attack_type,
        severity=candidate.rule.severity,
        risk_score=score,
        status="new",
        evidence_event_ids=event_ids,
        source_ips=sorted({event.source_ip for event in ordered_events if event.source_ip}),
        affected_users=sorted({event.username for event in ordered_events if event.username}),
        affected_hosts=sorted(
            {event.destination_host for event in ordered_events if event.destination_host}
        ),
        rule_matches=[
            RuleMatch(
                rule_id=candidate.rule.rule_id,
                matched=True,
                score_contribution=score,
                evidence=list(candidate.evidence),
                confidence=candidate.confidence,
            )
        ],
        score_factors=[
            ScoreFactor(name=name, contribution=contribution, explanation=explanation)
            for name, contribution, explanation in candidate.score_factors
        ],
        created_at=max(event.timestamp for event in ordered_events).astimezone(timezone.utc),
    )


def detect_events(events: list[SecurityEvent]) -> list[Alert]:
    alerts: list[Alert] = []
    for _, matcher in RULE_MATCHERS:
        alerts.extend(_build_alert(candidate) for candidate in matcher(events))
    return alerts


def run_detection(database: SQLiteDatabase) -> DetectionRunResponse:
    with database.session() as connection:
        events = list_security_events(connection)
        alerts = detect_events(events)
        new_alerts = 0
        existing_alerts = 0
        for alert in alerts:
            if alert_exists(connection, alert.id):
                existing_alerts += 1
            else:
                new_alerts += 1
            upsert_alert(connection, alert)

    return DetectionRunResponse(
        processed_events=len(events),
        matched_rules=len(alerts),
        new_alerts=new_alerts,
        existing_alerts=existing_alerts,
        alerts=alerts,
    )
