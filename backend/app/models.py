from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


SourceType = Literal["linux_auth", "identity_provider", "endpoint", "cloud_audit"]
EventType = Literal[
    "ssh_login_failed",
    "ssh_login_success",
    "login_failed",
    "login_success",
    "privilege_change",
    "process_start",
    "malware_indicator",
]
AttackType = Literal[
    "brute_force",
    "password_spraying",
    "impossible_travel",
    "privilege_escalation",
    "malware_execution",
]
Severity = Literal["critical", "high", "medium", "low"]
AlertStatus = Literal["new", "investigating", "closed"]


class SourceGeo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    country_code: str = Field(pattern=r"^[A-Z]{2}$")
    city: str = Field(min_length=1)
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)


class SecurityEvent(BaseModel):
    """Typed representation of contracts/security-event.schema.json."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^evt_[A-Za-z0-9_-]+$")
    timestamp: datetime
    source_type: SourceType
    event_type: EventType
    source_ip: str | None = Field(default=None, min_length=1)
    destination_host: str | None = Field(default=None, min_length=1)
    username: str | None = Field(default=None, min_length=1)
    success: bool | None = None
    source_geo: SourceGeo | None = None
    process_name: str | None = Field(default=None, min_length=1)
    file_hash: str | None = Field(default=None, pattern=r"^[A-Fa-f0-9]{64}$")
    privilege_from: str | None = Field(default=None, min_length=1)
    privilege_to: str | None = Field(default=None, min_length=1)
    target_account: str | None = Field(default=None, min_length=1)
    raw_message: str = Field(min_length=1)


class RuleMatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1)
    matched: bool
    score_contribution: int
    evidence: list[str] = Field(min_length=1)
    confidence: float | None = Field(default=None, ge=0, le=1)


class ScoreFactor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    contribution: int
    explanation: str = Field(min_length=1)


class Alert(BaseModel):
    """Typed representation of contracts/alert.schema.json."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    id: str = Field(pattern=r"^alrt_[A-Za-z0-9_-]+$")
    title: str = Field(min_length=1)
    attack_type: AttackType
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    status: AlertStatus
    evidence_event_ids: list[str] = Field(min_length=1)
    source_ips: list[str] = Field(default_factory=list)
    affected_users: list[str] = Field(default_factory=list)
    affected_hosts: list[str] = Field(default_factory=list)
    rule_matches: list[RuleMatch] = Field(default_factory=list)
    score_factors: list[ScoreFactor] = Field(default_factory=list)
    created_at: datetime
    assigned_to: str | None = Field(default=None, min_length=1)


class AlertUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AlertStatus | None = None
    assigned_to: str | None = Field(default=None, min_length=1)


class ExpectedAlert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1)
    attack_type: AttackType
    severity: Severity
    risk_score_target: int = Field(ge=0, le=100)
    evidence_event_ids: list[str] = Field(min_length=1)
    required_evidence: list[str] = Field(min_length=1)


class ExpectedDetection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset_id: str = Field(min_length=1)
    expected_alert: ExpectedAlert


class DemoManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    fixture_notes: list[str]
    supported_incident_types: list[AttackType]
    expected_detections: list[ExpectedDetection]


class SeedSummary(BaseModel):
    datasets: int
    events: int


class DemoDatasetSummary(BaseModel):
    dataset_id: str
    event_count: int
    expected_rule_id: str
    expected_attack_type: AttackType
    expected_severity: Severity
    risk_score_target: int = Field(ge=0, le=100)
