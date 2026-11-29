from __future__ import annotations

import json
from pathlib import Path

from .database import SQLiteDatabase
from .models import DemoDatasetSummary, DemoManifest, SeedSummary, SecurityEvent
from .repository import count_security_events, insert_security_event


def load_demo_manifest(project_root: Path) -> DemoManifest:
    manifest_path = project_root / "demo" / "expected_detections.json"
    raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    return DemoManifest.model_validate(raw_manifest)


def load_dataset_events(project_root: Path, dataset_id: str) -> list[SecurityEvent]:
    dataset_path = project_root / "demo" / "datasets" / f"{dataset_id}.json"
    raw_events = json.loads(dataset_path.read_text(encoding="utf-8"))
    return [SecurityEvent.model_validate(raw_event) for raw_event in raw_events]


def list_demo_dataset_summaries(project_root: Path) -> list[DemoDatasetSummary]:
    manifest = load_demo_manifest(project_root)
    summaries: list[DemoDatasetSummary] = []
    for detection in manifest.expected_detections:
        events = load_dataset_events(project_root, detection.dataset_id)
        summaries.append(
            DemoDatasetSummary(
                dataset_id=detection.dataset_id,
                event_count=len(events),
                expected_rule_id=detection.expected_alert.rule_id,
                expected_attack_type=detection.expected_alert.attack_type,
                expected_severity=detection.expected_alert.severity,
                risk_score_target=detection.expected_alert.risk_score_target,
            )
        )
    return summaries


def seed_demo_events(database: SQLiteDatabase, project_root: Path) -> SeedSummary:
    """Load Phase 0 events into SQLite without running detection rules."""

    manifest = load_demo_manifest(project_root)
    with database.session() as connection:
        for detection in manifest.expected_detections:
            events = load_dataset_events(project_root, detection.dataset_id)
            event_ids = {event.id for event in events}
            missing_evidence = set(detection.expected_alert.evidence_event_ids) - event_ids
            if missing_evidence:
                missing = ", ".join(sorted(missing_evidence))
                raise ValueError(f"Dataset {detection.dataset_id} is missing evidence events: {missing}")
            for event in events:
                insert_security_event(connection, event)
        total_events = count_security_events(connection)

    return SeedSummary(
        datasets=len(manifest.expected_detections),
        events=total_events,
    )
