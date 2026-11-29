from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from .models import Alert, SecurityEvent


def _serialize_datetime(value: datetime) -> str:
    if value.tzinfo is None:
        return value.isoformat()
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _serialize_json(value: object) -> str:
    return json.dumps(value, separators=(",", ":"))


def insert_security_event(
    connection: sqlite3.Connection,
    event: SecurityEvent,
    raw_event: Any | None = None,
    normalized_severity: str | None = None,
) -> None:
    source_geo = event.source_geo.model_dump() if event.source_geo else None
    preserved_raw_event = raw_event if raw_event is not None else event.model_dump(mode="json")
    connection.execute(
        """
        INSERT OR IGNORE INTO security_events (
            id, timestamp, source_type, event_type, source_ip,
            destination_host, username, success, source_geo_json,
            process_name, file_hash, privilege_from, privilege_to,
            target_account, raw_message, raw_event_json, ingestion_severity
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event.id,
            _serialize_datetime(event.timestamp),
            event.source_type,
            event.event_type,
            event.source_ip,
            event.destination_host,
            event.username,
            None if event.success is None else int(event.success),
            None if source_geo is None else _serialize_json(source_geo),
            event.process_name,
            event.file_hash,
            event.privilege_from,
            event.privilege_to,
            event.target_account,
            event.raw_message,
            _serialize_json(preserved_raw_event),
            normalized_severity,
        ),
    )


def security_event_exists(connection: sqlite3.Connection, event_id: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM security_events WHERE id = ? LIMIT 1",
        (event_id,),
    ).fetchone()
    return row is not None


def _event_from_row(row: sqlite3.Row) -> SecurityEvent:
    return SecurityEvent.model_validate(
        {
            "id": row["id"],
            "timestamp": row["timestamp"],
            "source_type": row["source_type"],
            "event_type": row["event_type"],
            "source_ip": row["source_ip"],
            "destination_host": row["destination_host"],
            "username": row["username"],
            "success": None if row["success"] is None else bool(row["success"]),
            "source_geo": json.loads(row["source_geo_json"]) if row["source_geo_json"] else None,
            "process_name": row["process_name"],
            "file_hash": row["file_hash"],
            "privilege_from": row["privilege_from"],
            "privilege_to": row["privilege_to"],
            "target_account": row["target_account"],
            "raw_message": row["raw_message"],
        }
    )


def list_security_events(
    connection: sqlite3.Connection,
    event_ids: set[str] | None = None,
) -> list[SecurityEvent]:
    if event_ids is None:
        rows = connection.execute(
            "SELECT * FROM security_events ORDER BY timestamp ASC, id ASC"
        ).fetchall()
    elif not event_ids:
        return []
    else:
        placeholders = ",".join("?" for _ in event_ids)
        rows = connection.execute(
            f"SELECT * FROM security_events WHERE id IN ({placeholders}) ORDER BY timestamp ASC, id ASC",
            tuple(sorted(event_ids)),
        ).fetchall()
    return [_event_from_row(row) for row in rows]


def count_security_events(connection: sqlite3.Connection) -> int:
    row = connection.execute("SELECT COUNT(*) AS count FROM security_events").fetchone()
    return int(row["count"])


def _alert_from_row(row: sqlite3.Row) -> Alert:
    return Alert.model_validate(
        {
            "schema_version": row["schema_version"],
            "id": row["id"],
            "title": row["title"],
            "attack_type": row["attack_type"],
            "severity": row["severity"],
            "risk_score": row["risk_score"],
            "status": row["status"],
            "evidence_event_ids": json.loads(row["evidence_event_ids_json"]),
            "source_ips": json.loads(row["source_ips_json"]),
            "affected_users": json.loads(row["affected_users_json"]),
            "affected_hosts": json.loads(row["affected_hosts_json"]),
            "rule_matches": json.loads(row["rule_matches_json"]),
            "score_factors": json.loads(row["score_factors_json"]),
            "created_at": row["created_at"],
            "assigned_to": row["assigned_to"],
        }
    )


def list_alerts(connection: sqlite3.Connection) -> list[Alert]:
    rows = connection.execute(
        "SELECT * FROM alerts ORDER BY created_at DESC, id DESC"
    ).fetchall()
    return [_alert_from_row(row) for row in rows]


def get_alert(connection: sqlite3.Connection, alert_id: str) -> Alert | None:
    row = connection.execute(
        "SELECT * FROM alerts WHERE id = ? LIMIT 1",
        (alert_id,),
    ).fetchone()
    return _alert_from_row(row) if row else None


def update_alert(
    connection: sqlite3.Connection,
    alert_id: str,
    status: str | None = None,
    assigned_to: str | None = None,
) -> Alert | None:
    updates: list[str] = []
    values: list[str] = []
    if status is not None:
        updates.append("status = ?")
        values.append(status)
    if assigned_to is not None:
        updates.append("assigned_to = ?")
        values.append(assigned_to)
    if not updates:
        return get_alert(connection, alert_id)

    values.append(alert_id)
    connection.execute(
        f"UPDATE alerts SET {', '.join(updates)} WHERE id = ?",
        tuple(values),
    )
    return get_alert(connection, alert_id)


def alert_exists(connection: sqlite3.Connection, alert_id: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM alerts WHERE id = ? LIMIT 1",
        (alert_id,),
    ).fetchone()
    return row is not None


def upsert_alert(connection: sqlite3.Connection, alert: Alert) -> bool:
    """Persist one contract-shaped alert and report whether it already existed."""

    existed = alert_exists(connection, alert.id)
    connection.execute(
        """
        INSERT INTO alerts (
            id, schema_version, title, attack_type, severity, risk_score,
            status, evidence_event_ids_json, source_ips_json,
            affected_users_json, affected_hosts_json, rule_matches_json,
            score_factors_json, created_at, assigned_to
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            schema_version = excluded.schema_version,
            title = excluded.title,
            attack_type = excluded.attack_type,
            severity = excluded.severity,
            risk_score = excluded.risk_score,
            evidence_event_ids_json = excluded.evidence_event_ids_json,
            source_ips_json = excluded.source_ips_json,
            affected_users_json = excluded.affected_users_json,
            affected_hosts_json = excluded.affected_hosts_json,
            rule_matches_json = excluded.rule_matches_json,
            score_factors_json = excluded.score_factors_json,
            created_at = excluded.created_at
        """,
        (
            alert.id,
            alert.schema_version,
            alert.title,
            alert.attack_type,
            alert.severity,
            alert.risk_score,
            alert.status,
            _serialize_json(alert.evidence_event_ids),
            _serialize_json(alert.source_ips),
            _serialize_json(alert.affected_users),
            _serialize_json(alert.affected_hosts),
            _serialize_json([match.model_dump(mode="json") for match in alert.rule_matches]),
            _serialize_json([factor.model_dump(mode="json") for factor in alert.score_factors]),
            _serialize_datetime(alert.created_at),
            alert.assigned_to,
        ),
    )
    return existed
