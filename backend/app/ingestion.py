from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, Literal, cast

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .models import SecurityEvent, Severity
from .repository import insert_security_event, security_event_exists


IngestionFormat = Literal["json", "csv", "text"]


class IngestionPayloadError(ValueError):
    def __init__(self, code: str, message: str, fields: list[str] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.fields = fields or []


class RecordValidationError(IngestionPayloadError):
    def __init__(
        self,
        code: str,
        message: str,
        fields: list[str] | None = None,
        raw_event: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(code, message, fields)
        self.raw_event = raw_event


class IngestedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event: SecurityEvent
    raw_event: dict[str, Any]
    normalized_severity: Severity | None = None


class IngestionError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_index: int = Field(ge=1)
    code: str
    message: str
    fields: list[str] = Field(default_factory=list)
    raw_event: dict[str, Any] | None = None


class IngestionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: IngestionFormat
    accepted: int = Field(ge=0)
    rejected: int = Field(ge=0)
    duplicates: int = Field(ge=0)
    events: list[IngestedEvent]
    errors: list[IngestionError]


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_")


_FIELD_ALIASES = {
    "id": "id",
    "event_id": "id",
    "eventid": "id",
    "timestamp": "timestamp",
    "time": "timestamp",
    "ts": "timestamp",
    "event_time": "timestamp",
    "event_timestamp": "timestamp",
    "source_type": "source_type",
    "source": "source_type",
    "source_system": "source_type",
    "event_type": "event_type",
    "event": "event_type",
    "type": "event_type",
    "event_name": "event_type",
    "source_ip": "source_ip",
    "ip": "source_ip",
    "src_ip": "source_ip",
    "source_address": "source_ip",
    "destination_host": "destination_host",
    "destination": "destination_host",
    "dest_host": "destination_host",
    "host": "destination_host",
    "hostname": "destination_host",
    "device": "destination_host",
    "device_name": "destination_host",
    "username": "username",
    "user": "username",
    "user_name": "username",
    "account": "username",
    "principal": "username",
    "success": "success",
    "outcome": "success",
    "source_geo": "source_geo",
    "geo": "source_geo",
    "location": "source_geo",
    "process_name": "process_name",
    "process": "process_name",
    "image": "process_name",
    "file_hash": "file_hash",
    "hash": "file_hash",
    "sha256": "file_hash",
    "privilege_from": "privilege_from",
    "previous_privilege": "privilege_from",
    "old_role": "privilege_from",
    "privilege_to": "privilege_to",
    "new_privilege": "privilege_to",
    "new_role": "privilege_to",
    "role": "privilege_to",
    "target_account": "target_account",
    "target_user": "target_account",
    "raw_message": "raw_message",
    "message": "raw_message",
    "raw": "raw_message",
    "log": "raw_message",
    "raw_log": "raw_message",
    "severity": "severity",
    "priority": "severity",
    "risk_level": "severity",
}

_SOURCE_TYPE_ALIASES = {
    "linux_auth": "linux_auth",
    "linux_authentication": "linux_auth",
    "linux": "linux_auth",
    "linux_auth_log": "linux_auth",
    "ssh": "linux_auth",
    "ssh_auth": "linux_auth",
    "identity_provider": "identity_provider",
    "identity": "identity_provider",
    "idp": "identity_provider",
    "sso": "identity_provider",
    "endpoint": "endpoint",
    "edr": "endpoint",
    "workstation": "endpoint",
    "cloud_audit": "cloud_audit",
    "cloud": "cloud_audit",
    "cloudtrail": "cloud_audit",
}

_EVENT_TYPE_ALIASES = {
    "ssh_login_failed": "ssh_login_failed",
    "ssh_failed": "ssh_login_failed",
    "failed_password": "ssh_login_failed",
    "failed_ssh_login": "ssh_login_failed",
    "ssh_login_success": "ssh_login_success",
    "ssh_success": "ssh_login_success",
    "successful_ssh_login": "ssh_login_success",
    "login_failed": "login_failed",
    "failed_login": "login_failed",
    "authentication_failure": "login_failed",
    "auth_failed": "login_failed",
    "login_failure": "login_failed",
    "login_success": "login_success",
    "successful_login": "login_success",
    "authentication_success": "login_success",
    "auth_success": "login_success",
    "privilege_change": "privilege_change",
    "privilege_escalation": "privilege_change",
    "role_change": "privilege_change",
    "role_granted": "privilege_change",
    "sudo": "privilege_change",
    "process_start": "process_start",
    "process_execution": "process_start",
    "process_started": "process_start",
    "execution": "process_start",
    "malware_indicator": "malware_indicator",
    "malware_detection": "malware_indicator",
    "malware_found": "malware_indicator",
    "malicious_hash": "malware_indicator",
}

_SEVERITY_ALIASES = {
    "critical": "critical",
    "crit": "critical",
    "p1": "critical",
    "high": "high",
    "error": "high",
    "p2": "high",
    "medium": "medium",
    "med": "medium",
    "warning": "medium",
    "warn": "medium",
    "p3": "medium",
    "low": "low",
    "info": "low",
    "informational": "low",
    "notice": "low",
    "p4": "low",
}

_STRING_FIELDS = (
    "id",
    "source_type",
    "event_type",
    "source_ip",
    "destination_host",
    "username",
    "process_name",
    "file_hash",
    "privilege_from",
    "privilege_to",
    "target_account",
    "raw_message",
)


def _as_records(value: Any) -> list[Any]:
    if isinstance(value, dict) and "events" in value:
        value = value["events"]
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return value
    raise IngestionPayloadError(
        "invalid_payload",
        "The payload must be one event object, an array of events, or an object with an events array.",
    )


def parse_payload(payload: str, input_format: IngestionFormat) -> list[Any]:
    if not payload.strip():
        raise IngestionPayloadError("empty_payload", "The ingestion payload is empty.")

    if input_format == "json":
        try:
            return _as_records(json.loads(payload))
        except json.JSONDecodeError as exc:
            raise IngestionPayloadError(
                "invalid_json",
                f"The JSON payload could not be parsed: {exc.msg}.",
            ) from exc

    if input_format == "csv":
        reader = csv.DictReader(io.StringIO(payload))
        if not reader.fieldnames or not any(field.strip() for field in reader.fieldnames):
            raise IngestionPayloadError(
                "invalid_csv",
                "CSV input must include a header row.",
            )
        rows = []
        for row in reader:
            if not row or all(value is None or not str(value).strip() for value in row.values()):
                continue
            rows.append(dict(row))
        if not rows:
            raise IngestionPayloadError("empty_payload", "The CSV payload has no event rows.")
        return rows

    try:
        return _as_records(json.loads(payload))
    except json.JSONDecodeError:
        records: list[dict[str, Any]] = []
        for line_number, line in enumerate(payload.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                parsed_line = json.loads(line)
            except json.JSONDecodeError as exc:
                raise IngestionPayloadError(
                    "invalid_text",
                    f"Pasted text must contain JSON objects, one per line; line {line_number} is invalid.",
                    fields=[f"line_{line_number}"],
                ) from exc
            if not isinstance(parsed_line, dict):
                raise IngestionPayloadError(
                    "invalid_text",
                    f"Pasted text line {line_number} must contain a JSON object.",
                    fields=[f"line_{line_number}"],
                )
            records.append(parsed_line)
        if not records:
            raise IngestionPayloadError("empty_payload", "The pasted text has no event lines.")
        return records


def detect_input_format(explicit_format: str | None, content_type: str | None) -> IngestionFormat:
    if explicit_format:
        normalized = _slug(explicit_format)
        if normalized == "jsonl":
            normalized = "text"
        if normalized in {"json", "csv", "text"}:
            return cast(IngestionFormat, normalized)
        raise IngestionPayloadError(
            "unsupported_format",
            "The format must be json, csv, or text.",
            fields=["format"],
        )

    normalized_content_type = (content_type or "").split(";", 1)[0].strip().lower()
    if normalized_content_type in {"text/csv", "application/csv"}:
        return "csv"
    if normalized_content_type in {"text/plain", "application/x-ndjson", "application/ndjson"}:
        return "text"
    return "json"


def _canonicalize_record(raw_record: dict[str, Any]) -> dict[str, Any]:
    canonical: dict[str, Any] = {}
    for raw_key, value in raw_record.items():
        if not isinstance(raw_key, str):
            continue
        alias = _FIELD_ALIASES.get(_slug(raw_key))
        if alias is None:
            continue
        if alias not in canonical or _slug(raw_key) == alias:
            canonical[alias] = value
    return canonical


def _normalize_enum(value: Any, field: str, aliases: dict[str, str], error_code: str) -> str:
    if not isinstance(value, str):
        raise RecordValidationError(
            "invalid_field_type",
            f"{field} must be a string.",
            fields=[field],
        )
    normalized = aliases.get(_slug(value))
    if normalized is None:
        raise RecordValidationError(
            error_code,
            f"Unknown {field}: {value}.",
            fields=[field],
        )
    return normalized


def _normalize_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise RecordValidationError(
            "invalid_field_type",
            "timestamp must be a non-empty ISO-8601 string.",
            fields=["timestamp"],
        )
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = f"{candidate[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise RecordValidationError(
            "invalid_timestamp",
            f"Invalid timestamp: {value}.",
            fields=["timestamp"],
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _normalize_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = _slug(value)
        if normalized in {"true", "yes", "success", "succeeded", "1"}:
            return True
        if normalized in {"false", "no", "failure", "failed", "0"}:
            return False
    raise RecordValidationError(
        "invalid_field_type",
        "success must be a boolean or a recognized success/failure string.",
        fields=["success"],
    )


def _normalize_source_geo(value: Any) -> Any:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            raise RecordValidationError(
                "invalid_field_type",
                "source_geo must be an object or a JSON object string.",
                fields=["source_geo"],
            ) from exc
    if not isinstance(value, dict):
        raise RecordValidationError(
            "invalid_field_type",
            "source_geo must be an object.",
            fields=["source_geo"],
        )
    return value


def _pydantic_error(exc: ValidationError, raw_event: dict[str, Any]) -> RecordValidationError:
    fields: list[str] = []
    messages: list[str] = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"])
        if location not in fields:
            fields.append(location)
        messages.append(f"{location}: {error['msg']}")
    return RecordValidationError(
        "validation_error",
        "; ".join(messages),
        fields=fields,
        raw_event=raw_event,
    )


def normalize_record(
    raw_record: Any,
    source_type_override: str | None = None,
) -> IngestedEvent:
    if not isinstance(raw_record, dict):
        raise RecordValidationError(
            "invalid_record",
            "Each event record must be a JSON object or CSV row.",
        )

    canonical = _canonicalize_record(raw_record)
    if source_type_override and not canonical.get("source_type"):
        canonical["source_type"] = source_type_override

    for field in _STRING_FIELDS:
        if isinstance(canonical.get(field), str):
            canonical[field] = canonical[field].strip()

    missing = [
        field
        for field in ("id", "timestamp", "source_type", "event_type", "raw_message")
        if field not in canonical or canonical[field] is None or canonical[field] == ""
    ]
    if missing:
        raise RecordValidationError(
            "missing_required_field",
            f"Missing required field(s): {', '.join(missing)}.",
            fields=missing,
            raw_event=raw_record,
        )

    for field in _STRING_FIELDS:
        if field in canonical and canonical[field] is not None and not isinstance(canonical[field], str):
            raise RecordValidationError(
                "invalid_field_type",
                f"{field} must be a string.",
                fields=[field],
                raw_event=raw_record,
            )

    canonical["timestamp"] = _normalize_timestamp(canonical["timestamp"])
    canonical["source_type"] = _normalize_enum(
        canonical["source_type"],
        "source_type",
        _SOURCE_TYPE_ALIASES,
        "unknown_source_type",
    )
    canonical["event_type"] = _normalize_enum(
        canonical["event_type"],
        "event_type",
        _EVENT_TYPE_ALIASES,
        "unknown_event_type",
    )
    if "success" in canonical and canonical["success"] is not None:
        canonical["success"] = _normalize_bool(canonical["success"])
    if "source_geo" in canonical and canonical["source_geo"] is not None:
        canonical["source_geo"] = _normalize_source_geo(canonical["source_geo"])

    normalized_severity: Severity | None = None
    if "severity" in canonical and canonical["severity"] is not None:
        normalized_severity = cast(
            Severity,
            _normalize_enum(
                canonical["severity"],
                "severity",
                _SEVERITY_ALIASES,
                "invalid_severity",
            ),
        )
        del canonical["severity"]

    try:
        event = SecurityEvent.model_validate(canonical)
    except ValidationError as exc:
        raise _pydantic_error(exc, raw_record) from exc

    return IngestedEvent(
        event=event,
        raw_event=raw_record,
        normalized_severity=normalized_severity,
    )


def ingest_records(
    connection: sqlite3.Connection,
    raw_records: list[Any],
    input_format: IngestionFormat,
    source_type_override: str | None = None,
) -> IngestionResponse:
    accepted_events: list[IngestedEvent] = []
    errors: list[IngestionError] = []
    rejected = 0
    duplicates = 0
    seen_ids: set[str] = set()

    for record_index, raw_record in enumerate(raw_records, start=1):
        try:
            normalized = normalize_record(raw_record, source_type_override=source_type_override)
        except RecordValidationError as exc:
            rejected += 1
            errors.append(
                IngestionError(
                    record_index=record_index,
                    code=exc.code,
                    message=str(exc),
                    fields=exc.fields,
                    raw_event=exc.raw_event if exc.raw_event is not None else raw_record if isinstance(raw_record, dict) else None,
                )
            )
            continue

        event_id = normalized.event.id
        if event_id in seen_ids or security_event_exists(connection, event_id):
            duplicates += 1
            errors.append(
                IngestionError(
                    record_index=record_index,
                    code="duplicate",
                    message=f"Event id already exists: {event_id}.",
                    fields=["id"],
                    raw_event=normalized.raw_event,
                )
            )
            continue

        try:
            insert_security_event(
                connection,
                normalized.event,
                raw_event=normalized.raw_event,
                normalized_severity=normalized.normalized_severity,
            )
        except sqlite3.IntegrityError:
            duplicates += 1
            errors.append(
                IngestionError(
                    record_index=record_index,
                    code="duplicate",
                    message=f"Event id already exists: {event_id}.",
                    fields=["id"],
                    raw_event=normalized.raw_event,
                )
            )
            continue

        seen_ids.add(event_id)
        accepted_events.append(normalized)

    return IngestionResponse(
        format=input_format,
        accepted=len(accepted_events),
        rejected=rejected,
        duplicates=duplicates,
        events=accepted_events,
        errors=errors,
    )
