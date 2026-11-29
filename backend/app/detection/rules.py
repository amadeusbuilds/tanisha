from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from itertools import combinations
from math import asin, cos, radians, sin, sqrt
import re
from typing import Callable, Iterable

from ..models import AttackType, SecurityEvent, Severity


@dataclass(frozen=True)
class RuleDefinition:
    rule_id: str
    name: str
    description: str
    matching_conditions: tuple[str, ...]
    required_fields: tuple[str, ...]
    severity: Severity
    risk_score: int
    recommended_next_action: str
    expected_positive_case: str
    expected_negative_case: str
    attack_type: AttackType


@dataclass(frozen=True)
class DetectionCandidate:
    rule: RuleDefinition
    events: tuple[SecurityEvent, ...]
    evidence: tuple[str, ...]
    score_factors: tuple[tuple[str, int, str], ...]
    confidence: float


BRUTE_FORCE_WINDOW = timedelta(minutes=10)
BRUTE_FORCE_THRESHOLD = 5
SENSITIVE_ACCOUNTS = frozenset({"admin", "root", "administrator"})
PASSWORD_SPRAY_WINDOW = timedelta(minutes=10)
PASSWORD_SPRAY_THRESHOLD = 4
IMPOSSIBLE_TRAVEL_WINDOW = timedelta(minutes=60)
IMPOSSIBLE_TRAVEL_MIN_DISTANCE_KM = 500
IMPOSSIBLE_TRAVEL_MIN_SPEED_KMH = 800
EARTH_RADIUS_KM = 6371.0
STANDARD_PRIVILEGES = frozenset({"standard_user", "basic_user", "normal_user"})
ELEVATED_PRIVILEGES = frozenset(
    {"global_admin", "global_administrator", "administrator", "super_admin"}
)
SYNTHETIC_SUSPICIOUS_HASHES = frozenset({"f" * 64})


SSH_BRUTE_FORCE_RULE = RuleDefinition(
    rule_id="ssh_bruteforce_v1",
    name="Multiple failed SSH logins detected",
    description="Detect repeated failed SSH authentication from one source in a short window.",
    matching_conditions=(
        "source_type is linux_auth",
        "event_type is ssh_login_failed and success is false",
        "at least five events share a source IP within ten minutes",
        "at least one target account is sensitive",
    ),
    required_fields=("timestamp", "source_type", "event_type", "source_ip", "username", "success"),
    severity="critical",
    risk_score=94,
    recommended_next_action="Investigate the source IP and verify the affected accounts before considering a simulated block.",
    expected_positive_case="Eight failed SSH attempts from one external IP against admin/root within eight minutes.",
    expected_negative_case="Four failed SSH attempts, or attempts spread beyond the ten-minute window, without an alert.",
    attack_type="brute_force",
)


RuleMatcher = Callable[[list[SecurityEvent]], list[DetectionCandidate]]


def _ordered_events(events: Iterable[SecurityEvent]) -> list[SecurityEvent]:
    return sorted(events, key=lambda event: (event.timestamp, event.id))


def match_ssh_bruteforce(events: list[SecurityEvent]) -> list[DetectionCandidate]:
    eligible = [
        event
        for event in events
        if event.source_type == "linux_auth"
        and event.event_type == "ssh_login_failed"
        and event.success is False
        and event.source_ip
        and event.username
    ]
    by_source: dict[str, list[SecurityEvent]] = {}
    for event in eligible:
        by_source.setdefault(event.source_ip or "", []).append(event)

    candidates: list[DetectionCandidate] = []
    for source_ip, source_events in sorted(by_source.items()):
        ordered = _ordered_events(source_events)
        for start_index, first_event in enumerate(ordered):
            window_events = tuple(
                event
                for event in ordered[start_index:]
                if event.timestamp - first_event.timestamp <= BRUTE_FORCE_WINDOW
            )
            sensitive_accounts = sorted(
                {
                    event.username
                    for event in window_events
                    if event.username and event.username.casefold() in SENSITIVE_ACCOUNTS
                }
            )
            if len(window_events) < BRUTE_FORCE_THRESHOLD or not sensitive_accounts:
                continue

            host_names = sorted(
                {event.destination_host for event in window_events if event.destination_host}
            )
            window_minutes = int(
                (window_events[-1].timestamp - window_events[0].timestamp).total_seconds() // 60
            )
            evidence = (
                f"Repeated failed SSH logins from one source IP: {source_ip} ({len(window_events)} events).",
                f"A short correlation window: {window_minutes} minutes, within the ten-minute rule window.",
                f"A sensitive target account is involved: {', '.join(sensitive_accounts)}.",
            )
            score_factors = (
                ("base severity", 50, "The pattern is a repeated authentication failure sequence."),
                ("event volume", 20, f"The correlation window contains {len(window_events)} failed SSH events."),
                ("short window", 10, "The events occur within the ten-minute brute-force window."),
                ("sensitive account", 14, f"The target includes {', '.join(sensitive_accounts)}."),
            )
            candidates.append(
                DetectionCandidate(
                    rule=SSH_BRUTE_FORCE_RULE,
                    events=window_events,
                    evidence=evidence,
                    score_factors=score_factors,
                    confidence=0.98,
                )
            )
            break

    return candidates


PASSWORD_SPRAY_RULE = RuleDefinition(
    rule_id="password_spraying_v1",
    name="Password spraying detected",
    description="Detect one identity-provider source failing authentication against multiple usernames.",
    matching_conditions=(
        "source_type is identity_provider",
        "event_type is login_failed and success is false",
        "at least four distinct usernames share a source IP within ten minutes",
    ),
    required_fields=("timestamp", "source_type", "event_type", "source_ip", "username", "success"),
    severity="high",
    risk_score=84,
    recommended_next_action="Review the source IP, targeted accounts, and authentication controls before taking a simulated containment action.",
    expected_positive_case="Five failed identity-provider logins from one source against five usernames within five minutes.",
    expected_negative_case="Failures against fewer than four distinct usernames or outside the ten-minute window without an alert.",
    attack_type="password_spraying",
)


def match_password_spraying(events: list[SecurityEvent]) -> list[DetectionCandidate]:
    eligible = [
        event
        for event in events
        if event.source_type == "identity_provider"
        and event.event_type == "login_failed"
        and event.success is False
        and event.source_ip
        and event.username
    ]
    by_source: dict[str, list[SecurityEvent]] = {}
    for event in eligible:
        by_source.setdefault(event.source_ip or "", []).append(event)

    candidates: list[DetectionCandidate] = []
    for source_ip, source_events in sorted(by_source.items()):
        ordered = _ordered_events(source_events)
        for start_index, first_event in enumerate(ordered):
            window_events = tuple(
                event
                for event in ordered[start_index:]
                if event.timestamp - first_event.timestamp <= PASSWORD_SPRAY_WINDOW
            )
            usernames = sorted(
                {event.username for event in window_events if event.username}
            )
            if len(usernames) < PASSWORD_SPRAY_THRESHOLD:
                continue

            window_minutes = int(
                (window_events[-1].timestamp - window_events[0].timestamp).total_seconds() // 60
            )
            evidence = (
                f"One source IP targeted multiple usernames: {source_ip} targeted {len(usernames)} accounts.",
                f"The failures occurred within a short window: {window_minutes} minutes, within the ten-minute rule window.",
                "All correlated events are failed identity-provider logins.",
            )
            score_factors = (
                ("base severity", 45, "The pattern is consistent with password spraying."),
                ("target diversity", 20, f"The source targeted {len(usernames)} distinct usernames."),
                ("short window", 9, "The events occur within the ten-minute spraying window."),
                ("source consistency", 10, "The failed attempts share one source IP."),
            )
            candidates.append(
                DetectionCandidate(
                    rule=PASSWORD_SPRAY_RULE,
                    events=window_events,
                    evidence=evidence,
                    score_factors=score_factors,
                    confidence=0.96,
                )
            )
            break

    return candidates


IMPOSSIBLE_TRAVEL_RULE = RuleDefinition(
    rule_id="impossible_travel_v1",
    name="Impossible travel detected",
    description="Detect successful identity-provider logins from distant locations in an operationally impossible interval.",
    matching_conditions=(
        "source_type is identity_provider",
        "event_type is login_success and success is true",
        "the same username has two different source IPs and valid source geolocation",
        "locations are at least 500 km apart and imply at least 800 km/h within sixty minutes",
    ),
    required_fields=(
        "timestamp",
        "source_type",
        "event_type",
        "source_ip",
        "username",
        "success",
        "source_geo",
    ),
    severity="high",
    risk_score=88,
    recommended_next_action="Verify the user's travel and session activity, then investigate or revoke suspicious sessions if confirmed.",
    expected_positive_case="One user logs in from New York and Singapore fifteen minutes apart.",
    expected_negative_case="The same user logs in from nearby locations or with enough elapsed time for travel without an alert.",
    attack_type="impossible_travel",
)


def _distance_km(first: SecurityEvent, second: SecurityEvent) -> float:
    assert first.source_geo is not None
    assert second.source_geo is not None
    first_lat = radians(first.source_geo.latitude)
    second_lat = radians(second.source_geo.latitude)
    delta_lat = radians(second.source_geo.latitude - first.source_geo.latitude)
    delta_lon = radians(second.source_geo.longitude - first.source_geo.longitude)
    haversine = (
        sin(delta_lat / 2) ** 2
        + cos(first_lat) * cos(second_lat) * sin(delta_lon / 2) ** 2
    )
    return 2 * EARTH_RADIUS_KM * asin(sqrt(haversine))


def match_impossible_travel(events: list[SecurityEvent]) -> list[DetectionCandidate]:
    eligible = [
        event
        for event in events
        if event.source_type == "identity_provider"
        and event.event_type == "login_success"
        and event.success is True
        and event.source_ip
        and event.username
        and event.source_geo is not None
    ]
    by_user: dict[str, list[SecurityEvent]] = {}
    for event in eligible:
        by_user.setdefault(event.username or "", []).append(event)

    candidates: list[DetectionCandidate] = []
    for username, user_events in sorted(by_user.items()):
        ordered = _ordered_events(user_events)
        for first_event, second_event in combinations(ordered, 2):
            elapsed = second_event.timestamp - first_event.timestamp
            elapsed_minutes = elapsed.total_seconds() / 60
            if elapsed <= timedelta(0) or elapsed > IMPOSSIBLE_TRAVEL_WINDOW:
                continue
            if first_event.source_ip == second_event.source_ip:
                continue
            distance = _distance_km(first_event, second_event)
            speed = distance / (elapsed.total_seconds() / 3600)
            if distance < IMPOSSIBLE_TRAVEL_MIN_DISTANCE_KM or speed < IMPOSSIBLE_TRAVEL_MIN_SPEED_KMH:
                continue

            evidence = (
                f"The same user logged in successfully from two distant locations: {username} ({first_event.source_geo.city}, {second_event.source_geo.city}).",
                f"The time between logins is operationally impossible for the distance: {distance:.0f} km in {elapsed_minutes:.1f} minutes ({speed:.0f} km/h implied).",
                f"The successful logins used different source IPs: {first_event.source_ip} and {second_event.source_ip}.",
            )
            score_factors = (
                ("base severity", 50, "The pattern contains successful logins from separated locations."),
                ("geographic distance", 24, f"The locations are approximately {distance:.0f} km apart."),
                ("impossible timing", 14, f"The implied travel speed is approximately {speed:.0f} km/h."),
            )
            candidates.append(
                DetectionCandidate(
                    rule=IMPOSSIBLE_TRAVEL_RULE,
                    events=(first_event, second_event),
                    evidence=evidence,
                    score_factors=score_factors,
                    confidence=0.94,
                )
            )
            break

    return candidates


PRIVILEGE_CHANGE_RULE = RuleDefinition(
    rule_id="privilege_change_v1",
    name="Suspicious privilege change detected",
    description="Detect a standard user receiving a global administrator-level privilege.",
    matching_conditions=(
        "source_type is cloud_audit",
        "event_type is privilege_change",
        "privilege_from is a standard-user role",
        "privilege_to is a global administrator role",
    ),
    required_fields=(
        "timestamp",
        "source_type",
        "event_type",
        "username",
        "target_account",
        "privilege_from",
        "privilege_to",
    ),
    severity="critical",
    risk_score=92,
    recommended_next_action="Verify the change request and audit the granting actor before reversing or simulating containment.",
    expected_positive_case="A standard user is granted global_admin in the cloud control plane.",
    expected_negative_case="A standard user receives a non-administrative role or an already-approved routine change.",
    attack_type="privilege_escalation",
)


def _normalized_label(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.strip().casefold()).strip("_")


def match_privilege_change(events: list[SecurityEvent]) -> list[DetectionCandidate]:
    candidates: list[DetectionCandidate] = []
    for event in _ordered_events(events):
        if (
            event.source_type != "cloud_audit"
            or event.event_type != "privilege_change"
            or not event.username
            or not event.target_account
            or not event.privilege_from
            or not event.privilege_to
            or _normalized_label(event.privilege_from) not in STANDARD_PRIVILEGES
            or _normalized_label(event.privilege_to) not in ELEVATED_PRIVILEGES
        ):
            continue

        evidence = (
            f"A standard user was granted a global administrator role: {event.target_account} ({event.privilege_from} -> {event.privilege_to}).",
            f"The privilege change affected {event.username} on {event.destination_host or 'the cloud control plane'}.",
        )
        score_factors = (
            ("base severity", 60, "The event changes an account's authorization level."),
            ("administrator elevation", 32, f"The account moved from {event.privilege_from} to {event.privilege_to}."),
        )
        candidates.append(
            DetectionCandidate(
                rule=PRIVILEGE_CHANGE_RULE,
                events=(event,),
                evidence=evidence,
                score_factors=score_factors,
                confidence=0.99,
            )
        )
    return candidates


MALWARE_EXECUTION_RULE = RuleDefinition(
    rule_id="malware_execution_v1",
    name="Malware execution indicator detected",
    description="Detect an endpoint process start carrying the Phase 0 synthetic suspicious hash.",
    matching_conditions=(
        "source_type is endpoint",
        "event_type is process_start or malware_indicator",
        "file_hash matches the local synthetic suspicious-hash set",
        "the affected host, process, and user are present",
    ),
    required_fields=(
        "timestamp",
        "source_type",
        "event_type",
        "destination_host",
        "username",
        "process_name",
        "file_hash",
    ),
    severity="critical",
    risk_score=96,
    recommended_next_action="Isolate the endpoint in simulation, collect the process details, and verify the hash through approved analysis.",
    expected_positive_case="A process start on an endpoint carries the Phase 0 synthetic suspicious hash.",
    expected_negative_case="A process start with a different hash or missing execution context without an alert.",
    attack_type="malware_execution",
)


def match_malware_execution(events: list[SecurityEvent]) -> list[DetectionCandidate]:
    candidates: list[DetectionCandidate] = []
    for event in _ordered_events(events):
        if (
            event.source_type != "endpoint"
            or event.event_type not in {"process_start", "malware_indicator"}
            or not event.destination_host
            or not event.username
            or not event.process_name
            or not event.file_hash
            or event.file_hash.casefold() not in SYNTHETIC_SUSPICIOUS_HASHES
        ):
            continue

        evidence = (
            f"A process start matched the synthetic suspicious file hash: {event.process_name} on {event.destination_host}.",
            f"The affected endpoint and user are identified: {event.destination_host} / {event.username}.",
            f"The matched file hash is {event.file_hash}.",
        )
        score_factors = (
            ("base severity", 60, "The event is an endpoint execution indicator."),
            ("known synthetic hash", 20, "The file hash is in the local Phase 0 suspicious-hash set."),
            ("endpoint context", 10, f"The affected endpoint is {event.destination_host}."),
            ("user context", 6, f"The process was associated with {event.username}."),
        )
        candidates.append(
            DetectionCandidate(
                rule=MALWARE_EXECUTION_RULE,
                events=(event,),
                evidence=evidence,
                score_factors=score_factors,
                confidence=0.99,
            )
        )
    return candidates


RULE_MATCHERS: tuple[tuple[RuleDefinition, RuleMatcher], ...] = (
    (SSH_BRUTE_FORCE_RULE, match_ssh_bruteforce),
    (PASSWORD_SPRAY_RULE, match_password_spraying),
    (IMPOSSIBLE_TRAVEL_RULE, match_impossible_travel),
    (PRIVILEGE_CHANGE_RULE, match_privilege_change),
    (MALWARE_EXECUTION_RULE, match_malware_execution),
)
