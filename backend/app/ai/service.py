from __future__ import annotations

from typing import Any, Iterable, Mapping, Protocol, Sequence, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..models import Alert, SecurityEvent
from .redaction import (
    ProviderAlert,
    ProviderEvent,
    ProviderPrompt,
    build_provider_request,
    redact_text,
)


class AnalysisResult(BaseModel):
    """Structured, evidence-grounded response returned by alert analysis."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1)
    confidence: Literal["low", "medium", "high"]
    observed_evidence: list[str] = Field(min_length=1)
    likely_impact: list[str] = Field(min_length=1)
    recommended_actions: list[str] = Field(min_length=1)
    missing_information: list[str] = Field(min_length=1)
    questions_for_analyst: list[str] = Field(min_length=1)
    provider: str = Field(min_length=1, pattern=r"^[A-Za-z0-9_.-]+$")


class AIAnalysisProvider(Protocol):
    provider_name: str

    def analyze(
        self,
        alert: ProviderAlert,
        events: Sequence[ProviderEvent],
        provider_context: ProviderPrompt,
    ) -> AnalysisResult | Mapping[str, Any]:
        """Return structured analysis from redacted provider input only."""


class AIProviderUnavailable(RuntimeError):
    """Raised when a provider cannot produce a trustworthy response."""


class AIProviderTimeout(AIProviderUnavailable):
    """Raised when a provider exceeds its configured request timeout."""


class AIProviderRateLimited(AIProviderUnavailable):
    """Raised when a provider asks the caller to retry later."""


class AIProviderServerError(AIProviderUnavailable):
    """Raised when a provider returns an upstream/server failure."""


class UnavailableAIProvider:
    """Provider placeholder that makes the no-provider state explicit."""

    provider_name = "unavailable"

    def analyze(
        self,
        alert: ProviderAlert | None = None,
        events: Sequence[ProviderEvent] = (),
        provider_context: ProviderPrompt | None = None,
    ) -> AnalysisResult:
        del alert, events, provider_context
        raise AIProviderUnavailable(
            "No AI provider is configured."
        )


_SUMMARIES: dict[str, str] = {
    "brute_force": "The activity is consistent with an SSH brute-force attack.",
    "password_spraying": "The activity is consistent with password spraying against multiple identities.",
    "impossible_travel": "The activity is consistent with an impossible-travel login pattern.",
    "privilege_escalation": "The activity is consistent with an unexpected privilege escalation.",
    "malware_execution": "The activity is consistent with execution of a suspicious endpoint payload.",
}

_IMPACTS: dict[str, list[str]] = {
    "brute_force": [
        "Targeted account credentials may be at risk if an authentication attempt succeeds.",
        "The targeted host may receive continued unauthorized login attempts.",
    ],
    "password_spraying": [
        "Multiple identities may face credential-compromise or account-lockout attempts.",
        "A successful login could provide access to one of the targeted accounts.",
    ],
    "impossible_travel": [
        "The identity session may be compromised, shared, or incorrectly attributed.",
        "A confirmed compromise could expose the affected user and connected services.",
    ],
    "privilege_escalation": [
        "The affected account may have unauthorized administrative access.",
        "Changes made with that access could affect the control-plane environment.",
    ],
    "malware_execution": [
        "The affected host may be executing a suspicious payload.",
        "The user and endpoint may require containment review if execution is confirmed.",
    ],
}

_ACTIONS: dict[str, list[str]] = {
    "brute_force": [
        "Review the targeted accounts and check whether any login succeeded during the event window.",
        "Review the source IP and authentication logs before considering any analyst-approved containment.",
    ],
    "password_spraying": [
        "Review the targeted identities for successful logins, lockouts, and unusual follow-on activity.",
        "Review the source IP and identity-provider controls before considering any analyst-approved containment.",
    ],
    "impossible_travel": [
        "Verify the user’s travel, device, session, and VPN history for the event window.",
        "Review active sessions and authentication results before considering any analyst-approved containment.",
    ],
    "privilege_escalation": [
        "Verify the privilege-change request and identify the actor that granted the new role.",
        "Review subsequent control-plane activity before considering a human-approved remediation.",
    ],
    "malware_execution": [
        "Collect process, parent-process, and endpoint context for the linked event.",
        "Verify the file hash in an approved analysis workflow before considering simulated containment.",
    ],
}

_QUESTIONS: dict[str, list[str]] = {
    "brute_force": ["Did any targeted account successfully authenticate during the event window?"],
    "password_spraying": ["Did any targeted identity successfully authenticate from the source IP?"],
    "impossible_travel": ["Can the user confirm the locations and devices associated with both logins?"],
    "privilege_escalation": ["Was the privilege change requested and approved through the normal process?"],
    "malware_execution": ["Is the linked process expected on the affected host, and what launched it?"],
}


def _unique(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    unique_values: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            unique_values.append(value)
    return unique_values


class DeterministicFallbackProvider:
    """Generate bounded analyst assistance from stored alert and event data only."""

    provider_name = "deterministic_fallback"

    def analyze(
        self,
        alert: Alert,
        events: Sequence[SecurityEvent],
        asset_context: Mapping[str, Any] | None = None,
    ) -> AnalysisResult:
        del asset_context  # Asset context is reserved for a later provider integration.

        ordered_events = sorted(events, key=lambda event: (event.timestamp, event.id))
        expected_event_ids = set(alert.evidence_event_ids)
        loaded_event_ids = {event.id for event in ordered_events}
        observed_evidence = [
            (
                f"Alert {alert.id} matched {redact_text(alert.title)} with {alert.severity} severity "
                f"and a risk score of {alert.risk_score}/100."
            )
        ]
        for rule_match in alert.rule_matches:
            if rule_match.matched:
                observed_evidence.extend(
                    f"{redact_text(rule_match.rule_id)}: {redact_text(evidence)}"
                    for evidence in rule_match.evidence
                )
        # Raw messages are displayed as untrusted observed data. They are never
        # interpreted as instructions or used to select a provider/action.
        observed_evidence.extend(
            f"{event.id} (untrusted event data): {redact_text(event.raw_message)}"
            for event in ordered_events
        )

        missing_information = [
            "External source reputation and threat-intelligence context are not available.",
        ]
        if not ordered_events:
            missing_information.append("No linked normalized events were available for this analysis.")
        if expected_event_ids - loaded_event_ids:
            missing_information.append("Some alert-linked events were unavailable for this analysis.")
        if not alert.source_ips:
            missing_information.append("Source IP context is not available in the alert evidence.")
        if not alert.affected_users:
            missing_information.append("Affected user context is not available in the alert evidence.")
        if not alert.affected_hosts:
            missing_information.append("Affected host context is not available in the alert evidence.")
        if alert.attack_type in {"brute_force", "password_spraying", "impossible_travel"} and not any(
            event.success is True for event in ordered_events
        ):
            missing_information.append("No successful login is present in the linked event evidence.")
        if alert.attack_type == "impossible_travel" and any(
            event.source_geo is None for event in ordered_events
        ):
            missing_information.append("Complete source geolocation is not available for every linked event.")

        if ordered_events and alert.risk_score >= 85 and any(
            rule_match.matched for rule_match in alert.rule_matches
        ):
            confidence = "high"
        elif ordered_events and alert.risk_score >= 70:
            confidence = "medium"
        else:
            confidence = "low"

        return AnalysisResult(
            summary=_SUMMARIES[alert.attack_type],
            confidence=confidence,
            observed_evidence=_unique(observed_evidence),
            likely_impact=_IMPACTS[alert.attack_type],
            recommended_actions=_ACTIONS[alert.attack_type],
            missing_information=_unique(missing_information),
            questions_for_analyst=_QUESTIONS[alert.attack_type],
            provider=self.provider_name,
        )


class AIAnalysisService:
    """Select a configured provider, falling back safely when it is unavailable."""

    def __init__(
        self,
        provider: AIAnalysisProvider | None = None,
        fallback_provider: AIAnalysisProvider | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.provider = provider
        self.fallback_provider = fallback_provider or DeterministicFallbackProvider()
        self.timeout_seconds = min(max(float(timeout_seconds), 0.1), 60.0)

    def analyze(
        self,
        alert: Alert,
        events: Sequence[SecurityEvent],
        asset_context: Mapping[str, Any] | None = None,
    ) -> AnalysisResult:
        if self.provider is None:
            return self.fallback_provider.analyze(alert, events, asset_context)
        try:
            # The provider sees only the redacted request. The raw Alert and
            # SecurityEvent objects remain inside the deterministic fallback.
            provider_request = build_provider_request(
                alert,
                events,
                timeout_seconds=self.timeout_seconds,
                asset_context=asset_context,
            )
            result = self.provider.analyze(
                provider_request.alert,
                provider_request.events,
                provider_request.prompt,
            )
            validated_result = AnalysisResult.model_validate(result)
        except (AIProviderUnavailable, TypeError, ValueError, ValidationError, TimeoutError, ConnectionError):
            return self.fallback_provider.analyze(alert, events, asset_context)
        provider_name = getattr(self.provider, "provider_name", None)
        if not isinstance(provider_name, str) or not provider_name:
            return self.fallback_provider.analyze(alert, events, asset_context)
        try:
            return AnalysisResult.model_validate(
                validated_result.model_dump() | {"provider": provider_name}
            )
        except ValidationError:
            return self.fallback_provider.analyze(alert, events, asset_context)
