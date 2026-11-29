from __future__ import annotations

from typing import Any, Mapping, Sequence

from .redaction import ProviderAlert, ProviderAnalysisRequest, ProviderEvent, ProviderPrompt
from .service import AnalysisResult, AIProviderUnavailable


class MockAIProvider:
    """Test-only adapter for exercising the provider boundary without a network call.

    It has no default response, so accidentally enabling it in a running demo
    safely returns to deterministic fallback instead of inventing an AI result.
    """

    provider_name = "mock_provider"

    def __init__(
        self,
        response: AnalysisResult | Mapping[str, Any] | None = None,
        *,
        error: Exception | None = None,
    ) -> None:
        self.response = response
        self.error = error
        self.requests: list[ProviderAnalysisRequest] = []

    def analyze(
        self,
        alert: ProviderAlert,
        events: Sequence[ProviderEvent],
        provider_context: ProviderPrompt,
    ) -> AnalysisResult | Mapping[str, Any]:
        request = ProviderAnalysisRequest(
            alert=alert,
            events=list(events),
            prompt=provider_context,
        )
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        if self.response is None:
            raise AIProviderUnavailable(
                "The mock provider has no test response configured."
            )
        return self.response
