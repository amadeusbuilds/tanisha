from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Iterator

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import ValidationError

from .ai.providers import MockAIProvider
from .ai.service import AIAnalysisService, AnalysisResult, UnavailableAIProvider
from .config import Settings
from .contracts import ensure_contracts
from .database import SQLiteDatabase
from .demo import list_demo_dataset_summaries, seed_demo_events
from .detection import DetectionRunResponse, run_detection
from .ingestion import (
    IngestionPayloadError,
    IngestionResponse,
    detect_input_format,
    ingest_records,
    parse_payload,
)
from .models import Alert, AlertUpdateRequest, DemoDatasetSummary, SecurityEvent
from .repository import get_alert, list_alerts, list_security_events, update_alert


def create_app(
    database_path: str | Path | None = None,
    seed_demo: bool = True,
    project_root: Path | None = None,
) -> FastAPI:
    settings = Settings.from_env(database_path=database_path, project_root=project_root)
    database = SQLiteDatabase(
        settings.database_path,
        migration_dir=settings.project_root / "backend" / "migrations",
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> Iterator[None]:
        ensure_contracts(settings.project_root)
        database.migrate()
        if seed_demo:
            application.state.seed_summary = seed_demo_events(database, settings.project_root)
        else:
            application.state.seed_summary = {"datasets": 0, "events": 0}
        application.state.detection_summary = run_detection(database)
        application.state.database = database
        application.state.settings = settings
        configured_provider = None
        if settings.ai_provider == "mock":
            # The mock adapter is intentionally response-less in the running
            # application. Tests inject a response; the demo falls back safely.
            configured_provider = MockAIProvider()
        elif settings.ai_provider != "deterministic_fallback":
            # No external provider has been approved in the blueprint. Do not
            # interpret an arbitrary environment value as permission to call it.
            configured_provider = UnavailableAIProvider()
        application.state.analysis_service = AIAnalysisService(
            provider=configured_provider,
            timeout_seconds=settings.ai_timeout_seconds,
        )
        yield

    application = FastAPI(
        title="AI SOC Analyst API",
        version="0.1.0",
        description="Phase 5.3 advisory alert analysis with a safe provider boundary and deterministic fallback.",
        lifespan=lifespan,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.frontend_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["*"],
    )

    @application.get("/health", tags=["foundation"])
    def health(request: Request) -> dict:
        seed_summary = request.app.state.seed_summary
        if hasattr(seed_summary, "model_dump"):
            seed_summary = seed_summary.model_dump()
        return {
            "status": "ok",
            "service": "ai-soc-analyst-api",
            "phase": "dashboard",
            "database": "ready",
            "seed": seed_summary,
            "detection": {
                "processed_events": application.state.detection_summary.processed_events,
                "matched_rules": application.state.detection_summary.matched_rules,
                "new_alerts": application.state.detection_summary.new_alerts,
                "existing_alerts": application.state.detection_summary.existing_alerts,
            },
            "contracts": {
                "security_event": "contracts/security-event.schema.json",
                "alert": "contracts/alert.schema.json",
            },
        }

    @application.get("/api/demo/datasets", response_model=list[DemoDatasetSummary], tags=["foundation"])
    def demo_datasets(request: Request) -> list[DemoDatasetSummary]:
        return list_demo_dataset_summaries(request.app.state.settings.project_root)

    @application.post("/api/logs/ingest", response_model=IngestionResponse, tags=["ingestion"])
    async def ingest_logs(
        request: Request,
        format: str | None = Query(default=None, description="json, csv, or text/JSONL"),
        source_type: str | None = Query(default=None, description="Optional source type applied when a record omits it"),
    ) -> IngestionResponse:
        content_type = request.headers.get("content-type")
        try:
            input_format = detect_input_format(format, content_type)
            body = await request.body()
            payload = body.decode("utf-8")
            raw_records = parse_payload(payload, input_format)
        except UnicodeDecodeError as exc:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "invalid_encoding",
                    "message": "The ingestion body must be UTF-8 text.",
                    "fields": [],
                },
            ) from exc
        except IngestionPayloadError as exc:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": exc.code,
                    "message": str(exc),
                    "fields": exc.fields,
                },
            ) from exc

        with request.app.state.database.session() as connection:
            ingestion_response = ingest_records(
                connection,
                raw_records,
                input_format,
                source_type_override=source_type,
            )
        request.app.state.detection_summary = run_detection(request.app.state.database)
        return ingestion_response

    @application.post(
        "/api/detection/run",
        response_model=DetectionRunResponse,
        tags=["detection"],
    )
    def detection_run(request: Request) -> DetectionRunResponse:
        request.app.state.detection_summary = run_detection(request.app.state.database)
        return request.app.state.detection_summary

    @application.post(
        "/api/alerts/{alert_id}/analyze",
        response_model=AnalysisResult,
        tags=["analysis"],
    )
    def analyze_alert(alert_id: str, request: Request) -> AnalysisResult:
        try:
            with request.app.state.database.session() as connection:
                alert = get_alert(connection, alert_id)
                if alert is None:
                    raise HTTPException(
                        status_code=404,
                        detail={"code": "alert_not_found", "message": f"Alert not found: {alert_id}"},
                    )
                events = list_security_events(connection, set(alert.evidence_event_ids))
            return request.app.state.analysis_service.analyze(alert, events)
        except HTTPException:
            raise
        except (ValidationError, ValueError) as exc:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "analysis_invalid_data",
                    "message": "The selected alert or linked evidence is not valid for analysis.",
                    "fields": [],
                },
            ) from exc

    @application.get("/api/alerts/{alert_id}/events", response_model=list[SecurityEvent], tags=["alerts"])
    def alert_events(alert_id: str, request: Request) -> list[SecurityEvent]:
        with request.app.state.database.session() as connection:
            alert = get_alert(connection, alert_id)
            if alert is None:
                raise HTTPException(
                    status_code=404,
                    detail={"code": "alert_not_found", "message": f"Alert not found: {alert_id}"},
                )
            return list_security_events(connection, set(alert.evidence_event_ids))

    @application.get("/api/alerts/{alert_id}", response_model=Alert, tags=["alerts"])
    def alert_detail(alert_id: str, request: Request) -> Alert:
        with request.app.state.database.session() as connection:
            alert = get_alert(connection, alert_id)
            if alert is None:
                raise HTTPException(
                    status_code=404,
                    detail={"code": "alert_not_found", "message": f"Alert not found: {alert_id}"},
                )
            return alert

    @application.patch("/api/alerts/{alert_id}", response_model=Alert, tags=["alerts"])
    def update_alert_detail(
        alert_id: str,
        payload: AlertUpdateRequest,
        request: Request,
    ) -> Alert:
        if payload.status is None and payload.assigned_to is None:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "empty_update",
                    "message": "Provide a status or assigned_to value.",
                    "fields": ["status", "assigned_to"],
                },
            )
        with request.app.state.database.session() as connection:
            alert = update_alert(
                connection,
                alert_id,
                status=payload.status,
                assigned_to=payload.assigned_to,
            )
            if alert is None:
                raise HTTPException(
                    status_code=404,
                    detail={"code": "alert_not_found", "message": f"Alert not found: {alert_id}"},
                )
            return alert

    @application.get("/api/alerts", response_model=list[Alert], tags=["alerts"])
    def alerts(request: Request) -> list[Alert]:
        with request.app.state.database.session() as connection:
            return list_alerts(connection)

    return application


app = create_app()
