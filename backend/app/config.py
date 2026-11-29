from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def default_database_path() -> Path:
    return PROJECT_ROOT / "backend" / "data" / "soc.db"


@dataclass(frozen=True)
class Settings:
    """Small environment-backed settings object for the demo foundation."""

    project_root: Path = PROJECT_ROOT
    database_path: Path = field(default_factory=default_database_path)
    frontend_origins: tuple[str, ...] = (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    )
    # Phase 5.3 intentionally has no approved external provider yet. These
    # settings make that decision explicit without making a network call.
    ai_provider: str = "deterministic_fallback"
    ai_model: str | None = None
    ai_timeout_seconds: float = 10.0
    ai_api_key: str | None = field(default=None, repr=False)

    @property
    def ai_api_key_configured(self) -> bool:
        return bool(self.ai_api_key)

    @classmethod
    def from_env(
        cls,
        database_path: str | Path | None = None,
        project_root: Path | None = None,
    ) -> "Settings":
        resolved_root = project_root or PROJECT_ROOT
        configured_database = database_path or os.getenv("SOC_DATABASE_PATH")
        resolved_database = Path(configured_database) if configured_database else resolved_root / "backend" / "data" / "soc.db"

        configured_origins = os.getenv("SOC_FRONTEND_ORIGINS")
        if configured_origins:
            origins = tuple(origin.strip() for origin in configured_origins.split(",") if origin.strip())
        else:
            origins = cls.frontend_origins

        configured_provider = os.getenv("SOC_AI_PROVIDER", "deterministic_fallback").strip().lower()
        ai_provider = configured_provider or "deterministic_fallback"
        ai_model = os.getenv("SOC_AI_MODEL") or None
        ai_api_key = os.getenv("SOC_AI_API_KEY") or None
        try:
            configured_timeout = float(os.getenv("SOC_AI_TIMEOUT_SECONDS", "10"))
        except ValueError:
            configured_timeout = 10.0
        ai_timeout_seconds = min(max(configured_timeout, 0.1), 60.0)

        return cls(
            project_root=resolved_root,
            database_path=resolved_database,
            frontend_origins=origins,
            ai_provider=ai_provider,
            ai_model=ai_model,
            ai_timeout_seconds=ai_timeout_seconds,
            ai_api_key=ai_api_key,
        )
