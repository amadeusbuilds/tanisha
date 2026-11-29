from __future__ import annotations

from pathlib import Path

from app.database import SQLiteDatabase
from app.demo import seed_demo_events


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_demo_seed_is_idempotent(tmp_path: Path):
    database = SQLiteDatabase(
        tmp_path / "soc.db",
        migration_dir=PROJECT_ROOT / "backend" / "migrations",
    )
    database.migrate()

    first = seed_demo_events(database, PROJECT_ROOT)
    second = seed_demo_events(database, PROJECT_ROOT)

    assert first.model_dump() == {"datasets": 5, "events": 17}
    assert second.model_dump() == {"datasets": 5, "events": 17}
