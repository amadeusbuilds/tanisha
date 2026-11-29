from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from .config import PROJECT_ROOT


ContractName = Literal["security_event", "alert"]

CONTRACT_PATHS: dict[ContractName, Path] = {
    "security_event": PROJECT_ROOT / "contracts" / "security-event.schema.json",
    "alert": PROJECT_ROOT / "contracts" / "alert.schema.json",
}


def load_contract_schema(name: ContractName, project_root: Path = PROJECT_ROOT) -> dict:
    """Load a Phase 0 JSON Schema so startup and tests use the existing contracts."""

    schema_filename = CONTRACT_PATHS[name].name
    schema_path = project_root / "contracts" / schema_filename
    return json.loads(schema_path.read_text(encoding="utf-8"))


def ensure_contracts(project_root: Path = PROJECT_ROOT) -> dict[ContractName, dict]:
    schemas = {
        name: load_contract_schema(name, project_root)
        for name in CONTRACT_PATHS
    }
    if schemas["security_event"].get("title") != "SecurityEvent":
        raise ValueError("The SecurityEvent contract title is invalid.")
    if schemas["alert"].get("title") != "Alert":
        raise ValueError("The Alert contract title is invalid.")
    return schemas
