"""Audit log writer persisting full RunState JSON artifacts."""

from __future__ import annotations

import re
from pathlib import Path

from app.schemas.run_state import RunState

_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def write_audit_log(state: RunState, audit_dir: Path) -> Path:
    """Persist ``state`` as formatted JSON inside ``audit_dir``."""

    if not _SAFE_RUN_ID_RE.match(state.run_id):
        raise ValueError(f"Unsafe run_id for audit log filename: {state.run_id!r}")

    audit_dir.mkdir(parents=True, exist_ok=True)
    target = (audit_dir.resolve() / f"{state.run_id}.json").resolve()
    if target.parent != audit_dir.resolve():
        raise ValueError("Resolved audit log path escaped audit_dir")

    target.write_text(state.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return target
