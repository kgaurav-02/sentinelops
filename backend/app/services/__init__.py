"""Service layer exports (lazy orchestrator import avoids circular dependencies)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from app.services.audit_log import write_audit_log
from app.services.diff_utils import (
    PatchApplicationError,
    PatchScopeError,
    apply_unified_diff,
    parse_unified_diff,
    validate_patch_scope,
)
from app.services.presets import PresetNotFoundError, list_presets, load_preset
from app.services.run_store import InMemoryRunStore
from app.services.scoring import score_findings
from app.services.trace_recorder import TraceRecorder, TraceStepContext
from app.services.verdict import compute_verdict

if TYPE_CHECKING:
    from app.services.orchestrator import PipelineOrchestrator

__all__ = [
    "InMemoryRunStore",
    "PatchApplicationError",
    "PatchScopeError",
    "PipelineOrchestrator",
    "PresetNotFoundError",
    "TraceRecorder",
    "TraceStepContext",
    "apply_unified_diff",
    "compute_verdict",
    "list_presets",
    "load_preset",
    "parse_unified_diff",
    "score_findings",
    "validate_patch_scope",
    "write_audit_log",
]


def __getattr__(name: str) -> Any:
    if name == "PipelineOrchestrator":
        from app.services.orchestrator import PipelineOrchestrator

        return PipelineOrchestrator
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
