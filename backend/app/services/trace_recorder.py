"""Trace event recorder for agent steps."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from time import perf_counter
from typing import Any

from app.schemas.enums import TraceStatus
from app.schemas.run_state import RunState
from app.schemas.trace import ToolCallRecord, TraceEvent


@dataclass
class TraceStepContext:
    """Mutable handle passed into a traced step block."""

    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    status: TraceStatus = TraceStatus.OK
    error: str | None = None

    def add_tool_call(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        output_summary: str | None = None,
        error: str | None = None,
    ) -> None:
        """Record a tool call executed during this step."""

        self.tool_calls.append(
            ToolCallRecord(
                name=name,
                arguments=arguments or {},
                output_summary=output_summary,
                error=error,
            )
        )

    def mark_fallback(self, reason: str) -> None:
        """Mark the step as having fallen back to a deterministic template."""

        self.status = TraceStatus.FALLBACK
        self.error = reason


class TraceRecorder:
    """Records structured TraceEvent objects onto a RunState."""

    def __init__(self, state: RunState) -> None:
        self._state = state

    @contextmanager
    def step(self, agent: str, step: str) -> Iterator[TraceStepContext]:
        """Measure and emit a TraceEvent for the wrapped block."""

        ctx = TraceStepContext()
        started_at = datetime.now(timezone.utc)
        start_mono = perf_counter()
        try:
            yield ctx
        except Exception as exc:
            ctx.status = TraceStatus.ERROR
            ctx.error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            ended_at = datetime.now(timezone.utc)
            duration_ms = round((perf_counter() - start_mono) * 1000.0, 3)
            event = TraceEvent(
                agent=agent,
                step=step,
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                tool_calls=ctx.tool_calls,
                status=ctx.status,
                error=ctx.error,
            )
            self._state.trace.append(event)
