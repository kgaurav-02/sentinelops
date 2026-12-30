"""Unit tests for TraceRecorder."""

from __future__ import annotations

import pytest

from app.schemas import RunInput, RunState, SourceType, TraceStatus
from app.services import TraceRecorder


def _make_state() -> RunState:
    return RunState(
        input=RunInput(
            source_type=SourceType.INLINE,
            code="x = 1",
            filename="sample.py",
        )
    )


def test_trace_recorder_records_ok_event_with_tool_calls() -> None:
    state = _make_state()
    recorder = TraceRecorder(state)

    with recorder.step("scanner", "static_analysis") as ctx:
        ctx.add_tool_call(
            name="ast_parse",
            arguments={"filename": "sample.py"},
            output_summary="1 statement",
        )

    assert len(state.trace) == 1
    event = state.trace[0]
    assert event.agent == "scanner"
    assert event.step == "static_analysis"
    assert event.status is TraceStatus.OK
    assert event.duration_ms >= 0.0
    assert event.ended_at >= event.started_at
    assert event.error is None
    assert len(event.tool_calls) == 1
    assert event.tool_calls[0].name == "ast_parse"


def test_trace_recorder_records_fallback_event() -> None:
    state = _make_state()
    recorder = TraceRecorder(state)

    with recorder.step("red_team", "propose_exploit") as ctx:
        ctx.mark_fallback("LLM returned invalid JSON after retry")

    assert len(state.trace) == 1
    event = state.trace[0]
    assert event.status is TraceStatus.FALLBACK
    assert event.error == "LLM returned invalid JSON after retry"


def test_trace_recorder_records_error_and_reraises() -> None:
    state = _make_state()
    recorder = TraceRecorder(state)

    with pytest.raises(RuntimeError, match="boom"):
        with recorder.step("blue_team", "generate_patch"):
            raise RuntimeError("boom")

    assert len(state.trace) == 1
    event = state.trace[0]
    assert event.status is TraceStatus.ERROR
    assert event.error == "RuntimeError: boom"
