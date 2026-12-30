"""Unit tests for JudgeAgent explanation and contradiction warning detection."""

from __future__ import annotations

import json

from app.agents.judge import JudgeAgent
from app.core.config import load_settings
from app.schemas import RunInput, RunState, SourceType, TraceStatus, Verdict
from app.services import TraceRecorder


def _state_with_verdict(verdict: Verdict, reason: str) -> RunState:
    return RunState(
        input=RunInput(
            source_type=SourceType.INLINE,
            code="def f(x):\n    return x\n",
            filename="f.py",
        ),
        score_before=20.0,
        score_after=40.0 if verdict is Verdict.NO_GO else 100.0,
        verdict=verdict,
        verdict_reason=reason,
    )


def test_judge_contradicting_explanation_emits_warning_and_preserves_verdict() -> None:
    state = _state_with_verdict(Verdict.NO_GO, "exploit still succeeds")
    recorder = TraceRecorder(state)

    def contradicting_llm(system_prompt: str, user_prompt: str) -> str:
        return json.dumps({"explanation": "Everything looks great and it is safe to ship!"})

    settings = load_settings({"ENABLE_LIVE_LLM": "true", "ANTHROPIC_MODEL": "test"})
    agent = JudgeAgent(settings=settings, llm_call=contradicting_llm)
    agent.explain(state, recorder)

    assert state.verdict is Verdict.NO_GO
    assert state.trace[-1].status is TraceStatus.WARNING
    assert "contradicts NO-GO" in (state.trace[-1].error or "")


def test_judge_template_fallback_when_live_llm_disabled() -> None:
    state = _state_with_verdict(Verdict.GO, "clean re-scan")
    recorder = TraceRecorder(state)
    settings = load_settings({"ENABLE_LIVE_LLM": "false"})
    agent = JudgeAgent(settings=settings)
    explanation = agent.explain(state, recorder)

    assert "Verdict: GO" in explanation
    assert state.trace[-1].status is TraceStatus.FALLBACK


def test_judge_invalid_json_retries_once_then_falls_back() -> None:
    calls = 0

    def bad_llm(system_prompt: str, user_prompt: str) -> str:
        nonlocal calls
        calls += 1
        return "{bad json"

    state = _state_with_verdict(Verdict.CONDITIONAL, "score 75")
    recorder = TraceRecorder(state)
    settings = load_settings({"ENABLE_LIVE_LLM": "true", "ANTHROPIC_MODEL": "test"})
    agent = JudgeAgent(settings=settings, llm_call=bad_llm)
    agent.explain(state, recorder)

    assert calls == 2
    assert state.verdict is Verdict.CONDITIONAL
    assert state.trace[-1].status is TraceStatus.FALLBACK


def test_judge_mentions_no_patch_when_patch_not_applied() -> None:
    from app.agents.judge import build_template_explanation
    from app.schemas import SandboxOutcome, SandboxResult
    from app.services.verdict import compute_verdict

    not_applied = SandboxResult(
        exploited=False,
        outcome=SandboxOutcome.NOT_APPLIED,
        stderr="No patch could be applied.",
        duration_ms=0.0,
    )
    verdict, reason = compute_verdict(after_scan=[], after_result=not_applied, score_after=40.0)
    assert verdict is Verdict.NO_GO
    assert "no patch could be applied" in reason.lower()

    state = _state_with_verdict(verdict, reason)
    state.patch_applied = False
    explanation = build_template_explanation(state)
    assert "no patch was applied" in explanation.lower()
