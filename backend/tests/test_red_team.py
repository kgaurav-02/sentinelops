"""Unit tests for RedTeamAgent strict parsing, retries, and fallbacks."""

from __future__ import annotations

import json

import pytest

from app.agents.red_team import RedTeamAgent, SYSTEM_PROMPT, build_template_attempt
from app.core.config import load_settings
from app.schemas import (
    ExploitSource,
    Finding,
    RunInput,
    RunState,
    Severity,
    SourceType,
    TraceStatus,
    VulnerabilityClass,
)
from app.services import TraceRecorder


def _make_finding(vuln_class: VulnerabilityClass) -> Finding:
    return Finding(
        rule_id="TEST-001",
        vuln_class=vuln_class,
        severity=Severity.HIGH,
        cwe="CWE-000",
        line=2,
        snippet="bad()",
        message="Test finding",
        evidence="test",
    )


def _make_state(code: str = "def target(x):\n    return x\n") -> RunState:
    return RunState(
        input=RunInput(
            source_type=SourceType.INLINE,
            code=code,
            filename="target.py",
        )
    )


@pytest.mark.parametrize("vuln_class", list(VulnerabilityClass))
def test_template_fallback_valid_for_every_vulnerability_class(
    vuln_class: VulnerabilityClass,
) -> None:
    finding = _make_finding(vuln_class)
    attempt = build_template_attempt(finding, target_function="target")
    assert attempt.finding_id == finding.finding_id
    assert attempt.vuln_class is vuln_class
    assert attempt.source is ExploitSource.TEMPLATE
    assert attempt.target_function == "target"
    assert attempt.success_indicator


def test_enable_live_llm_false_uses_template_and_records_fallback() -> None:
    settings = load_settings({"ENABLE_LIVE_LLM": "false"})
    agent = RedTeamAgent(settings=settings)
    state = _make_state()
    recorder = TraceRecorder(state)

    attempt = agent.generate_attempt(
        state=state,
        finding=_make_finding(VulnerabilityClass.SQL_INJECTION),
        target_function="target",
        recorder=recorder,
    )
    assert attempt.source is ExploitSource.TEMPLATE
    assert state.trace[-1].status is TraceStatus.FALLBACK
    assert "ENABLE_LIVE_LLM" in (state.trace[-1].error or "")


def test_invalid_llm_json_retries_once_then_falls_back() -> None:
    calls: list[tuple[str, str]] = []

    def bad_llm(system_prompt: str, user_prompt: str) -> str:
        calls.append((system_prompt, user_prompt))
        return "not valid json at all"

    settings = load_settings({"ENABLE_LIVE_LLM": "true", "ANTHROPIC_MODEL": "test-model"})
    agent = RedTeamAgent(settings=settings, llm_call=bad_llm)
    state = _make_state()
    recorder = TraceRecorder(state)

    attempt = agent.generate_attempt(
        state=state,
        finding=_make_finding(VulnerabilityClass.COMMAND_INJECTION),
        target_function="target",
        recorder=recorder,
    )
    assert len(calls) == 2
    assert attempt.source is ExploitSource.TEMPLATE
    assert state.trace[-1].status is TraceStatus.FALLBACK
    assert "invalid JSON after retry" in (state.trace[-1].error or "")
    assert "untrusted" in SYSTEM_PROMPT.lower()
    assert "<<<UNTRUSTED_CODE_DATA" in calls[0][1]
    assert "<<<END_UNTRUSTED_CODE_DATA>>>" in calls[0][1]


def test_valid_llm_response_on_retry_returns_llm_source() -> None:
    responses = iter(
        [
            "{bad json",
            json.dumps(
                {
                    "target_function": "target",
                    "payload": "127.0.0.1; echo OK_MARKER",
                    "success_indicator": "OK_MARKER",
                    "rationale": "Uses semicolon separator.",
                }
            ),
        ]
    )

    def flaky_llm(system_prompt: str, user_prompt: str) -> str:
        return next(responses)

    settings = load_settings({"ENABLE_LIVE_LLM": "true", "ANTHROPIC_MODEL": "test-model"})
    agent = RedTeamAgent(settings=settings, llm_call=flaky_llm)
    state = _make_state()
    recorder = TraceRecorder(state)

    attempt = agent.generate_attempt(
        state=state,
        finding=_make_finding(VulnerabilityClass.COMMAND_INJECTION),
        target_function="target",
        recorder=recorder,
    )
    assert attempt.source is ExploitSource.LLM
    assert attempt.payload == "127.0.0.1; echo OK_MARKER"
    assert state.trace[-1].status is TraceStatus.OK
    assert len(state.trace[-1].tool_calls) == 2


def test_llm_exception_falls_back_cleanly() -> None:
    def failing_llm(system_prompt: str, user_prompt: str) -> str:
        raise RuntimeError("credit balance is too low")

    settings = load_settings({"ENABLE_LIVE_LLM": "true", "ANTHROPIC_MODEL": "test-model"})
    agent = RedTeamAgent(settings=settings, llm_call=failing_llm)
    state = _make_state()
    recorder = TraceRecorder(state)

    attempt = agent.generate_attempt(
        state=state,
        finding=_make_finding(VulnerabilityClass.PATH_TRAVERSAL),
        target_function="target",
        recorder=recorder,
    )
    assert attempt.source is ExploitSource.TEMPLATE
    assert state.trace[-1].status is TraceStatus.FALLBACK
    assert "credit balance is too low" in (state.trace[-1].error or "")
