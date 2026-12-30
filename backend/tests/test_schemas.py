"""Unit tests for Pydantic RunState and TraceEvent schemas."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.schemas import (
    BlueTeamLLMOutput,
    ExploitAttempt,
    ExploitSource,
    Finding,
    JudgeLLMOutput,
    Patch,
    RedTeamLLMOutput,
    RunInput,
    RunState,
    SandboxResult,
    ScoreBreakdown,
    ScoreDeduction,
    Severity,
    SourceType,
    TraceEvent,
    TraceStatus,
    Verdict,
    VulnerabilityClass,
)


def test_run_state_defaults_and_empty_trace() -> None:
    state = RunState(
        input=RunInput(
            source_type=SourceType.INLINE,
            code="print('hello')",
            filename="hello.py",
        )
    )
    assert state.run_id
    assert state.findings == []
    assert state.exploit_attempts == []
    assert state.patch is None
    assert state.after_scan == []
    assert state.before_result is None
    assert state.after_result is None
    assert state.score_before is None
    assert state.score_after is None
    assert state.score_breakdown == ScoreBreakdown()
    assert state.verdict is None
    assert state.verdict_reason is None
    assert state.judge_explanation is None
    assert state.trace == []
    assert state.errors == []


def test_run_state_accepts_full_evidence_payload() -> None:
    finding = Finding(
        rule_id="CMD-001",
        vuln_class=VulnerabilityClass.COMMAND_INJECTION,
        severity=Severity.CRITICAL,
        cwe="CWE-78",
        line=12,
        snippet="subprocess.run(command, shell=True)",
        message="Unsanitized host passed to shell=True",
        evidence="ast.Call(subprocess.run)",
    )
    attempt = ExploitAttempt(
        finding_id=finding.finding_id,
        vuln_class=VulnerabilityClass.COMMAND_INJECTION,
        target_function="check_host_reachability",
        payload="127.0.0.1; echo SENTINELOPS_CMD_PWNED",
        success_indicator="SENTINELOPS_CMD_PWNED",
        rationale="Injects shell separator to print marker.",
        source=ExploitSource.TEMPLATE,
    )
    sandbox_result = SandboxResult(
        exploited=True,
        observed_indicator="SENTINELOPS_CMD_PWNED",
        stdout='{"exploited": true}',
        stderr="",
        exit_code=0,
        duration_ms=420.5,
        timed_out=False,
        docker_command=["docker", "run", "--network", "none"],
    )
    patch = Patch(
        finding_id=finding.finding_id,
        diff="--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+b\n",
        source=ExploitSource.TEMPLATE,
        rationale="Use arg list",
    )
    deduction = ScoreDeduction(
        finding_id=finding.finding_id,
        rule_id=finding.rule_id,
        points=40,
        reason="critical finding",
        evidence="subprocess.run(command, shell=True)",
    )
    state = RunState(
        input=RunInput(
            source_type=SourceType.PRESET,
            code="import os\n",
            filename="command_injection.py",
            preset_name="command_injection",
        ),
        findings=[finding],
        exploit_attempts=[attempt],
        patch=patch,
        before_result=sandbox_result,
        after_result=SandboxResult(exploited=False, duration_ms=10.0),
        score_before=40.0,
        score_after=100.0,
        score_breakdown=ScoreBreakdown(before_deductions=[deduction]),
        verdict=Verdict.GO,
        verdict_reason="Clean re-scan and no exploit.",
        judge_explanation="The patch fixed the issue.",
    )
    assert state.verdict is Verdict.GO
    assert state.findings[0].vuln_class is VulnerabilityClass.COMMAND_INJECTION
    assert state.before_result is not None
    assert state.before_result.exploited is True


def test_run_state_rejects_extra_fields_and_out_of_range_scores() -> None:
    run_input = RunInput(
        source_type=SourceType.INLINE,
        code="x = 1",
        filename="x.py",
    )
    with pytest.raises(ValidationError):
        RunState(input=run_input, score_before=150.0)

    with pytest.raises(ValidationError):
        RunState(input=run_input, unexpected="nope")  # type: ignore[call-arg]


def test_trace_event_rejects_invalid_timestamps_and_negative_duration() -> None:
    now = datetime.now(timezone.utc)
    with pytest.raises(ValidationError):
        TraceEvent(
            agent="scanner",
            step="scan",
            started_at=now,
            ended_at=now - timedelta(seconds=1),
            duration_ms=10.0,
            status=TraceStatus.OK,
        )

    with pytest.raises(ValidationError):
        TraceEvent(
            agent="scanner",
            step="scan",
            started_at=now,
            ended_at=now,
            duration_ms=-1.0,
            status=TraceStatus.OK,
        )


def test_finding_rejects_unknown_vulnerability_class() -> None:
    with pytest.raises(ValidationError):
        Finding(
            rule_id="BUF-001",
            vuln_class="buffer_overflow",  # type: ignore[arg-type]
            severity=Severity.HIGH,
            cwe="CWE-120",
            line=1,
            message="Out of scope",
        )


def test_llm_output_schemas_reject_extra_fields() -> None:
    with pytest.raises(ValidationError):
        RedTeamLLMOutput(
            target_function="f",
            payload="x",
            success_indicator="ok",
            rationale="why",
            source="llm",  # type: ignore[call-arg]
        )
    with pytest.raises(ValidationError):
        BlueTeamLLMOutput(new_function_source="def f():\n    pass\n", rationale="why", source="llm")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        JudgeLLMOutput(explanation="ok", verdict="GO")  # type: ignore[call-arg]
