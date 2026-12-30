"""Typed RunState and artifact schemas shared across the pipeline."""

from __future__ import annotations

from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.schemas.enums import (
    ExploitSource,
    SandboxOutcome,
    Severity,
    SourceType,
    Verdict,
    VulnerabilityClass,
)
from app.schemas.trace import TraceEvent


class RunInput(BaseModel):
    """Untrusted Python source submitted for security evaluation."""

    model_config = ConfigDict(extra="forbid")

    source_type: SourceType
    code: str = Field(min_length=1)
    filename: str = Field(min_length=1)
    preset_name: str | None = None


class Finding(BaseModel):
    """A single security finding identified by a deterministic scanner rule."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(default_factory=lambda: uuid4().hex, min_length=1)
    rule_id: str = Field(min_length=1)
    vuln_class: VulnerabilityClass
    severity: Severity
    cwe: str = Field(min_length=1)
    line: int = Field(ge=1)
    snippet: str = ""
    message: str = Field(min_length=1)
    evidence: str = ""


class RedTeamLLMOutput(BaseModel):
    """Strict schema expected from the Red Team LLM JSON response."""

    model_config = ConfigDict(extra="forbid")

    target_function: str = Field(min_length=1)
    payload: str
    success_indicator: str = Field(min_length=1)
    rationale: str = Field(min_length=1)


class ExploitAttempt(BaseModel):
    """Record of an exploit attempt prepared for sandbox execution."""

    model_config = ConfigDict(extra="forbid")

    attempt_id: str = Field(default_factory=lambda: uuid4().hex, min_length=1)
    finding_id: str = Field(min_length=1)
    vuln_class: VulnerabilityClass
    target_function: str = Field(min_length=1)
    payload: str
    success_indicator: str = Field(min_length=1)
    rationale: str = Field(min_length=1)
    source: ExploitSource


class SandboxResult(BaseModel):
    """Deterministic outcome from executing an exploit attempt in Docker."""

    model_config = ConfigDict(extra="forbid")

    exploited: bool
    outcome: SandboxOutcome | None = None
    observed_indicator: str | None = None
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    duration_ms: float = Field(ge=0.0)
    timed_out: bool = False
    docker_command: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def populate_default_outcome(self) -> SandboxResult:
        """Infer outcome from exploited when legacy callers omit it."""

        if self.outcome is None:
            self.outcome = (
                SandboxOutcome.EXPLOITED
                if self.exploited
                else SandboxOutcome.NOT_EXPLOITED
            )
        return self


class BlueTeamLLMOutput(BaseModel):
    """Strict schema expected from the Blue Team LLM JSON response."""

    model_config = ConfigDict(extra="forbid")

    new_function_source: str = Field(min_length=1)
    rationale: str = Field(min_length=1)


class Patch(BaseModel):
    """Minimal unified diff patch produced by the Blue Team defender."""

    model_config = ConfigDict(extra="forbid")

    patch_id: str = Field(default_factory=lambda: uuid4().hex, min_length=1)
    finding_id: str = Field(min_length=1)
    diff: str = Field(min_length=1)
    source: ExploitSource
    rationale: str = Field(min_length=1)


class JudgeLLMOutput(BaseModel):
    """Strict schema expected from the Judge LLM JSON response."""

    model_config = ConfigDict(extra="forbid")

    explanation: str = Field(min_length=1)


class ScoreDeduction(BaseModel):
    """Single deterministic point deduction explaining score changes."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    points: int = Field(ge=0)
    reason: str = Field(min_length=1)
    evidence: str = ""


class ScoreBreakdown(BaseModel):
    """Complete before/after scoring deductions for a run."""

    model_config = ConfigDict(extra="forbid")

    before_deductions: list[ScoreDeduction] = Field(default_factory=list)
    after_deductions: list[ScoreDeduction] = Field(default_factory=list)


class RunState(BaseModel):
    """Shared typed state passed sequentially across all SentinelOps agents."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(default_factory=lambda: uuid4().hex, min_length=1)
    input: RunInput
    findings: list[Finding] = Field(default_factory=list)
    exploit_attempts: list[ExploitAttempt] = Field(default_factory=list)
    patch: Patch | None = None
    patch_applied: bool = False
    after_scan: list[Finding] = Field(default_factory=list)
    before_result: SandboxResult | None = None
    after_result: SandboxResult | None = None
    score_before: float | None = Field(default=None, ge=0.0, le=100.0)
    score_after: float | None = Field(default=None, ge=0.0, le=100.0)
    score_breakdown: ScoreBreakdown = Field(default_factory=ScoreBreakdown)
    verdict: Verdict | None = None
    verdict_reason: str | None = None
    judge_explanation: str | None = None
    trace: list[TraceEvent] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
