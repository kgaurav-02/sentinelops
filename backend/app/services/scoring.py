"""Deterministic risk scoring module."""

from __future__ import annotations

from collections.abc import Collection

from app.schemas.enums import Severity
from app.schemas.run_state import Finding, SandboxResult, ScoreDeduction

SEVERITY_PENALTY: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 25,
    Severity.MEDIUM: 10,
    Severity.LOW: 5,
}
EXPLOIT_PENALTY = 20


def score_findings(
    findings: list[Finding],
    exploited_finding_ids: Collection[str],
    sandbox_result: SandboxResult | None = None,
) -> tuple[float, list[ScoreDeduction]]:
    """Compute a deterministic 0-100 security score and itemized deductions."""

    score = 100
    deductions: list[ScoreDeduction] = []
    exploited_set = set(exploited_finding_ids)

    for finding in findings:
        penalty = SEVERITY_PENALTY[finding.severity]
        score -= penalty
        deductions.append(
            ScoreDeduction(
                finding_id=finding.finding_id,
                rule_id=finding.rule_id,
                points=penalty,
                reason=f"{finding.severity.value} severity finding ({finding.cwe})",
                evidence=finding.snippet or finding.evidence,
            )
        )
        if finding.finding_id in exploited_set:
            score -= EXPLOIT_PENALTY
            indicator = (
                sandbox_result.observed_indicator
                if sandbox_result is not None and sandbox_result.observed_indicator
                else "sandbox exploit succeeded"
            )
            deductions.append(
                ScoreDeduction(
                    finding_id=finding.finding_id,
                    rule_id=finding.rule_id,
                    points=EXPLOIT_PENALTY,
                    reason="exploit succeeded in sandbox",
                    evidence=indicator,
                )
            )

    return float(max(0, score)), deductions
