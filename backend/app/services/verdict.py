"""Deterministic release-readiness verdict rules."""

from __future__ import annotations

from app.schemas.enums import SandboxOutcome, Verdict
from app.schemas.run_state import Finding, SandboxResult


def compute_verdict(
    after_scan: list[Finding],
    after_result: SandboxResult | None,
    score_after: float,
) -> tuple[Verdict, str]:
    """Compute GO / CONDITIONAL / NO-GO purely from deterministic evidence."""

    exploit_succeeded = after_result is not None and after_result.exploited
    after_not_applied = (
        after_result is not None and after_result.outcome is SandboxOutcome.NOT_APPLIED
    )
    after_errored = (
        after_result is not None and after_result.outcome is SandboxOutcome.ERROR
    )

    if after_not_applied:
        return (
            Verdict.NO_GO,
            "NO-GO rule fired: no patch could be applied.",
        )

    if exploit_succeeded:
        return (
            Verdict.NO_GO,
            "NO-GO rule fired: exploit still succeeds in sandbox after patching.",
        )

    if score_after < 60:
        return (
            Verdict.NO_GO,
            f"NO-GO rule fired: score_after ({score_after:.1f}) is below 60.",
        )

    if after_errored:
        detail = after_result.stderr if after_result is not None else ""
        suffix = f" ({detail})" if detail else ""
        return (
            Verdict.CONDITIONAL,
            f"CONDITIONAL rule fired: after-patch sandbox run ended with "
            f"outcome='error' (not a clean pass){suffix}.",
        )

    if not after_scan and score_after >= 85:
        return (
            Verdict.GO,
            f"GO rule fired: no exploit succeeded after patching, re-scan is clean, "
            f"and score_after ({score_after:.1f}) >= 85.",
        )

    if after_scan:
        return (
            Verdict.CONDITIONAL,
            f"CONDITIONAL rule fired: no exploit succeeded after patching, but "
            f"{len(after_scan)} static finding(s) remain (score_after={score_after:.1f}).",
        )

    return (
        Verdict.CONDITIONAL,
        f"CONDITIONAL rule fired: no exploit succeeded after patching and "
        f"score_after ({score_after:.1f}) is between 60 and 84.",
    )
