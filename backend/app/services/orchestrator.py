"""Sequential Phase 3 pipeline orchestrator.

Pipeline steps:
scan -> red_team -> sandbox -> blue_team -> re-scan -> sandbox (after) ->
scoring -> verdict -> judge -> audit log.
"""

from __future__ import annotations

from app.agents.blue_team import BlueTeamAgent
from app.agents.judge import JudgeAgent
from app.agents.red_team import RedTeamAgent
from app.agents.scanner import StaticScanner, find_enclosing_function, scan_code
from app.core.config import Settings
from app.sandbox.runner import DockerSandboxRunner
from app.schemas.enums import SandboxOutcome, TraceStatus
from app.schemas.run_state import ExploitAttempt, Finding, RunState, SandboxResult, ScoreBreakdown
from app.services.audit_log import write_audit_log
from app.services.scoring import score_findings
from app.services.trace_recorder import TraceRecorder
from app.services.verdict import compute_verdict


def _pick_best_result(results: list[SandboxResult]) -> SandboxResult | None:
    if not results:
        return None
    for result in results:
        if result.exploited:
            return result
    for result in results:
        if not result.timed_out and result.exit_code == 0:
            return result
    return results[0]


def _select_defense_target(
    findings: list[Finding],
    pairs: list[tuple[Finding, ExploitAttempt, SandboxResult]],
) -> tuple[Finding, ExploitAttempt] | None:
    for finding, attempt, result in pairs:
        if result.exploited:
            return finding, attempt
    if pairs:
        return pairs[0][0], pairs[0][1]
    if findings:
        return None
    return None


class PipelineOrchestrator:
    """Runs the full detect -> attack -> defend -> verify -> verdict pipeline."""

    def __init__(
        self,
        settings: Settings,
        scanner: StaticScanner | None = None,
        red_team: RedTeamAgent | None = None,
        blue_team: BlueTeamAgent | None = None,
        judge: JudgeAgent | None = None,
        sandbox_runner: DockerSandboxRunner | None = None,
    ) -> None:
        self._settings = settings
        self._scanner = StaticScanner() if scanner is None else scanner
        self._red_team = RedTeamAgent(settings=settings) if red_team is None else red_team
        self._blue_team = BlueTeamAgent(settings=settings) if blue_team is None else blue_team
        self._judge = JudgeAgent(settings=settings) if judge is None else judge
        self._sandbox = (
            DockerSandboxRunner(settings=settings)
            if sandbox_runner is None
            else sandbox_runner
        )

    def run(self, state: RunState) -> RunState:
        """Execute all Phase 3 steps over a single shared ``RunState``."""

        recorder = TraceRecorder(state)
        findings = self._scanner.run(state, recorder)

        selected = findings[: self._settings.max_attacks_per_run]
        attack_pairs: list[tuple[Finding, ExploitAttempt, SandboxResult]] = []
        exploited_before_ids: set[str] = set()

        for finding in selected:
            target_function = find_enclosing_function(state.input.code, finding.line)
            attempt = self._red_team.generate_attempt(
                state=state,
                finding=finding,
                target_function=target_function,
                recorder=recorder,
            )
            with recorder.step("sandbox", "execute_exploit") as ctx:
                result = self._sandbox.run(state.input.code, attempt)
                attack_pairs.append((finding, attempt, result))
                if result.exploited:
                    exploited_before_ids.add(finding.finding_id)
                ctx.add_tool_call(
                    name="docker_sandbox_run",
                    arguments={
                        "attempt_id": attempt.attempt_id,
                        "finding_id": finding.finding_id,
                        "target_function": attempt.target_function,
                        "command": result.docker_command,
                    },
                    output_summary=(
                        f"outcome={result.outcome.value} "
                        f"exploited={result.exploited} "
                        f"exit_code={result.exit_code} "
                        f"timed_out={result.timed_out}"
                    ),
                    error=result.stderr or None,
                )
                if result.outcome is SandboxOutcome.ERROR:
                    ctx.status = TraceStatus.ERROR
                    ctx.error = result.stderr or "Sandbox execution ended with outcome=error"

        state.before_result = _pick_best_result([r for _, _, r in attack_pairs])

        # Blue Team defense & re-verification
        patched_code: str | None = None
        defense_target = _select_defense_target(findings, attack_pairs)
        if defense_target is not None:
            def_finding, def_attempt = defense_target
            _, patched_code = self._blue_team.propose_and_apply(
                state=state,
                finding=def_finding,
                attempt=def_attempt,
                recorder=recorder,
            )
        else:
            def_finding, def_attempt = None, None

        exploited_after_ids: set[str] = set()
        if patched_code is not None and def_attempt is not None and def_finding is not None:
            with recorder.step("scanner", "re_scan") as ctx:
                after_findings = scan_code(patched_code, filename=state.input.filename)
                state.after_scan = after_findings
                ctx.add_tool_call(
                    name="ast_rule_re_scan",
                    arguments={"filename": state.input.filename},
                    output_summary=f"{len(after_findings)} finding(s) remaining",
                )
            with recorder.step("sandbox", "re_execute_exploit") as ctx:
                after_res = self._sandbox.run(patched_code, def_attempt)
                state.after_result = after_res
                if after_res.exploited:
                    exploited_after_ids.add(def_finding.finding_id)
                ctx.add_tool_call(
                    name="docker_sandbox_re_run",
                    arguments={
                        "attempt_id": def_attempt.attempt_id,
                        "finding_id": def_finding.finding_id,
                        "command": after_res.docker_command,
                    },
                    output_summary=(
                        f"outcome={after_res.outcome.value} "
                        f"exploited={after_res.exploited} "
                        f"exit_code={after_res.exit_code} "
                        f"timed_out={after_res.timed_out}"
                    ),
                    error=after_res.stderr or None,
                )
                if after_res.outcome is SandboxOutcome.ERROR:
                    ctx.status = TraceStatus.ERROR
                    ctx.error = after_res.stderr or "Sandbox re-execution ended with outcome=error"
        else:
            state.patch_applied = False
            state.after_scan = list(state.findings)
            if state.findings:
                state.after_result = SandboxResult(
                    exploited=False,
                    outcome=SandboxOutcome.NOT_APPLIED,
                    stderr="No patch could be applied.",
                    duration_ms=0.0,
                )
                exploited_after_ids = set(exploited_before_ids)
                with recorder.step("scanner", "re_scan") as ctx:
                    ctx.status = TraceStatus.ERROR
                    ctx.error = "No patch could be applied; re-scan skipped."
                    ctx.add_tool_call(
                        name="re_scan_skipped",
                        output_summary="No patch applied; outcome=not_applied.",
                    )
                with recorder.step("sandbox", "re_execute_exploit") as ctx:
                    ctx.status = TraceStatus.ERROR
                    ctx.error = "No patch could be applied; outcome=not_applied."
                    ctx.add_tool_call(
                        name="re_execute_skipped",
                        output_summary="No patch applied; after_result.outcome=not_applied.",
                    )
            else:
                state.after_result = None
                exploited_after_ids = set()
                with recorder.step("scanner", "re_scan") as ctx:
                    ctx.add_tool_call(
                        name="re_scan_skipped",
                        output_summary="Clean initial scan; no patch needed.",
                    )
                with recorder.step("sandbox", "re_execute_exploit") as ctx:
                    ctx.add_tool_call(
                        name="re_execute_skipped",
                        output_summary="Clean initial scan; no patch needed.",
                    )

        # Deterministic scoring
        with recorder.step("scoring", "compute_scores") as ctx:
            score_before, before_deductions = score_findings(
                findings=state.findings,
                exploited_finding_ids=exploited_before_ids,
                sandbox_result=state.before_result,
            )
            score_after, after_deductions = score_findings(
                findings=state.after_scan,
                exploited_finding_ids=exploited_after_ids,
                sandbox_result=state.after_result,
            )
            state.score_before = score_before
            state.score_after = score_after
            state.score_breakdown = ScoreBreakdown(
                before_deductions=before_deductions,
                after_deductions=after_deductions,
            )
            ctx.add_tool_call(
                name="deterministic_scoring",
                output_summary=f"score_before={score_before} score_after={score_after}",
            )

        # Deterministic verdict
        with recorder.step("verdict", "compute_verdict") as ctx:
            verdict, reason = compute_verdict(
                after_scan=state.after_scan,
                after_result=state.after_result,
                score_after=state.score_after,
            )
            state.verdict = verdict
            state.verdict_reason = reason
            ctx.add_tool_call(
                name="deterministic_verdict",
                output_summary=f"verdict={verdict.value}",
            )

        # Judge explanation (cannot change verdict)
        self._judge.explain(state, recorder)

        # Persist full audit log JSON
        with recorder.step("audit_log", "write_json") as ctx:
            log_path = write_audit_log(state, self._settings.audit_log_dir)
            ctx.add_tool_call(
                name="write_audit_log",
                arguments={"filename": log_path.name},
                output_summary=str(log_path),
            )

        return state
