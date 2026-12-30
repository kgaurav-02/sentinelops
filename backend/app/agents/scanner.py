"""Deterministic AST-based static security scanner agent."""

from __future__ import annotations

import ast
from collections.abc import Sequence

from app.agents.rules.base import RuleContext, ScannerRule
from app.agents.rules.registry import get_default_rules
from app.schemas.enums import Severity
from app.schemas.run_state import Finding, RunState
from app.services.trace_recorder import TraceRecorder

_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def scan_code(
    code: str,
    filename: str = "submission.py",
    rules: Sequence[ScannerRule] | None = None,
) -> list[Finding]:
    """Run deterministic rules against Python source code treated as data."""

    try:
        tree: ast.Module | None = ast.parse(code, filename=filename)
    except SyntaxError:
        tree = None

    ctx = RuleContext(
        code=code,
        lines=code.splitlines(),
        filename=filename,
        tree=tree,
    )
    active_rules = get_default_rules() if rules is None else list(rules)
    findings: list[Finding] = []
    for rule in active_rules:
        findings.extend(rule.scan(ctx))

    findings.sort(key=lambda f: (_SEVERITY_RANK[f.severity], f.line, f.rule_id))
    return findings


def find_enclosing_function(code: str, line: int) -> str:
    """Return the enclosing function name for ``line``, or ``<module>``."""

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return "<module>"

    best_name = "<module>"
    best_span = float("inf")
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_lineno = getattr(node, "end_lineno", node.lineno) or node.lineno
            if node.lineno <= line <= end_lineno:
                span = end_lineno - node.lineno
                if span < best_span:
                    best_span = span
                    best_name = node.name
    return best_name


class StaticScanner:
    """Static Scanner agent that populates ``RunState.findings`` with tracing."""

    def __init__(self, rules: Sequence[ScannerRule] | None = None) -> None:
        self._rules = get_default_rules() if rules is None else list(rules)

    def run(self, state: RunState, recorder: TraceRecorder) -> list[Finding]:
        """Scan untrusted source code and emit a trace event."""

        with recorder.step("scanner", "static_scan") as ctx:
            findings = scan_code(
                code=state.input.code,
                filename=state.input.filename,
                rules=self._rules,
            )
            state.findings.extend(findings)
            ctx.add_tool_call(
                name="ast_rule_scan",
                arguments={
                    "filename": state.input.filename,
                    "rules": [r.rule_id for r in self._rules],
                },
                output_summary=f"{len(findings)} finding(s)",
            )
            return findings
