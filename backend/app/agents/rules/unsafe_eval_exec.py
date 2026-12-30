"""Unsafe eval/exec static analysis rule (EXEC-001)."""

from __future__ import annotations

import ast

from app.agents.rules.base import (
    RuleContext,
    call_name,
    get_snippet,
    iter_scope_calls,
    iter_scopes,
)
from app.schemas.enums import Severity, VulnerabilityClass
from app.schemas.run_state import Finding

_UNSAFE_BUILTINS = {"eval", "exec"}


class UnsafeEvalExecRule:
    """EXEC-001: eval() or exec() called on a non-literal argument."""

    rule_id = "EXEC-001"

    def scan(self, ctx: RuleContext) -> list[Finding]:
        if ctx.tree is None:
            return []
        findings: list[Finding] = []
        for scope, _ in iter_scopes(ctx.tree):
            for call in iter_scope_calls(scope):
                name = call_name(call)
                if name not in _UNSAFE_BUILTINS or not call.args:
                    continue
                first_arg = call.args[0]
                if isinstance(first_arg, ast.Constant):
                    continue
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        vuln_class=VulnerabilityClass.UNSAFE_EVAL_EXEC,
                        severity=Severity.CRITICAL,
                        cwe="CWE-94",
                        line=call.lineno,
                        snippet=get_snippet(ctx.lines, call.lineno),
                        message=(
                            f"Arbitrary code execution risk: {name}() invoked with "
                            "a non-literal argument."
                        ),
                        evidence=f"ast.Call({name}, arg={ast.dump(first_arg)})",
                    )
                )
        return findings
