"""SQL injection static analysis rule (SQL-001)."""

from __future__ import annotations

import ast

from app.agents.rules.base import (
    RuleContext,
    get_snippet,
    is_dynamic_string_expr,
    iter_scope_calls,
    iter_scopes,
)
from app.schemas.enums import Severity, VulnerabilityClass
from app.schemas.run_state import Finding

_SQL_METHODS = {"execute", "executemany"}


class SqlInjectionRule:
    """SQL-001: execute() called with an f-string, %-format, +, or .format() query."""

    rule_id = "SQL-001"

    def scan(self, ctx: RuleContext) -> list[Finding]:
        if ctx.tree is None:
            return []
        findings: list[Finding] = []
        for scope, bindings in iter_scopes(ctx.tree):
            for call in iter_scope_calls(scope):
                if not isinstance(call.func, ast.Attribute):
                    continue
                if call.func.attr not in _SQL_METHODS or not call.args:
                    continue
                query_arg = call.args[0]
                dynamic, reason = is_dynamic_string_expr(query_arg, bindings)
                if not dynamic:
                    continue
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        vuln_class=VulnerabilityClass.SQL_INJECTION,
                        severity=Severity.CRITICAL,
                        cwe="CWE-89",
                        line=call.lineno,
                        snippet=get_snippet(ctx.lines, call.lineno),
                        message=(
                            f"SQL injection risk: .{call.func.attr}() receives a "
                            f"query constructed via {reason}."
                        ),
                        evidence=f"ast.Call(.{call.func.attr}, source={reason})",
                    )
                )
        return findings
