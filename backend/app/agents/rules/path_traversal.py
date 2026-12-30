"""Path traversal static analysis rule (PATH-001)."""

from __future__ import annotations

import ast

from app.agents.rules.base import (
    RuleContext,
    call_name,
    get_snippet,
    is_string_literal,
    iter_scope_calls,
    iter_scopes,
)
from app.schemas.enums import Severity, VulnerabilityClass
from app.schemas.run_state import Finding

_NORMALIZE_CALLS = {"os.path.realpath", "os.path.abspath", "realpath", "abspath", "resolve"}
_CONTAINMENT_ATTRS = {"startswith", "is_relative_to"}
_CONTAINMENT_CALLS = {"os.path.commonpath", "commonpath"}


def _scope_has_path_guard(calls: list[ast.Call]) -> bool:
    has_norm = False
    has_check = False
    for call in calls:
        name = call_name(call)
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        if name in _NORMALIZE_CALLS or attr in _NORMALIZE_CALLS:
            has_norm = True
        if name in _CONTAINMENT_CALLS or attr in _CONTAINMENT_ATTRS:
            has_check = True
    return has_norm and has_check


class PathTraversalRule:
    """PATH-001: open() or os.path.join() with unnormalized non-literal path."""

    rule_id = "PATH-001"

    def scan(self, ctx: RuleContext) -> list[Finding]:
        if ctx.tree is None:
            return []
        findings: list[Finding] = []
        for scope, _ in iter_scopes(ctx.tree):
            calls = iter_scope_calls(scope)
            if _scope_has_path_guard(calls):
                continue
            for call in calls:
                name = call_name(call)
                if name == "open" and call.args and not is_string_literal(call.args[0]):
                    arg = call.args[0]
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            vuln_class=VulnerabilityClass.PATH_TRAVERSAL,
                            severity=Severity.HIGH,
                            cwe="CWE-22",
                            line=call.lineno,
                            snippet=get_snippet(ctx.lines, call.lineno),
                            message=(
                                "Path traversal risk: open() uses a non-literal path "
                                "without normalization and containment checks."
                            ),
                            evidence=f"ast.Call(open, arg={ast.dump(arg)})",
                        )
                    )
                elif name == "os.path.join" and len(call.args) >= 2:
                    if any(not is_string_literal(arg) for arg in call.args[1:]):
                        findings.append(
                            Finding(
                                rule_id=self.rule_id,
                                vuln_class=VulnerabilityClass.PATH_TRAVERSAL,
                                severity=Severity.HIGH,
                                cwe="CWE-22",
                                line=call.lineno,
                                snippet=get_snippet(ctx.lines, call.lineno),
                                message=(
                                    "Path traversal risk: os.path.join() combines a base "
                                    "directory with a non-literal path without containment checks."
                                ),
                                evidence=f"ast.Call(os.path.join, args={len(call.args)})",
                            )
                        )
        return findings
