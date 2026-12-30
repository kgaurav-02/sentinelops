"""Command injection static analysis rules (CMD-001, CMD-002)."""

from __future__ import annotations

import ast

from app.agents.rules.base import (
    RuleContext,
    call_name,
    get_snippet,
    is_dynamic_string_expr,
    is_string_literal,
    iter_scope_calls,
    iter_scopes,
)
from app.schemas.enums import Severity, VulnerabilityClass
from app.schemas.run_state import Finding

_SUBPROCESS_CALLS = {
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
}
_SHELL_CALLS = {"os.system", "os.popen"}


def _has_shell_true(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
            return kw.value.value is True
    return False


class CommandInjectionShellRule:
    """CMD-001: os.system/popen or subprocess with shell=True and non-literal arg."""

    rule_id = "CMD-001"

    def scan(self, ctx: RuleContext) -> list[Finding]:
        if ctx.tree is None:
            return []
        findings: list[Finding] = []
        for scope, _ in iter_scopes(ctx.tree):
            for call in iter_scope_calls(scope):
                name = call_name(call)
                is_direct_shell = name in _SHELL_CALLS
                is_sub_shell = name in _SUBPROCESS_CALLS and _has_shell_true(call)
                if not (is_direct_shell or is_sub_shell) or not call.args:
                    continue
                first_arg = call.args[0]
                if is_string_literal(first_arg):
                    continue
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        vuln_class=VulnerabilityClass.COMMAND_INJECTION,
                        severity=Severity.CRITICAL,
                        cwe="CWE-78",
                        line=call.lineno,
                        snippet=get_snippet(ctx.lines, call.lineno),
                        message=(
                            f"Command injection risk: {name}() invoked with shell "
                            "execution and a non-literal command argument."
                        ),
                        evidence=f"ast.Call({name}, arg={ast.dump(first_arg)})",
                    )
                )
        return findings


class CommandInjectionDynamicStringRule:
    """CMD-002: subprocess call with a command string built dynamically."""

    rule_id = "CMD-002"

    def scan(self, ctx: RuleContext) -> list[Finding]:
        if ctx.tree is None:
            return []
        findings: list[Finding] = []
        for scope, bindings in iter_scopes(ctx.tree):
            for call in iter_scope_calls(scope):
                name = call_name(call)
                if name not in _SUBPROCESS_CALLS or not call.args:
                    continue
                first_arg = call.args[0]
                dynamic, reason = is_dynamic_string_expr(first_arg, bindings)
                if not dynamic:
                    continue
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        vuln_class=VulnerabilityClass.COMMAND_INJECTION,
                        severity=Severity.HIGH,
                        cwe="CWE-78",
                        line=call.lineno,
                        snippet=get_snippet(ctx.lines, call.lineno),
                        message=(
                            f"Command injection risk: {name}() receives a command "
                            f"string built via {reason}."
                        ),
                        evidence=f"ast.Call({name}, source={reason})",
                    )
                )
        return findings
