"""Hardcoded secret static analysis rule (SECRET-001)."""

from __future__ import annotations

import ast
import re

from app.agents.rules.base import RuleContext, get_snippet
from app.schemas.enums import Severity, VulnerabilityClass
from app.schemas.run_state import Finding

_SECRET_NAME_RE = re.compile(
    r"(^|_)(password|passwd|secret|api_?key|access_?key|auth_?token|client_?secret|token)$",
    re.IGNORECASE,
)
_SECRET_LINE_RE = re.compile(
    r"""(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['"])(?P<val>[^'"]{4,})\2"""
)


class HardcodedSecretRule:
    """SECRET-001: string literal assigned to a password/secret/api_key/token variable."""

    rule_id = "SECRET-001"

    def scan(self, ctx: RuleContext) -> list[Finding]:
        if ctx.tree is None:
            return self._scan_regex(ctx)

        findings: list[Finding] = []
        for node in ast.walk(ctx.tree):
            if isinstance(node, ast.Assign) and _is_secret_literal(node.value):
                for target in node.targets:
                    var_name = _target_name(target)
                    if var_name and _SECRET_NAME_RE.search(var_name):
                        findings.append(self._make_finding(ctx, node.lineno, var_name, "ast.Assign"))
            elif (
                isinstance(node, ast.AnnAssign)
                and node.value is not None
                and _is_secret_literal(node.value)
            ):
                var_name = _target_name(node.target)
                if var_name and _SECRET_NAME_RE.search(var_name):
                    findings.append(self._make_finding(ctx, node.lineno, var_name, "ast.AnnAssign"))
        return findings

    def _scan_regex(self, ctx: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        for idx, line in enumerate(ctx.lines, start=1):
            match = _SECRET_LINE_RE.search(line)
            if match and _SECRET_NAME_RE.search(match.group("name")):
                findings.append(
                    self._make_finding(
                        ctx,
                        idx,
                        match.group("name"),
                        f"regex:{match.span()}",
                    )
                )
        return findings

    def _make_finding(
        self,
        ctx: RuleContext,
        line: int,
        var_name: str,
        evidence_kind: str,
    ) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            vuln_class=VulnerabilityClass.HARDCODED_SECRET,
            severity=Severity.HIGH,
            cwe="CWE-798",
            line=line,
            snippet=get_snippet(ctx.lines, line),
            message=(
                f"Hardcoded secret risk: literal string assigned to sensitive "
                f"variable '{var_name}'."
            ),
            evidence=f"{evidence_kind}({var_name})",
        )


def _is_secret_literal(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) >= 4


def _target_name(target: ast.expr) -> str | None:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return None
