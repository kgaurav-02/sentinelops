"""Shared helpers and protocol for deterministic static analysis rules."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Protocol

from app.schemas.run_state import Finding


@dataclass(frozen=True)
class RuleContext:
    """Parsed context passed to every scanner rule."""

    code: str
    lines: list[str]
    filename: str
    tree: ast.Module | None


class ScannerRule(Protocol):
    """Protocol implemented by every static analysis rule."""

    rule_id: str

    def scan(self, ctx: RuleContext) -> list[Finding]:
        """Analyze the source context and return deterministic findings."""
        ...


def get_snippet(lines: list[str], line: int) -> str:
    """Return the trimmed source line for a 1-based line number."""

    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def call_name(node: ast.Call) -> str:
    """Return dotted name for a call target (e.g. ``subprocess.run``)."""

    parts: list[str] = []
    cur: ast.expr = node.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def is_string_literal(node: ast.expr | None) -> bool:
    """Return True if ``node`` is a constant string literal."""

    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def is_dynamic_string_expr(
    node: ast.expr,
    bindings: dict[str, ast.expr],
    _seen: set[str] | None = None,
) -> tuple[bool, str]:
    """Return ``(True, reason)`` if ``node`` constructs a string dynamically."""

    if isinstance(node, ast.JoinedStr):
        return True, "ast.JoinedStr (f-string)"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return True, "ast.BinOp(Add) concatenation"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return True, "ast.BinOp(Mod) %-formatting"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return True, "str.format() call"
    if isinstance(node, ast.Name):
        seen = set() if _seen is None else _seen
        if node.id in seen:
            return False, ""
        target = bindings.get(node.id)
        if target is not None:
            seen.add(node.id)
            return is_dynamic_string_expr(target, bindings, seen)
    return False, ""


def iter_scopes(tree: ast.Module) -> list[tuple[ast.AST, dict[str, ast.expr]]]:
    """Collect module-level and function-level scopes with local bindings."""

    scopes: list[tuple[ast.AST, dict[str, ast.expr]]] = []

    def _collect_bindings(body: list[ast.stmt]) -> dict[str, ast.expr]:
        bindings: dict[str, ast.expr] = {}
        for stmt in body:
            for sub in ast.walk(stmt):
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if sub is not stmt:
                        continue
                if isinstance(sub, ast.Assign):
                    for target in sub.targets:
                        if isinstance(target, ast.Name):
                            bindings[target.id] = sub.value
                elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name):
                    if sub.value is not None:
                        bindings[sub.target.id] = sub.value
        return bindings

    module_body = [
        s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    scopes.append((tree, _collect_bindings(module_body)))

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scopes.append((node, _collect_bindings(node.body)))

    return scopes


def iter_scope_calls(scope: ast.AST) -> list[ast.Call]:
    """Yield ``ast.Call`` nodes directly inside ``scope`` (not nested defs)."""

    calls: list[ast.Call] = []

    def _visit(node: ast.AST, is_root: bool = False) -> None:
        if not is_root and isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            return
        if isinstance(node, ast.Call):
            calls.append(node)
        for child in ast.iter_child_nodes(node):
            _visit(child)

    _visit(scope, is_root=True)
    return calls
