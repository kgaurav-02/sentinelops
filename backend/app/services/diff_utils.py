"""Unified diff parsing, safe application, and target-function scope validation."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

_HUNK_HEADER_RE = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? "
    r"\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@"
)


class PatchApplicationError(ValueError):
    """Raised when a unified diff cannot be parsed or cleanly applied."""


class PatchScopeError(ValueError):
    """Raised when a patch modifies lines outside the target function."""


@dataclass(frozen=True)
class DiffHunk:
    """Single hunk extracted from a unified diff."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: list[str]


def parse_unified_diff(diff_text: str) -> list[DiffHunk]:
    """Parse a unified diff string into validated ``DiffHunk`` records."""

    raw_lines = diff_text.splitlines()
    hunks: list[DiffHunk] = []
    idx = 0

    while idx < len(raw_lines):
        line = raw_lines[idx]
        if line.startswith(("---", "+++", "diff ", "index ")):
            idx += 1
            continue
        match = _HUNK_HEADER_RE.match(line)
        if not match:
            if line.strip() == "":
                idx += 1
                continue
            raise PatchApplicationError(f"Unexpected diff line outside hunk: {line!r}")

        old_start = int(match.group("old_start"))
        old_count = int(match.group("old_count")) if match.group("old_count") else 1
        new_start = int(match.group("new_start"))
        new_count = int(match.group("new_count")) if match.group("new_count") else 1
        idx += 1

        hunk_lines: list[str] = []
        while idx < len(raw_lines):
            hl = raw_lines[idx]
            if hl.startswith("@@ ") or hl.startswith(("--- ", "+++ ")):
                break
            if hl.startswith("\\ No newline at end of file"):
                idx += 1
                continue
            if not hl or hl[0] not in {" ", "+", "-"}:
                raise PatchApplicationError(f"Malformed diff hunk line: {hl!r}")
            hunk_lines.append(hl)
            idx += 1

        hunks.append(
            DiffHunk(
                old_start=old_start,
                old_count=old_count,
                new_start=new_start,
                new_count=new_count,
                lines=hunk_lines,
            )
        )

    if not hunks:
        raise PatchApplicationError("Diff contains no unified diff hunks")
    return hunks


def apply_unified_diff(original_code: str, diff_text: str) -> tuple[str, set[int]]:
    """Apply a unified diff strictly to a copy of ``original_code``.

    Returns ``(patched_code, changed_original_lines)`` where changed line
    numbers are 1-based positions in ``original_code``.
    """

    hunks = parse_unified_diff(diff_text)
    ends_with_newline = original_code.endswith("\n")
    orig_lines = original_code.splitlines()
    result_lines: list[str] = []
    changed_lines: set[int] = set()
    cursor = 0

    for hunk in hunks:
        target_idx = max(0, hunk.old_start - 1)
        if target_idx < cursor or target_idx > len(orig_lines):
            raise PatchApplicationError(
                f"Hunk starts at line {hunk.old_start}, outside valid range"
            )
        result_lines.extend(orig_lines[cursor:target_idx])
        cursor = target_idx

        for entry in hunk.lines:
            tag = entry[0]
            content = entry[1:]
            if tag == " ":
                if cursor >= len(orig_lines) or orig_lines[cursor] != content:
                    actual = orig_lines[cursor] if cursor < len(orig_lines) else "<EOF>"
                    raise PatchApplicationError(
                        f"Context mismatch at line {cursor + 1}: "
                        f"expected {content!r}, got {actual!r}"
                    )
                result_lines.append(orig_lines[cursor])
                cursor += 1
            elif tag == "-":
                if cursor >= len(orig_lines) or orig_lines[cursor] != content:
                    actual = orig_lines[cursor] if cursor < len(orig_lines) else "<EOF>"
                    raise PatchApplicationError(
                        f"Removal mismatch at line {cursor + 1}: "
                        f"expected {content!r}, got {actual!r}"
                    )
                changed_lines.add(cursor + 1)
                cursor += 1
            elif tag == "+":
                changed_lines.add(min(max(cursor, 1), max(len(orig_lines), 1)))
                result_lines.append(content)

    result_lines.extend(orig_lines[cursor:])
    patched = "\n".join(result_lines)
    if ends_with_newline or patched:
        patched += "\n"
    return patched, changed_lines


def get_function_bounds(code: str, target_function: str) -> tuple[int, int] | None:
    """Return inclusive 1-based ``(start_line, end_line)`` for ``target_function``."""

    if target_function == "<module>":
        return None
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return None
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == target_function
        ):
            end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
            return node.lineno, end_line
    return None


def validate_patch_scope(
    original_code: str,
    changed_lines: set[int],
    target_function: str,
) -> None:
    """Reject patches that modify any line outside ``target_function``."""

    bounds = get_function_bounds(original_code, target_function)
    if bounds is None:
        return
    start_line, end_line = bounds
    outside = sorted(line for line in changed_lines if line < start_line or line > end_line)
    if outside:
        raise PatchScopeError(
            f"Patch modifies line(s) {outside} outside target function "
            f"'{target_function}' (lines {start_line}-{end_line})"
        )
