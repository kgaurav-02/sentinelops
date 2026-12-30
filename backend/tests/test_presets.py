"""Unit tests for vulnerable preset sample files and safe loader."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from app.services import PresetNotFoundError, list_presets, load_preset

PRESETS_DIR = Path(__file__).resolve().parents[1] / "presets"
EXPECTED_PRESETS = {"command_injection", "sql_injection", "path_traversal"}


def test_expected_presets_exist_and_are_valid_python() -> None:
    available = set(list_presets(PRESETS_DIR))
    assert EXPECTED_PRESETS.issubset(available)

    for name in EXPECTED_PRESETS:
        filename, code = load_preset(name, PRESETS_DIR)
        assert filename == f"{name}.py"
        line_count = len(code.splitlines())
        assert 30 <= line_count <= 60, f"{filename} has {line_count} lines"
        ast.parse(code, filename=filename)


@pytest.mark.parametrize("bad_name", ["../app/main", "sub/file", "unknown_preset", ""])
def test_load_preset_rejects_invalid_or_traversal_names(bad_name: str) -> None:
    with pytest.raises(PresetNotFoundError):
        load_preset(bad_name, PRESETS_DIR)
