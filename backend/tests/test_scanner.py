"""Unit tests for every deterministic static scanner rule and all presets."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.agents.scanner import find_enclosing_function, scan_code
from app.schemas import VulnerabilityClass
from app.services import load_preset

PRESETS_DIR = Path(__file__).resolve().parents[1] / "presets"


def _rule_ids(code: str) -> set[str]:
    return {f.rule_id for f in scan_code(code)}


def test_cmd_001_positive_and_negative() -> None:
    positive = "import os\ndef run(cmd):\n    os.system(cmd)\n"
    positive_sub = "import subprocess\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n"
    negative = "import subprocess\ndef run(host):\n    subprocess.run(['ping', host], shell=False)\n"

    assert "CMD-001" in _rule_ids(positive)
    assert "CMD-001" in _rule_ids(positive_sub)
    assert "CMD-001" not in _rule_ids(negative)


def test_cmd_002_positive_and_negative() -> None:
    positive_fstr = "import subprocess\ndef run(host):\n    subprocess.run(f'ping {host}')\n"
    positive_concat = (
        "import subprocess\ndef run(host):\n    cmd = 'ping ' + host\n    subprocess.call(cmd)\n"
    )
    negative = "import subprocess\ndef run(host):\n    subprocess.run(['ping', host])\n"

    assert "CMD-002" in _rule_ids(positive_fstr)
    assert "CMD-002" in _rule_ids(positive_concat)
    assert "CMD-002" not in _rule_ids(negative)


def test_sql_001_positive_and_negative() -> None:
    pos_fstr = "def q(c, u):\n    c.execute(f\"SELECT * FROM t WHERE u='{u}'\")\n"
    pos_mod = "def q(c, u):\n    c.execute(\"SELECT * FROM t WHERE u='%s'\" % u)\n"
    pos_add = "def q(c, u):\n    c.execute(\"SELECT * FROM t WHERE u='\" + u + \"'\")\n"
    negative = "def q(c, u):\n    c.execute('SELECT * FROM t WHERE u = ?', (u,))\n"

    assert "SQL-001" in _rule_ids(pos_fstr)
    assert "SQL-001" in _rule_ids(pos_mod)
    assert "SQL-001" in _rule_ids(pos_add)
    assert "SQL-001" not in _rule_ids(negative)


def test_path_001_positive_and_negative() -> None:
    positive = "import os\ndef read(base, name):\n    return open(os.path.join(base, name)).read()\n"
    negative_literal = "def read():\n    return open('static.txt').read()\n"
    negative_guarded = (
        "import os\n"
        "def read(base, name):\n"
        "    root = os.path.realpath(base)\n"
        "    target = os.path.realpath(os.path.join(root, name))\n"
        "    if not target.startswith(root + os.sep):\n"
        "        raise ValueError('bad')\n"
        "    return open(target).read()\n"
    )

    assert "PATH-001" in _rule_ids(positive)
    assert "PATH-001" not in _rule_ids(negative_literal)
    assert "PATH-001" not in _rule_ids(negative_guarded)


def test_exec_001_positive_and_negative() -> None:
    pos_eval = "def calc(expr):\n    return eval(expr)\n"
    pos_exec = "def run(code):\n    exec(code)\n"
    neg_literal = "def calc():\n    return eval('1 + 2')\n"
    neg_ast = "import ast\ndef calc(expr):\n    return ast.literal_eval(expr)\n"

    assert "EXEC-001" in _rule_ids(pos_eval)
    assert "EXEC-001" in _rule_ids(pos_exec)
    assert "EXEC-001" not in _rule_ids(neg_literal)
    assert "EXEC-001" not in _rule_ids(neg_ast)


def test_secret_001_positive_negative_and_regex_fallback() -> None:
    positive = "api_key = 'sk-example-not-real-12345'\n"
    negative_env = "import os\napi_key = os.environ.get('API_KEY', '')\n"
    negative_count = "token_count = 10\n"
    syntax_error_secret = "def broken(:\n    password = 'supersecretvalue'\n"

    assert "SECRET-001" in _rule_ids(positive)
    assert "SECRET-001" not in _rule_ids(negative_env)
    assert "SECRET-001" not in _rule_ids(negative_count)
    assert "SECRET-001" in _rule_ids(syntax_error_secret)


@pytest.mark.parametrize(
    ("preset_name", "expected_class", "expected_rule"),
    [
        ("command_injection", VulnerabilityClass.COMMAND_INJECTION, "CMD-001"),
        ("sql_injection", VulnerabilityClass.SQL_INJECTION, "SQL-001"),
        ("path_traversal", VulnerabilityClass.PATH_TRAVERSAL, "PATH-001"),
    ],
)
def test_scanner_detects_planted_flaw_in_each_preset(
    preset_name: str,
    expected_class: VulnerabilityClass,
    expected_rule: str,
) -> None:
    filename, code = load_preset(preset_name, PRESETS_DIR)
    findings = scan_code(code, filename=filename)
    assert any(
        f.vuln_class is expected_class and f.rule_id == expected_rule
        for f in findings
    )


def test_find_enclosing_function() -> None:
    code = "x = 1\ndef alpha():\n    y = 2\n    return y\n"
    assert find_enclosing_function(code, 1) == "<module>"
    assert find_enclosing_function(code, 3) == "alpha"
