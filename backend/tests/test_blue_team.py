"""Unit tests for BlueTeamAgent structured function replacements and guards."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from app.agents.blue_team import BlueTeamAgent, build_template_patch
from app.agents.scanner import scan_code
from app.core.config import load_settings
from app.schemas import (
    ExploitAttempt,
    ExploitSource,
    RunInput,
    RunState,
    SourceType,
    TraceStatus,
    VulnerabilityClass,
)
from app.services import (
    TraceRecorder,
    apply_unified_diff,
    load_preset,
    validate_patch_scope,
)

PRESETS_DIR = Path(__file__).resolve().parents[1] / "presets"


def _sample_for_class(vuln_class: VulnerabilityClass) -> tuple[str, str, str]:
    if vuln_class is VulnerabilityClass.COMMAND_INJECTION:
        fn, code = load_preset("command_injection", PRESETS_DIR)
        return fn, code, "check_host_reachability"
    if vuln_class is VulnerabilityClass.SQL_INJECTION:
        fn, code = load_preset("sql_injection", PRESETS_DIR)
        return fn, code, "find_users_by_username"
    if vuln_class is VulnerabilityClass.PATH_TRAVERSAL:
        fn, code = load_preset("path_traversal", PRESETS_DIR)
        return fn, code, "read_document"
    if vuln_class is VulnerabilityClass.UNSAFE_EVAL_EXEC:
        return "calc.py", "def calc(expr):\n    return eval(expr)\n", "calc"
    return (
        "cfg.py",
        "def get_key():\n    api_key = 'hardcoded-test-secret'\n    return api_key\n",
        "get_key",
    )


def _make_attempt(finding, target_fn: str) -> ExploitAttempt:
    return ExploitAttempt(
        finding_id=finding.finding_id,
        vuln_class=finding.vuln_class,
        target_function=target_fn,
        payload="payload",
        success_indicator="indicator",
        rationale="test",
        source=ExploitSource.TEMPLATE,
    )


@pytest.mark.parametrize("vuln_class", list(VulnerabilityClass))
def test_template_patch_valid_diff_for_every_class(vuln_class: VulnerabilityClass) -> None:
    filename, code, target_fn = _sample_for_class(vuln_class)
    findings = scan_code(code, filename=filename)
    assert findings
    finding = findings[0]

    patch = build_template_patch(code, filename, finding, target_fn)
    assert patch.source is ExploitSource.TEMPLATE
    assert "@@" in patch.diff

    patched_code, changed_lines = apply_unified_diff(code, patch.diff)
    validate_patch_scope(code, changed_lines, target_fn)
    ast.parse(patched_code, filename=filename)
    assert patched_code != code
    assert scan_code(patched_code, filename=filename) == []


def test_valid_llm_function_replacement_builds_system_diff_and_applies() -> None:
    code = (
        "import ast\n"
        "\n"
        "def helper():\n"
        "    return 1\n"
        "\n"
        "def calc(expr):\n"
        "    return eval(expr)\n"
    )
    finding = scan_code(code, filename="calc.py")[0]
    attempt = _make_attempt(finding, "calc")
    state = RunState(
        input=RunInput(source_type=SourceType.INLINE, code=code, filename="calc.py")
    )
    recorder = TraceRecorder(state)

    def fake_llm(system_prompt: str, user_prompt: str) -> str:
        assert "<<<UNTRUSTED_CODE_DATA" in user_prompt
        assert "   6: def calc(expr):" in user_prompt
        return json.dumps(
            {
                "new_function_source": "def calc(expr):\n    return ast.literal_eval(expr)\n",
                "rationale": "Replaced eval with ast.literal_eval.",
            }
        )

    settings = load_settings({"ENABLE_LIVE_LLM": "true", "ANTHROPIC_MODEL": "test"})
    patch, patched_code = BlueTeamAgent(settings, llm_call=fake_llm).propose_and_apply(
        state, finding, attempt, recorder
    )
    assert patch is not None
    assert patch.source is ExploitSource.LLM
    assert state.patch_applied is True
    assert patched_code is not None
    assert "ast.literal_eval" in patched_code
    assert scan_code(patched_code, filename="calc.py") == []
    assert state.trace[-1].status is TraceStatus.OK


def test_llm_replacement_outside_target_function_retries_then_falls_back() -> None:
    prompts: list[str] = []
    code = "def helper():\n    return 1\n\ndef calc(expr):\n    return eval(expr)\n"
    finding = scan_code(code, filename="calc.py")[0]
    attempt = _make_attempt(finding, "calc")
    state = RunState(
        input=RunInput(source_type=SourceType.INLINE, code=code, filename="calc.py")
    )
    recorder = TraceRecorder(state)

    def out_of_scope_llm(system_prompt: str, user_prompt: str) -> str:
        prompts.append(user_prompt)
        return json.dumps(
            {
                "new_function_source": (
                    "def helper():\n    return 2\n\ndef calc(expr):\n    return 0\n"
                ),
                "rationale": "Also edited helper.",
            }
        )

    settings = load_settings({"ENABLE_LIVE_LLM": "true", "ANTHROPIC_MODEL": "test"})
    patch, patched_code = BlueTeamAgent(settings, llm_call=out_of_scope_llm).propose_and_apply(
        state, finding, attempt, recorder
    )
    assert len(prompts) == 2
    assert "outside target function" in prompts[1]
    assert patch is not None
    assert patch.source is ExploitSource.TEMPLATE
    assert state.patch_applied is True
    assert patched_code is not None
    assert state.trace[-1].status is TraceStatus.FALLBACK


def test_llm_replacement_failing_ast_parse_retries_then_falls_back() -> None:
    prompts: list[str] = []
    code = "def calc(expr):\n    return eval(expr)\n"
    finding = scan_code(code, filename="calc.py")[0]
    attempt = _make_attempt(finding, "calc")
    state = RunState(
        input=RunInput(source_type=SourceType.INLINE, code=code, filename="calc.py")
    )
    recorder = TraceRecorder(state)

    def bad_syntax_llm(system_prompt: str, user_prompt: str) -> str:
        prompts.append(user_prompt)
        return json.dumps(
            {
                "new_function_source": "def calc(expr):\n    return (\n",
                "rationale": "Broken syntax.",
            }
        )

    settings = load_settings({"ENABLE_LIVE_LLM": "true", "ANTHROPIC_MODEL": "test"})
    patch, patched_code = BlueTeamAgent(settings, llm_call=bad_syntax_llm).propose_and_apply(
        state, finding, attempt, recorder
    )
    assert len(prompts) == 2
    assert "ast.parse" in prompts[1]
    assert patch is not None
    assert patch.source is ExploitSource.TEMPLATE
    assert state.patch_applied is True
    assert patched_code is not None
    assert state.trace[-1].status is TraceStatus.FALLBACK


def test_blue_team_invalid_llm_json_retries_once_then_falls_back() -> None:
    calls = 0

    def bad_llm(system_prompt: str, user_prompt: str) -> str:
        nonlocal calls
        calls += 1
        return "not json"

    filename, code = load_preset("sql_injection", PRESETS_DIR)
    finding = scan_code(code, filename=filename)[0]
    attempt = _make_attempt(finding, "find_users_by_username")
    state = RunState(
        input=RunInput(
            source_type=SourceType.PRESET,
            code=code,
            filename=filename,
            preset_name="sql_injection",
        )
    )
    recorder = TraceRecorder(state)
    settings = load_settings({"ENABLE_LIVE_LLM": "true", "ANTHROPIC_MODEL": "test"})
    patch, patched_code = BlueTeamAgent(settings, llm_call=bad_llm).propose_and_apply(
        state, finding, attempt, recorder
    )
    assert calls == 2
    assert patch is not None
    assert patch.source is ExploitSource.TEMPLATE
    assert state.patch_applied is True
    assert patched_code is not None
    assert state.trace[-1].status is TraceStatus.FALLBACK
