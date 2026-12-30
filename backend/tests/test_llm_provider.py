"""Unit tests for the LLM provider abstraction (Gemini, Anthropic, none, redaction)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from app.agents.blue_team import BlueTeamAgent
from app.agents.judge import JudgeAgent
from app.agents.red_team import RedTeamAgent
from app.core.config import LLMProviderName, load_settings
from app.llm import GeminiProvider, build_provider, redact_secrets
from app.schemas import (
    ExploitAttempt,
    ExploitSource,
    Finding,
    RunInput,
    RunState,
    Severity,
    SourceType,
    TraceStatus,
    Verdict,
    VulnerabilityClass,
)
from app.services.trace_recorder import TraceRecorder

AGENTS_DIR = Path(__file__).resolve().parents[1] / "app" / "agents"


def _make_state() -> RunState:
    return RunState(
        input=RunInput(
            source_type=SourceType.INLINE,
            code="import subprocess\ndef target(cmd):\n    return subprocess.run(cmd, shell=True)\n",
            filename="target.py",
        ),
        verdict=Verdict.NO_GO,
        verdict_reason="exploit still succeeds",
    )


def _make_finding() -> Finding:
    return Finding(
        rule_id="CMD-001",
        vuln_class=VulnerabilityClass.COMMAND_INJECTION,
        severity=Severity.CRITICAL,
        cwe="CWE-78",
        line=3,
        snippet="os.system(cmd)",
        message="shell injection",
    )


def test_agents_do_not_import_sdks_directly() -> None:
    for name in ("red_team.py", "blue_team.py", "judge.py"):
        src = (AGENTS_DIR / name).read_text(encoding="utf-8")
        assert "import anthropic" not in src
        assert "from anthropic" not in src
        assert "import google" not in src
        assert "from google" not in src


def test_llm_provider_none_uses_templates_for_all_three_agents() -> None:
    settings = load_settings({"LLM_PROVIDER": "none", "ENABLE_LIVE_LLM": "true"})
    assert settings.llm_provider is LLMProviderName.NONE
    state = _make_state()
    finding = _make_finding()
    recorder = TraceRecorder(state)

    attempt = RedTeamAgent(settings).generate_attempt(state, finding, "target", recorder)
    assert attempt.source is ExploitSource.TEMPLATE
    assert state.trace[-1].status is TraceStatus.FALLBACK

    patch, _ = BlueTeamAgent(settings).propose_and_apply(state, finding, attempt, recorder)
    assert patch is not None
    assert patch.source is ExploitSource.TEMPLATE
    assert state.trace[-1].status is TraceStatus.FALLBACK

    JudgeAgent(settings).explain(state, recorder)
    assert state.trace[-1].status is TraceStatus.FALLBACK


def test_mocked_gemini_provider_valid_json_returns_llm_source() -> None:
    payload = json.dumps(
        {
            "target_function": "target",
            "payload": "127.0.0.1; echo SENTINELOPS_CMD''_PWNED",
            "success_indicator": "SENTINELOPS_CMD_PWNED",
            "rationale": "Shell separator triggers marker.",
        }
    )

    class FakeModels:
        def generate_content(self, model: str, contents: str) -> object:
            assert model == "gemini-3.5-flash-lite"
            assert "<<<UNTRUSTED_CODE_DATA" in contents
            return SimpleNamespace(text=payload)

    fake_client = SimpleNamespace(models=FakeModels())
    provider = GeminiProvider(
        api_key="AIzaFakeKeyValueForUnitTestOnly123456",
        model="gemini-3.5-flash-lite",
        client=fake_client,
    )
    settings = load_settings(
        {
            "LLM_PROVIDER": "gemini",
            "GEMINI_API_KEY": "AIzaFakeKeyValueForUnitTestOnly123456",
            "GEMINI_MODEL": "gemini-3.5-flash-lite",
            "ENABLE_LIVE_LLM": "true",
        }
    )
    state = _make_state()
    recorder = TraceRecorder(state)
    attempt = RedTeamAgent(settings, provider=provider).generate_attempt(
        state, _make_finding(), "target", recorder
    )
    assert attempt.source is ExploitSource.LLM
    assert state.trace[-1].status is TraceStatus.OK
    assert state.trace[-1].tool_calls[0].arguments["provider"] == "gemini"
    assert "AIzaFakeKeyValueForUnitTestOnly123456" not in state.model_dump_json()


def test_mocked_gemini_invalid_json_twice_falls_back() -> None:
    calls = 0

    class BadModels:
        def generate_content(self, model: str, contents: str) -> object:
            nonlocal calls
            calls += 1
            return SimpleNamespace(text="not json at all")

    provider = GeminiProvider(
        api_key="AIzaFakeKey1234567890",
        model="gemini-2.5-flash",
        client=SimpleNamespace(models=BadModels()),
    )
    settings = load_settings({"LLM_PROVIDER": "gemini", "ENABLE_LIVE_LLM": "true"})
    state = _make_state()
    recorder = TraceRecorder(state)
    attempt = RedTeamAgent(settings, provider=provider).generate_attempt(
        state, _make_finding(), "target", recorder
    )
    assert calls == 2
    assert attempt.source is ExploitSource.TEMPLATE
    assert state.trace[-1].status is TraceStatus.FALLBACK
    assert "invalid JSON after retry" in (state.trace[-1].error or "")


def test_missing_gemini_api_key_falls_back_cleanly() -> None:
    settings = load_settings(
        {
            "LLM_PROVIDER": "gemini",
            "GEMINI_API_KEY": "",
            "ENABLE_LIVE_LLM": "true",
        }
    )
    provider, reason = build_provider(settings)
    assert provider is None
    assert "GEMINI_API_KEY" in (reason or "")

    state = _make_state()
    recorder = TraceRecorder(state)
    attempt = RedTeamAgent(settings).generate_attempt(
        state, _make_finding(), "target", recorder
    )
    assert attempt.source is ExploitSource.TEMPLATE
    assert state.trace[-1].status is TraceStatus.FALLBACK


def test_fake_api_key_is_redacted_from_repr_trace_and_errors() -> None:
    fake_key = "AIzaSuperSecretFakeTestKey987654321"
    settings = load_settings(
        {
            "LLM_PROVIDER": "gemini",
            "GEMINI_API_KEY": fake_key,
            "GEMINI_MODEL": "gemini-2.5-flash",
            "ENABLE_LIVE_LLM": "true",
        }
    )
    assert fake_key not in repr(settings)
    assert fake_key not in redact_secrets(f"Request failed with key={fake_key}", fake_key)

    class BoomModels:
        def generate_content(self, model: str, contents: str) -> object:
            raise RuntimeError(f"403 invalid key {fake_key}")

    provider = GeminiProvider(
        api_key=fake_key,
        model="gemini-2.5-flash",
        client=SimpleNamespace(models=BoomModels()),
    )
    state = _make_state()
    recorder = TraceRecorder(state)
    attempt = RedTeamAgent(settings, provider=provider).generate_attempt(
        state, _make_finding(), "target", recorder
    )
    assert attempt.source is ExploitSource.TEMPLATE
    assert state.trace[-1].status is TraceStatus.FALLBACK
    serialized_state = state.model_dump_json()
    assert fake_key not in serialized_state
    assert "[REDACTED]" in (state.trace[-1].error or "")
    # Also ensure Blue Team redacts keys on failure
    fake_attempt = ExploitAttempt(
        finding_id="f1",
        vuln_class=VulnerabilityClass.COMMAND_INJECTION,
        target_function="target",
        payload="x",
        success_indicator="y",
        rationale="r",
        source=ExploitSource.TEMPLATE,
    )
    BlueTeamAgent(settings, provider=provider).propose_and_apply(
        state, _make_finding(), fake_attempt, recorder
    )
    assert fake_key not in state.model_dump_json()
