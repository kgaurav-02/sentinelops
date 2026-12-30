"""Unit tests for environment-based config loader."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.config import LLMProviderName, SandboxMode, load_settings


def test_load_settings_defaults() -> None:
    settings = load_settings({})
    assert settings.app_env == "development"
    assert settings.llm_provider is LLMProviderName.NONE
    assert settings.gemini_api_key.get_secret_value() == ""
    assert settings.gemini_model == "gemini-3.5-flash-lite"
    assert settings.sandbox_mode is SandboxMode.DOCKER
    assert settings.sandbox_timeout_seconds == 15
    assert settings.enable_live_llm is True
    assert settings.anthropic_api_key.get_secret_value() == ""
    assert settings.anthropic_model == ""
    assert settings.audit_log_dir.name == "runs"


def test_load_settings_reads_env_and_hides_secret() -> None:
    settings = load_settings(
        {
            "APP_ENV": "production",
            "ANTHROPIC_API_KEY": "sk-test-redacted-value",
            "ANTHROPIC_MODEL": "claude-test-model",
            "SANDBOX_TIMEOUT_SECONDS": "12",
            "SANDBOX_MODE": "disabled",
            "ENABLE_LIVE_LLM": "false",
        }
    )
    assert settings.app_env == "production"
    assert settings.anthropic_model == "claude-test-model"
    assert settings.sandbox_timeout_seconds == 12
    assert settings.sandbox_mode is SandboxMode.DISABLED
    assert settings.enable_live_llm is False
    assert "sk-test-redacted-value" not in repr(settings)


def test_load_settings_rejects_invalid_sandbox_mode_or_timeout() -> None:
    with pytest.raises(ValueError):
        load_settings({"SANDBOX_MODE": "host"})

    with pytest.raises(ValidationError):
        load_settings({"SANDBOX_TIMEOUT_SECONDS": "0"})

    with pytest.raises(ValueError):
        load_settings({"ENABLE_LIVE_LLM": "maybe"})
