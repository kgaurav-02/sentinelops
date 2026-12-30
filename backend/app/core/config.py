"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from collections.abc import Mapping
from enum import Enum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, SecretStr

_DEFAULT_PRESETS_DIR = Path(__file__).resolve().parents[2] / "presets"
# Per-run audit logs go to gitignored docs/runs/; curated snapshots live in docs/golden_run/.
_DEFAULT_AUDIT_LOG_DIR = Path(__file__).resolve().parents[3] / "docs" / "runs"
_DEFAULT_GOLDEN_RUN_DIR = Path(__file__).resolve().parents[3] / "docs" / "golden_run"
_DEFAULT_CORS_ORIGINS = ("http://localhost:5173", "http://127.0.0.1:5173")

# Default timeout raised from 5s to 15s because Windows Docker Desktop cold-start
# overhead can spike above 4s under concurrent container load.
DEFAULT_SANDBOX_TIMEOUT_SECONDS = 15
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


class SandboxMode(str, Enum):
    """Execution mode for exploit verification."""

    DOCKER = "docker"
    DISABLED = "disabled"


class LLMProviderName(str, Enum):
    """Configured LLM backend provider."""

    GEMINI = "gemini"
    ANTHROPIC = "anthropic"
    NONE = "none"


class Settings(BaseModel):
    """Typed runtime settings for SentinelOps."""

    model_config = ConfigDict(frozen=True)

    app_env: str = "development"
    llm_provider: LLMProviderName = LLMProviderName.NONE
    gemini_api_key: SecretStr = Field(default=SecretStr(""))
    gemini_model: str = DEFAULT_GEMINI_MODEL
    anthropic_api_key: SecretStr = Field(default=SecretStr(""))
    anthropic_model: str = ""
    sandbox_timeout_seconds: int = Field(default=DEFAULT_SANDBOX_TIMEOUT_SECONDS, ge=1, le=60)
    sandbox_mode: SandboxMode = SandboxMode.DOCKER
    sandbox_image: str = "sentinelops-sandbox:latest"
    max_attacks_per_run: int = Field(default=3, ge=1, le=10)
    enable_live_llm: bool = True
    presets_dir: Path = _DEFAULT_PRESETS_DIR
    audit_log_dir: Path = _DEFAULT_AUDIT_LOG_DIR
    golden_run_dir: Path = _DEFAULT_GOLDEN_RUN_DIR
    cors_allowed_origins: tuple[str, ...] = _DEFAULT_CORS_ORIGINS


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean value: {raw!r}")


def _parse_origins(raw: str | None) -> tuple[str, ...]:
    if raw is None or raw.strip() == "":
        return _DEFAULT_CORS_ORIGINS
    origins = tuple(item.strip() for item in raw.split(",") if item.strip())
    return origins or _DEFAULT_CORS_ORIGINS


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Load validated settings from the provided mapping or ``os.environ``."""

    source = os.environ if env is None else env
    presets_raw = source.get("PRESETS_DIR")
    audit_raw = source.get("AUDIT_LOG_DIR")
    golden_raw = source.get("GOLDEN_RUN_DIR")
    provider_raw = (source.get("LLM_PROVIDER") or LLMProviderName.NONE.value).strip().lower()
    return Settings(
        app_env=source.get("APP_ENV", "development").strip() or "development",
        llm_provider=LLMProviderName(provider_raw),
        gemini_api_key=SecretStr(source.get("GEMINI_API_KEY", "")),
        gemini_model=(source.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL),
        anthropic_api_key=SecretStr(source.get("ANTHROPIC_API_KEY", "")),
        anthropic_model=source.get("ANTHROPIC_MODEL", "").strip(),
        sandbox_timeout_seconds=int(
            source.get("SANDBOX_TIMEOUT_SECONDS", str(DEFAULT_SANDBOX_TIMEOUT_SECONDS))
        ),
        sandbox_mode=SandboxMode(
            (source.get("SANDBOX_MODE") or SandboxMode.DOCKER.value).strip().lower()
        ),
        sandbox_image=(
            source.get("SANDBOX_IMAGE", "sentinelops-sandbox:latest").strip()
            or "sentinelops-sandbox:latest"
        ),
        max_attacks_per_run=int(source.get("MAX_ATTACKS_PER_RUN", "3")),
        enable_live_llm=_parse_bool(source.get("ENABLE_LIVE_LLM"), default=True),
        presets_dir=Path(presets_raw) if presets_raw else _DEFAULT_PRESETS_DIR,
        audit_log_dir=Path(audit_raw) if audit_raw else _DEFAULT_AUDIT_LOG_DIR,
        golden_run_dir=Path(golden_raw) if golden_raw else _DEFAULT_GOLDEN_RUN_DIR,
        cors_allowed_origins=_parse_origins(source.get("CORS_ALLOWED_ORIGINS")),
    )
