"""Minimal LLM provider abstraction supporting Gemini, Anthropic, and none."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any, Protocol

from app.core.config import LLMProviderName, Settings

_KEY_PATTERN_RE = re.compile(
    r"(sk-ant-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{10,}|AQ\.[0-9A-Za-z_-]{10,})"
)


def redact_secrets(text: str, *secrets: str) -> str:
    """Remove known API keys and common key-shaped tokens from error/log text."""

    redacted = text
    for secret in secrets:
        if secret and len(secret) >= 4:
            redacted = redacted.replace(secret, "[REDACTED]")
    return _KEY_PATTERN_RE.sub("[REDACTED]", redacted)


class LLMProvider(Protocol):
    """Unified interface consumed by Red Team, Blue Team, and Judge agents."""

    name: str
    model: str

    def complete(self, prompt: str) -> str:
        """Send a prompt string and return the model's raw text response."""
        ...


class CallableProvider:
    """Adapter wrapping a simple callable (used for unit testing)."""

    def __init__(
        self,
        func: Callable[[str, str], str],
        system_prompt: str,
        name: str = "custom",
        model: str = "mock",
    ) -> None:
        self._func = func
        self._system_prompt = system_prompt
        self.name = name
        self.model = model

    def complete(self, prompt: str) -> str:
        return self._func(self._system_prompt, prompt)


class GeminiProvider:
    """Google Gemini provider backed by the official ``google-genai`` SDK."""

    name = "gemini"

    def __init__(
        self,
        api_key: str,
        model: str,
        system_prompt: str = "",
        client: Any | None = None,
    ) -> None:
        self._api_key = api_key
        self.model = model
        self._system_prompt = system_prompt
        if client is not None:
            self._client = client
        else:
            from google import genai

            self._client = genai.Client(api_key=api_key)

    def complete(self, prompt: str) -> str:
        full_prompt = f"{self._system_prompt}\n\n{prompt}" if self._system_prompt else prompt
        try:
            response: Any = self._client.models.generate_content(
                model=self.model,
                contents=full_prompt,
            )
        except Exception as exc:
            raise RuntimeError(redact_secrets(f"{type(exc).__name__}: {exc}", self._api_key)) from None
        return (getattr(response, "text", None) or "").strip()


class AnthropicProvider:
    """Anthropic Claude provider backed by the official ``anthropic`` SDK."""

    name = "anthropic"

    def __init__(
        self,
        api_key: str,
        model: str,
        system_prompt: str = "",
        max_tokens: int = 512,
        client: Any | None = None,
    ) -> None:
        self._api_key = api_key
        self.model = model
        self._system_prompt = system_prompt
        self._max_tokens = max_tokens
        if client is not None:
            self._client = client
        else:
            from anthropic import Anthropic

            self._client = Anthropic(api_key=api_key)

    def complete(self, prompt: str) -> str:
        try:
            response: Any = self._client.messages.create(
                model=self.model,
                max_tokens=self._max_tokens,
                system=self._system_prompt,
                messages=[{"role": "user", "content": prompt}],
            )
        except Exception as exc:
            raise RuntimeError(redact_secrets(f"{type(exc).__name__}: {exc}", self._api_key)) from None
        chunks = [
            block.text
            for block in response.content
            if getattr(block, "type", None) == "text"
        ]
        return "\n".join(chunks).strip()


def build_provider(
    settings: Settings,
    system_prompt: str = "",
    max_tokens: int = 512,
) -> tuple[LLMProvider | None, str | None]:
    """Instantiate the configured LLM provider or return ``(None, fallback_reason)``."""

    if not settings.enable_live_llm:
        return None, "ENABLE_LIVE_LLM is false; using deterministic template."

    if settings.llm_provider is LLMProviderName.NONE:
        return None, "LLM_PROVIDER is none; using deterministic template."

    if settings.llm_provider is LLMProviderName.GEMINI:
        key = settings.gemini_api_key.get_secret_value()
        if not key:
            return None, "GEMINI_API_KEY is not set; using deterministic template."
        if not settings.gemini_model:
            return None, "GEMINI_MODEL is not set; using deterministic template."
        return (
            GeminiProvider(
                api_key=key,
                model=settings.gemini_model,
                system_prompt=system_prompt,
            ),
            None,
        )

    if settings.llm_provider is LLMProviderName.ANTHROPIC:
        key = settings.anthropic_api_key.get_secret_value()
        if not key:
            return None, "ANTHROPIC_API_KEY is not set; using deterministic template."
        if not settings.anthropic_model:
            return None, "ANTHROPIC_MODEL is not set; using deterministic template."
        return (
            AnthropicProvider(
                api_key=key,
                model=settings.anthropic_model,
                system_prompt=system_prompt,
                max_tokens=max_tokens,
            ),
            None,
        )

    return None, f"Unsupported LLM_PROVIDER={settings.llm_provider!r}; using deterministic template."
