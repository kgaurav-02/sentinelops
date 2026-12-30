"""Shared enumerations across SentinelOps schemas."""

from __future__ import annotations

from enum import Enum


class VulnerabilityClass(str, Enum):
    """Supported Python vulnerability classes."""

    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    PATH_TRAVERSAL = "path_traversal"
    UNSAFE_EVAL_EXEC = "unsafe_eval_exec"
    HARDCODED_SECRET = "hardcoded_secret"


class Severity(str, Enum):
    """Finding severity level."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SourceType(str, Enum):
    """Origin of code submitted for review."""

    INLINE = "inline"
    PRESET = "preset"


class Verdict(str, Enum):
    """Deterministic release-readiness verdict."""

    GO = "GO"
    CONDITIONAL = "CONDITIONAL"
    NO_GO = "NO-GO"


class TraceStatus(str, Enum):
    """Outcome status of an agent trace step."""

    OK = "ok"
    ERROR = "error"
    FALLBACK = "fallback"
    WARNING = "warning"


class ExploitSource(str, Enum):
    """Origin of an exploit attempt payload."""

    LLM = "llm"
    TEMPLATE = "template"


class SandboxOutcome(str, Enum):
    """Tri-state deterministic outcome from executing an exploit in the sandbox."""

    EXPLOITED = "exploited"
    NOT_EXPLOITED = "not_exploited"
    ERROR = "error"
    NOT_APPLIED = "not_applied"
