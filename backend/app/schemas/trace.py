"""Trace event models for recording every agent step."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.schemas.enums import TraceStatus


class ToolCallRecord(BaseModel):
    """Metadata describing a single tool invocation within a step."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    output_summary: str | None = None
    error: str | None = None


class TraceEvent(BaseModel):
    """Structured telemetry event emitted for each agent step."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: uuid4().hex, min_length=1)
    agent: str = Field(min_length=1)
    step: str = Field(min_length=1)
    started_at: datetime
    ended_at: datetime
    duration_ms: float = Field(ge=0.0)
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    status: TraceStatus
    error: str | None = None

    @model_validator(mode="after")
    def validate_timestamps(self) -> TraceEvent:
        """Ensure ended_at is never earlier than started_at."""

        if self.ended_at < self.started_at:
            raise ValueError("ended_at must be greater than or equal to started_at")
        return self
