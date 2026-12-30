"""Request and response schemas for the FastAPI endpoints."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.config import SandboxMode
from app.schemas.run_state import RunState


class HealthResponse(BaseModel):
    """Response payload for GET /health."""

    model_config = ConfigDict(extra="forbid")

    status: str = "ok"
    app_env: str
    sandbox_mode: SandboxMode


class CreateRunRequest(BaseModel):
    """Request payload for POST /runs."""

    model_config = ConfigDict(extra="forbid")

    code: str | None = None
    filename: str = Field(default="submission.py", min_length=1)
    preset: str | None = None

    @model_validator(mode="after")
    def validate_exactly_one_source(self) -> CreateRunRequest:
        """Require exactly one of inline code or preset name."""

        has_code = self.code is not None and self.code.strip() != ""
        has_preset = self.preset is not None and self.preset.strip() != ""
        if has_code == has_preset:
            raise ValueError("Provide exactly one of 'code' or 'preset'")
        return self


class CreateRunResponse(BaseModel):
    """Response payload for POST /runs."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    state: RunState
