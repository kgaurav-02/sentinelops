"""HTTP API routes for SentinelOps."""

from __future__ import annotations

import json
import re

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import ValidationError

from app.core.config import Settings
from app.schemas.api import CreateRunRequest, CreateRunResponse, HealthResponse
from app.schemas.enums import SourceType
from app.schemas.run_state import RunInput, RunState
from app.schemas.trace import TraceEvent
from app.services.orchestrator import PipelineOrchestrator
from app.services.presets import PresetNotFoundError, list_presets, load_preset
from app.services.run_store import InMemoryRunStore

router = APIRouter()
_SAFE_NAME_RE = re.compile(r"^[a-z0-9_]+$")


def _get_settings(request: Request) -> Settings:
    return request.app.state.settings


def _get_store(request: Request) -> InMemoryRunStore:
    return request.app.state.run_store


def _get_orchestrator(request: Request) -> PipelineOrchestrator:
    return request.app.state.orchestrator


@router.get("/health", response_model=HealthResponse)
def health_check(request: Request) -> HealthResponse:
    """Return service health and active runtime configuration."""

    settings = _get_settings(request)
    return HealthResponse(
        status="ok",
        app_env=settings.app_env,
        sandbox_mode=settings.sandbox_mode,
    )


@router.get("/presets")
def get_presets(request: Request) -> dict[str, list[dict[str, str]]]:
    """Return available vulnerable sample presets with their source code."""

    settings = _get_settings(request)
    items: list[dict[str, str]] = []
    for name in list_presets(settings.presets_dir):
        filename, code = load_preset(name, settings.presets_dir)
        items.append({"name": name, "filename": filename, "code": code})
    return {"presets": items}


@router.post(
    "/runs",
    response_model=CreateRunResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_run(payload: CreateRunRequest, request: Request) -> CreateRunResponse:
    """Create a RunState, execute the full pipeline, and store the result."""

    settings = _get_settings(request)
    store = _get_store(request)
    orchestrator = _get_orchestrator(request)

    if payload.preset is not None and payload.preset.strip() != "":
        preset_name = payload.preset.strip().removesuffix(".py")
        try:
            filename, code = load_preset(preset_name, settings.presets_dir)
        except PresetNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        run_input = RunInput(
            source_type=SourceType.PRESET,
            code=code,
            filename=filename,
            preset_name=preset_name,
        )
    else:
        assert payload.code is not None
        run_input = RunInput(
            source_type=SourceType.INLINE,
            code=payload.code,
            filename=payload.filename,
        )

    state = RunState(input=run_input)
    orchestrator.run(state)
    store.save(state)
    return CreateRunResponse(run_id=state.run_id, state=state)


@router.get("/runs/{run_id}", response_model=RunState)
def get_run(run_id: str, request: Request) -> RunState:
    """Return the stored RunState for ``run_id``."""

    store = _get_store(request)
    state = store.get(run_id)
    if state is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Run not found: {run_id!r}",
        )
    return state


@router.get("/runs/{run_id}/trace")
def get_run_trace(run_id: str, request: Request) -> dict[str, object]:
    """Return the trace event timeline for ``run_id``."""

    store = _get_store(request)
    state = store.get(run_id)
    if state is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Run not found: {run_id!r}",
        )
    events: list[TraceEvent] = state.trace
    return {"run_id": run_id, "trace": [e.model_dump(mode="json") for e in events]}


@router.get("/replay/{name}", response_model=RunState)
def get_replay(name: str, request: Request) -> RunState:
    """Return a saved golden-run JSON snapshot by safe preset name."""

    normalized = name.strip().removesuffix(".json")
    if not _SAFE_NAME_RE.match(normalized):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Replay not found: {name!r}",
        )

    settings = _get_settings(request)
    base = settings.golden_run_dir.resolve()
    candidate = (base / f"{normalized}.json").resolve()
    if candidate.parent != base or not candidate.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Replay not found: {name!r}",
        )

    try:
        raw = json.loads(candidate.read_text(encoding="utf-8"))
        return RunState.model_validate(raw)
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Invalid golden run file {normalized!r}: {exc}",
        ) from exc
