"""FastAPI application entrypoint for SentinelOps."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.core.config import Settings, load_settings
from app.core.logging import configure_logging
from app.services.orchestrator import PipelineOrchestrator
from app.services.run_store import InMemoryRunStore


def create_app(
    settings: Settings | None = None,
    orchestrator: PipelineOrchestrator | None = None,
) -> FastAPI:
    """Construct and configure the SentinelOps FastAPI application."""

    configure_logging()
    resolved_settings = load_settings() if settings is None else settings

    app = FastAPI(
        title="SentinelOps API",
        version="1.0.0",
        description="Adversarial multi-agent code security and release-readiness API",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(resolved_settings.cors_allowed_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )
    app.state.settings = resolved_settings
    app.state.run_store = InMemoryRunStore()
    app.state.orchestrator = (
        PipelineOrchestrator(settings=resolved_settings)
        if orchestrator is None
        else orchestrator
    )
    app.include_router(router)
    return app


app = create_app()
