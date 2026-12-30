"""Unit tests for Phase 4 read/replay endpoints and CORS configuration."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import load_settings
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    settings = load_settings(
        {
            "APP_ENV": "test",
            "SANDBOX_MODE": "disabled",
            "ENABLE_LIVE_LLM": "false",
            "AUDIT_LOG_DIR": str(tmp_path / "runs"),
            "CORS_ALLOWED_ORIGINS": "http://localhost:5173",
        }
    )
    return TestClient(create_app(settings=settings))


def test_get_presets_returns_all_three_presets(client: TestClient) -> None:
    resp = client.get("/presets")
    assert resp.status_code == 200
    presets = resp.json()["presets"]
    names = {item["name"] for item in presets}
    assert {"command_injection", "sql_injection", "path_traversal"}.issubset(names)
    assert all(item["code"] and item["filename"].endswith(".py") for item in presets)


def test_get_run_and_trace_return_stored_state_and_404(client: TestClient) -> None:
    missing = client.get("/runs/nonexistent")
    assert missing.status_code == 404
    missing_trace = client.get("/runs/nonexistent/trace")
    assert missing_trace.status_code == 404

    created = client.post("/runs", json={"preset": "sql_injection"})
    assert created.status_code == 201
    run_id = created.json()["run_id"]

    run_resp = client.get(f"/runs/{run_id}")
    assert run_resp.status_code == 200
    assert run_resp.json()["run_id"] == run_id
    assert run_resp.json()["verdict"] is not None

    trace_resp = client.get(f"/runs/{run_id}/trace")
    assert trace_resp.status_code == 200
    assert trace_resp.json()["run_id"] == run_id
    assert len(trace_resp.json()["trace"]) >= 1


@pytest.mark.parametrize("name", ["command_injection", "sql_injection", "path_traversal"])
def test_get_replay_returns_golden_run(client: TestClient, name: str) -> None:
    resp = client.get(f"/replay/{name}")
    assert resp.status_code == 200
    state = resp.json()
    assert state["input"]["preset_name"] == name
    assert state["verdict"] in ("GO", "CONDITIONAL", "NO-GO")
    assert state["trace"]


@pytest.mark.parametrize("bad_name", ["does_not_exist", "../app/main", "..%2Fconfig"])
def test_get_replay_returns_404_for_missing_or_invalid_name(
    client: TestClient,
    bad_name: str,
) -> None:
    resp = client.get(f"/replay/{bad_name}")
    assert resp.status_code == 404


def test_cors_allows_configured_origin_and_blocks_unknown_origin(client: TestClient) -> None:
    allowed = client.get("/health", headers={"Origin": "http://localhost:5173"})
    assert allowed.status_code == 200
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"

    blocked = client.get("/health", headers={"Origin": "https://evil.example"})
    assert blocked.status_code == 200
    assert blocked.headers.get("access-control-allow-origin") is None
