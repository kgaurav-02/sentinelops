"""Unit tests for FastAPI /health and /runs endpoints (non-Docker)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import SandboxMode, load_settings
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    settings = load_settings(
        {
            "APP_ENV": "test",
            "SANDBOX_MODE": "disabled",
            "ENABLE_LIVE_LLM": "false",
            "AUDIT_LOG_DIR": str(tmp_path / "golden_run"),
        }
    )
    app = create_app(settings=settings)
    return TestClient(app)


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "app_env": "test",
        "sandbox_mode": SandboxMode.DISABLED.value,
    }


def test_create_run_with_preset_populates_full_phase3_state(client: TestClient) -> None:
    response = client.post("/runs", json={"preset": "command_injection"})
    assert response.status_code == 201

    body = response.json()
    run_id = body["run_id"]
    state = body["state"]

    assert run_id
    assert state["run_id"] == run_id
    assert state["input"]["source_type"] == "preset"
    assert state["input"]["filename"] == "command_injection.py"
    assert state["input"]["preset_name"] == "command_injection"
    assert len(state["findings"]) >= 1
    assert len(state["exploit_attempts"]) >= 1
    assert state["patch"] is not None
    assert state["score_before"] is not None
    assert state["score_after"] is not None
    assert state["score_breakdown"]["before_deductions"]
    assert state["verdict"] in ("GO", "CONDITIONAL", "NO-GO")
    assert state["verdict_reason"]
    assert state["judge_explanation"]

    agents_in_trace = [event["agent"] for event in state["trace"]]
    for expected_agent in ("scanner", "red_team", "sandbox", "blue_team", "scoring", "verdict", "judge", "audit_log"):
        assert expected_agent in agents_in_trace

    stored = client.app.state.run_store.get(run_id)  # type: ignore[attr-defined]
    assert stored is not None
    assert stored.run_id == run_id

    audit_dir: Path = client.app.state.settings.audit_log_dir  # type: ignore[attr-defined]
    assert (audit_dir / f"{run_id}.json").is_file()


@pytest.mark.parametrize("preset_name", ["command_injection", "sql_injection", "path_traversal"])
def test_create_run_accepts_all_presets(client: TestClient, preset_name: str) -> None:
    response = client.post("/runs", json={"preset": preset_name})
    assert response.status_code == 201
    state = response.json()["state"]
    assert len(state["findings"]) >= 1
    assert state["before_result"] is not None
    assert state["after_result"] is not None
    assert state["verdict"] is not None


def test_create_run_with_clean_inline_code(client: TestClient) -> None:
    response = client.post(
        "/runs",
        json={"code": "def f(x):\n    return x + 1\n", "filename": "demo.py"},
    )
    assert response.status_code == 201
    state = response.json()["state"]
    assert state["input"]["source_type"] == "inline"
    assert state["input"]["filename"] == "demo.py"
    assert state["findings"] == []
    assert state["verdict"] == "GO"
    assert state["score_after"] == 100.0


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"code": "", "preset": ""},
        {"code": "x = 1", "preset": "sql_injection"},
    ],
)
def test_create_run_rejects_invalid_source_combinations(
    client: TestClient,
    payload: dict[str, str],
) -> None:
    response = client.post("/runs", json=payload)
    assert response.status_code == 422


def test_create_run_returns_404_for_unknown_or_traversal_preset(client: TestClient) -> None:
    for bad in ("does_not_exist", "../app/main"):
        response = client.post("/runs", json={"preset": bad})
        assert response.status_code == 404
