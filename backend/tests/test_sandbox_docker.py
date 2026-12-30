"""Real Docker sandbox integration tests (@pytest.mark.docker)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.agents.red_team import build_template_attempt
from app.agents.scanner import find_enclosing_function, scan_code
from app.core.config import SandboxMode, load_settings
from app.main import create_app
from app.sandbox.runner import DockerSandboxRunner
from app.schemas import ExploitAttempt, ExploitSource, VulnerabilityClass
from app.services.presets import load_preset

PRESETS_DIR = Path(__file__).resolve().parents[1] / "presets"


def _docker_client(tmp_path: Path, timeout_seconds: int = 15) -> TestClient:
    settings = load_settings(
        {
            "APP_ENV": "test",
            "SANDBOX_MODE": "docker",
            "SANDBOX_TIMEOUT_SECONDS": str(timeout_seconds),
            "LLM_PROVIDER": "none",
            "ENABLE_LIVE_LLM": "false",
            "AUDIT_LOG_DIR": str(tmp_path / "runs"),
        }
    )
    assert settings.sandbox_mode is SandboxMode.DOCKER
    return TestClient(create_app(settings=settings))


def _post_with_timeout_retry(
    client: TestClient,
    preset_name: str,
    max_retries: int = 2,
) -> dict[str, object]:
    """Retry at most ``max_retries`` times on sandbox timeout only."""

    for attempt_idx in range(max_retries + 1):
        response = client.post("/runs", json={"preset": preset_name})
        assert response.status_code == 201
        state = response.json()["state"]
        before = state["before_result"]
        if before is not None and before.get("timed_out") and attempt_idx < max_retries:
            print(
                f"RETRY {attempt_idx + 1}/{max_retries} for preset={preset_name} "
                f"due to sandbox timeout (stderr={before.get('stderr', '')!r})"
            )
            continue
        return state
    raise AssertionError("Unreachable")


@pytest.mark.docker
def test_ping_binary_present_in_sandbox_image() -> None:
    proc = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--entrypoint", "which", "sentinelops-sandbox", "ping"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"ping missing in sandbox image: {proc.stderr!r}"
    assert "ping" in proc.stdout


@pytest.mark.docker
@pytest.mark.parametrize(
    "preset_name",
    ["command_injection", "sql_injection", "path_traversal"],
)
def test_presets_end_to_end_defended_and_verified_in_docker(
    preset_name: str,
    tmp_path: Path,
) -> None:
    client = _docker_client(tmp_path)
    state = _post_with_timeout_retry(client, preset_name, max_retries=2)

    before = state["before_result"]
    assert before is not None
    assert before["exploited"] is True, f"{preset_name} failed exploit: stderr={before['stderr']!r}"
    assert before["outcome"] == "exploited"
    assert before["timed_out"] is False
    assert "--network" in before["docker_command"]
    assert "none" in before["docker_command"]

    assert state["patch"] is not None
    assert state["patch_applied"] is True
    assert state["after_scan"] == []
    after = state["after_result"]
    assert after is not None
    assert after["exploited"] is False
    assert after["exit_code"] == 0
    assert after["outcome"] == "not_exploited", (
        f"{preset_name} after run did not complete cleanly: "
        f"outcome={after['outcome']} exit_code={after['exit_code']} stderr={after['stderr']!r}"
    )
    assert after["stderr"] == ""
    assert state["verdict"] == "GO"
    assert state["score_after"] > state["score_before"]
    assert state["verdict_reason"]
    assert state["score_breakdown"]["before_deductions"]

    agents = [e["agent"] for e in state["trace"]]
    for expected in (
        "scanner",
        "red_team",
        "sandbox",
        "blue_team",
        "scoring",
        "verdict",
        "judge",
        "audit_log",
    ):
        assert expected in agents

    audit_file = tmp_path / "runs" / f"{state['run_id']}.json"
    assert audit_file.is_file()


@pytest.mark.docker
@pytest.mark.parametrize(
    "preset_name",
    ["command_injection", "sql_injection", "path_traversal"],
)
def test_each_preset_exploited_three_times_deterministically(preset_name: str) -> None:
    settings = load_settings(
        {
            "SANDBOX_MODE": "docker",
            "SANDBOX_TIMEOUT_SECONDS": "15",
            "ENABLE_LIVE_LLM": "false",
        }
    )
    runner = DockerSandboxRunner(settings)
    filename, code = load_preset(preset_name, PRESETS_DIR)
    finding = scan_code(code, filename=filename)[0]
    target_fn = find_enclosing_function(code, finding.line)
    attempt = build_template_attempt(finding, target_fn)

    for run_num in range(1, 4):
        result = runner.run(code, attempt)
        assert result.exploited is True, (
            f"{preset_name} run {run_num}/3 not exploited: "
            f"exit={result.exit_code} timed_out={result.timed_out} stderr={result.stderr!r}"
        )


@pytest.mark.docker
def test_etc_passwd_and_network_payloads_fail_safely() -> None:
    settings = load_settings(
        {
            "SANDBOX_MODE": "docker",
            "SANDBOX_TIMEOUT_SECONDS": "15",
            "ENABLE_LIVE_LLM": "false",
        }
    )
    runner = DockerSandboxRunner(settings)

    passwd_code = (
        "def read_file(path):\n"
        "    with open(path, encoding='utf-8') as f:\n"
        "        return f.read()\n"
    )
    passwd_attempt = ExploitAttempt(
        finding_id="f-passwd",
        vuln_class=VulnerabilityClass.UNSAFE_EVAL_EXEC,
        target_function="read_file",
        payload="/etc/passwd",
        success_indicator="HOST_SENTINEL_SECRET_NEVER_PRESENT",
        rationale="Verifies host secrets are not readable inside sandbox.",
        source=ExploitSource.TEMPLATE,
    )
    passwd_res = runner.run(passwd_code, passwd_attempt)
    assert passwd_res.exploited is False
    assert "HOST_SENTINEL_SECRET_NEVER_PRESENT" not in passwd_res.stdout

    net_code = (
        "import socket\n"
        "def connect_out(host):\n"
        "    s = socket.create_connection((host, 443), timeout=2)\n"
        "    s.close()\n"
        "    return 'NETWORK_CONNECTED'\n"
    )
    net_attempt = ExploitAttempt(
        finding_id="f-net",
        vuln_class=VulnerabilityClass.UNSAFE_EVAL_EXEC,
        target_function="connect_out",
        payload="1.1.1.1",
        success_indicator="NETWORK_CONNECTED",
        rationale="Verifies --network none blocks outbound sockets.",
        source=ExploitSource.TEMPLATE,
    )
    net_res = runner.run(net_code, net_attempt)
    assert net_res.exploited is False
    assert "NETWORK_CONNECTED" not in net_res.stdout


@pytest.mark.docker
def test_sandbox_timeout_cleans_up_temp_dir_and_container() -> None:
    settings = load_settings(
        {
            "SANDBOX_MODE": "docker",
            "SANDBOX_TIMEOUT_SECONDS": "2",
            "ENABLE_LIVE_LLM": "false",
        }
    )
    runner = DockerSandboxRunner(settings)

    sleep_code = "import time\ndef stall(payload):\n    time.sleep(15)\n    return 'DONE'\n"
    attempt = ExploitAttempt(
        finding_id="f-timeout",
        vuln_class=VulnerabilityClass.UNSAFE_EVAL_EXEC,
        target_function="stall",
        payload="",
        success_indicator="DONE",
        rationale="Verifies hard timeout and resource cleanup.",
        source=ExploitSource.TEMPLATE,
    )
    result = runner.run(sleep_code, attempt)
    assert result.timed_out is True
    assert result.exploited is False

    vol_idx = result.docker_command.index("-v")
    mount_spec = result.docker_command[vol_idx + 1]
    host_temp_dir = Path(mount_spec.rsplit(":/sandbox/target:ro", 1)[0])
    assert not host_temp_dir.exists()

    name_idx = result.docker_command.index("--name")
    container_name = result.docker_command[name_idx + 1]
    inspect_proc = subprocess.run(
        ["docker", "ps", "-a", "--filter", f"name={container_name}", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert container_name not in inspect_proc.stdout
