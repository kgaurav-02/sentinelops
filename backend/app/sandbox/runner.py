"""Hardened Docker sandbox runner for executing untrusted exploit attempts."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from time import perf_counter
from uuid import uuid4

from app.core.config import SandboxMode, Settings
from app.schemas.enums import SandboxOutcome
from app.schemas.run_state import ExploitAttempt, SandboxResult

_CONTAINER_USER = "10001"
_CONTAINER_TARGET_DIR = "/sandbox/target"
_CONTAINER_MARKERS_DIR = "/sandbox/markers"
_CONTAINER_HARNESS_PATH = "/sandbox/harness.py"


def build_docker_command(
    container_name: str,
    target_dir: Path,
    image: str,
) -> list[str]:
    """Construct the hardened ``docker run`` command with zero network and limits."""

    return [
        "docker",
        "run",
        "--pull",
        "never",
        "--name",
        container_name,
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,size=64m",
        "--tmpfs",
        f"{_CONTAINER_MARKERS_DIR}:rw,size=16m,uid={_CONTAINER_USER},gid={_CONTAINER_USER}",
        "--memory",
        "256m",
        "--cpus",
        "0.5",
        "--pids-limit",
        "64",
        "--user",
        _CONTAINER_USER,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "-v",
        f"{target_dir.resolve()}:{_CONTAINER_TARGET_DIR}:ro",
        image,
        "python3",
        _CONTAINER_HARNESS_PATH,
        f"{_CONTAINER_TARGET_DIR}/request.json",
    ]


def _force_kill_container(container_name: str) -> None:
    try:
        subprocess.run(
            ["docker", "kill", container_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _remove_container(container_name: str) -> None:
    try:
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _parse_harness_json(stdout: str) -> dict[str, object] | None:
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if not lines:
        return None
    try:
        data = json.loads(lines[-1])
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


class DockerSandboxRunner:
    """Runs exploit attempts strictly inside an isolated Docker container."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def run(self, code: str, attempt: ExploitAttempt) -> SandboxResult:
        """Execute ``attempt`` against ``code`` inside Docker with hard cleanup."""

        if self._settings.sandbox_mode is SandboxMode.DISABLED:
            return SandboxResult(
                exploited=False,
                outcome=SandboxOutcome.ERROR,
                observed_indicator=None,
                stdout="",
                stderr="Sandbox execution disabled by SANDBOX_MODE=disabled",
                exit_code=None,
                duration_ms=0.0,
                timed_out=False,
                docker_command=[],
            )

        container_name = f"sentinelops-{uuid4().hex[:12]}"
        temp_dir = Path(tempfile.mkdtemp(prefix="sentinelops_sandbox_"))
        docker_cmd = build_docker_command(
            container_name=container_name,
            target_dir=temp_dir,
            image=self._settings.sandbox_image,
        )
        start_mono = perf_counter()
        timed_out = False
        stdout = ""
        stderr = ""
        exit_code: int | None = None

        try:
            target_file = temp_dir / "target.py"
            target_file.write_text(code, encoding="utf-8")
            request_payload = {
                "target_file": f"{_CONTAINER_TARGET_DIR}/target.py",
                "target_function": attempt.target_function,
                "vuln_class": attempt.vuln_class.value,
                "payload": attempt.payload,
                "success_indicator": attempt.success_indicator,
                "marker_dir": _CONTAINER_MARKERS_DIR,
            }
            (temp_dir / "request.json").write_text(
                json.dumps(request_payload),
                encoding="utf-8",
            )

            proc = subprocess.Popen(
                docker_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                stdout, stderr = proc.communicate(
                    timeout=self._settings.sandbox_timeout_seconds
                )
                exit_code = proc.returncode
            except subprocess.TimeoutExpired:
                timed_out = True
                _force_kill_container(container_name)
                try:
                    stdout, stderr = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    stdout, stderr = proc.communicate()
                exit_code = proc.returncode
        except OSError as exc:
            stderr = f"{type(exc).__name__}: {exc}"
        finally:
            _remove_container(container_name)
            shutil.rmtree(temp_dir, ignore_errors=True)

        duration_ms = round((perf_counter() - start_mono) * 1000.0, 3)
        parsed = _parse_harness_json(stdout) if not timed_out else None
        exploited = bool(parsed.get("exploited", False)) if parsed else False
        observed_raw = parsed.get("observed_indicator") if parsed else None
        observed = str(observed_raw) if observed_raw is not None else None
        harness_error = parsed.get("error") if parsed else None
        combined_stderr = stderr.strip()
        if isinstance(harness_error, str) and harness_error:
            combined_stderr = "\n".join(p for p in (combined_stderr, harness_error) if p)

        raw_outcome = parsed.get("outcome") if parsed else None
        if timed_out or parsed is None or (isinstance(harness_error, str) and harness_error):
            outcome = SandboxOutcome.ERROR
            exploited = False
        elif raw_outcome in {
            SandboxOutcome.EXPLOITED.value,
            SandboxOutcome.NOT_EXPLOITED.value,
            SandboxOutcome.ERROR.value,
        }:
            outcome = SandboxOutcome(str(raw_outcome))
            if outcome is SandboxOutcome.ERROR:
                exploited = False
        else:
            outcome = SandboxOutcome.EXPLOITED if exploited else SandboxOutcome.NOT_EXPLOITED

        return SandboxResult(
            exploited=exploited,
            outcome=outcome,
            observed_indicator=observed,
            stdout=stdout.strip(),
            stderr=combined_stderr,
            exit_code=exit_code,
            duration_ms=duration_ms,
            timed_out=timed_out,
            docker_command=docker_cmd,
        )
