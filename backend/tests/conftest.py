"""Shared pytest configuration and Docker availability skip guard."""

from __future__ import annotations

import shutil
import subprocess

import pytest


def _docker_unavailable_reason() -> str | None:
    if shutil.which("docker") is None:
        return "Docker CLI is not installed on PATH"
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return f"Docker check failed: {type(exc).__name__}: {exc}"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "unknown error").strip().splitlines()[0]
        return f"Docker daemon unavailable: {detail}"
    return None


def pytest_collection_modifyitems(
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Skip @pytest.mark.docker tests with an explicit reason if Docker is unavailable."""

    docker_items = [item for item in items if "docker" in item.keywords]
    if not docker_items:
        return
    reason = _docker_unavailable_reason()
    if reason is None:
        return
    skip_marker = pytest.mark.skip(reason=reason)
    for item in docker_items:
        item.add_marker(skip_marker)
