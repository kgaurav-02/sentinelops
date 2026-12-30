"""Preset sample: command injection via shell=True subprocess call."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class PingResult:
    """Result of checking reachability for a host."""

    host: str
    reachable: bool
    output: str
    error: str


def check_host_reachability(host: str, count: int = 1) -> PingResult:
    """Ping a user-supplied hostname and return captured output.

    WARNING: Vulnerable to OS command injection because ``host`` is
    interpolated directly into a shell command string.
    """

    command = f"ping -c {count} {host}"
    completed = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    return PingResult(
        host=host,
        reachable=completed.returncode == 0,
        output=completed.stdout.strip(),
        error=completed.stderr.strip(),
    )


def format_status(result: PingResult) -> str:
    """Format a PingResult as a readable single-line summary."""

    state = "UP" if result.reachable else "DOWN"
    detail = result.output or result.error or "no output"
    return f"{result.host}: {state} ({detail.splitlines()[0]})"
