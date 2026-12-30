"""Unit tests for tri-state sandbox outcomes (exploited, not_exploited, error)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from app.schemas import SandboxOutcome, SandboxResult, Verdict
from app.services.verdict import compute_verdict

HARNESS_PATH = Path(__file__).resolve().parents[1] / "app" / "sandbox" / "harness.py"


def _run_harness_local_unit(tmp_path: Path, code: str, payload: str, indicator: str) -> dict[str, object]:
    """Run harness.py directly ONLY on benign synthetic unit-test snippets."""

    target_file = tmp_path / "target.py"
    target_file.write_text(code, encoding="utf-8")
    req_file = tmp_path / "request.json"
    req_file.write_text(
        json.dumps(
            {
                "target_file": str(target_file),
                "target_function": "sample",
                "vuln_class": "unsafe_eval_exec",
                "payload": payload,
                "success_indicator": indicator,
                "marker_dir": str(tmp_path / "markers"),
            }
        ),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(HARNESS_PATH), str(req_file)],
        capture_output=True,
        text=True,
        timeout=5,
        check=True,
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_harness_exception_returns_outcome_error(tmp_path: Path) -> None:
    out = _run_harness_local_unit(
        tmp_path,
        code="def sample(x):\n    raise FileNotFoundError('ping')\n",
        payload="127.0.0.1",
        indicator="MARKER",
    )
    assert out["exploited"] is False
    assert out["outcome"] == "error"
    assert "FileNotFoundError" in str(out["error"])


def test_harness_clean_run_without_marker_returns_not_exploited(tmp_path: Path) -> None:
    out = _run_harness_local_unit(
        tmp_path,
        code="def sample(x):\n    return 'harmless output'\n",
        payload="127.0.0.1",
        indicator="MARKER",
    )
    assert out["exploited"] is False
    assert out["outcome"] == "not_exploited"
    assert out["error"] is None


def test_verdict_never_returns_go_when_after_outcome_is_error() -> None:
    errored = SandboxResult(
        exploited=False,
        outcome=SandboxOutcome.ERROR,
        stderr="FileNotFoundError: ping",
        duration_ms=10.0,
    )
    verdict, reason = compute_verdict(after_scan=[], after_result=errored, score_after=100.0)
    assert verdict is not Verdict.GO
    assert verdict is Verdict.CONDITIONAL
    assert "outcome='error'" in reason
    assert "FileNotFoundError" in reason
