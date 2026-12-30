"""Safe loader for preset vulnerable Python sample files."""

from __future__ import annotations

import re
from pathlib import Path

_PRESET_NAME_RE = re.compile(r"^[a-z0-9_]+$")


class PresetNotFoundError(LookupError):
    """Raised when a requested preset does not exist or is invalid."""


def list_presets(presets_dir: Path) -> list[str]:
    """Return available preset names sorted alphabetically."""

    if not presets_dir.is_dir():
        return []
    return sorted(
        path.stem
        for path in presets_dir.glob("*.py")
        if _PRESET_NAME_RE.match(path.stem)
    )


def load_preset(preset_name: str, presets_dir: Path) -> tuple[str, str]:
    """Load a preset file's filename and source code safely.

    Rejects names outside ``^[a-z0-9_]+$`` to prevent directory traversal.
    """

    normalized = preset_name.strip().removesuffix(".py")
    if not _PRESET_NAME_RE.match(normalized):
        raise PresetNotFoundError(f"Invalid preset name: {preset_name!r}")

    base = presets_dir.resolve()
    candidate = (base / f"{normalized}.py").resolve()
    if candidate.parent != base or not candidate.is_file():
        raise PresetNotFoundError(f"Preset not found: {preset_name!r}")

    return candidate.name, candidate.read_text(encoding="utf-8")
