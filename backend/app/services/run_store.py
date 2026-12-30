"""In-memory storage for RunState instances."""

from __future__ import annotations

from threading import Lock

from app.schemas.run_state import RunState


class InMemoryRunStore:
    """Thread-safe in-memory repository for pipeline runs."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._runs: dict[str, RunState] = {}

    def save(self, state: RunState) -> RunState:
        """Store or replace a RunState keyed by run_id."""

        with self._lock:
            self._runs[state.run_id] = state
        return state

    def get(self, run_id: str) -> RunState | None:
        """Return the RunState for run_id, or None if not found."""

        with self._lock:
            return self._runs.get(run_id)

    def list_ids(self) -> list[str]:
        """Return all stored run IDs."""

        with self._lock:
            return list(self._runs.keys())
