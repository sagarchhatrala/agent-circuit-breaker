"""State management helpers for circuit breakers."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any, Mapping

from .memory import InMemoryStore
from .models import CircuitState


class StateManager:
    """High-level helpers around an atomic state store."""

    def __init__(self, store: Any | None = None) -> None:
        self.store = store or InMemoryStore()
        self._locks: dict[str, asyncio.Lock] = {}

    async def read_state(self, circuit_id: str) -> CircuitState:
        return await self.store.read_state(circuit_id)

    async def transition(self, circuit_id: str, updates: Mapping[str, Any]) -> CircuitState:
        return await self.store.transition(circuit_id, updates)

    async def _mutate(self, circuit_id: str, mutator: Any) -> CircuitState:
        mutate = getattr(self.store, "mutate_state", None)
        if callable(mutate):
            return await mutate(circuit_id, mutator)
        # Third-party stores without an atomic mutation primitive are serialized
        # within this manager. Multi-process deployments should implement
        # mutate_state or an equivalent compare-and-swap operation.
        lock = self._locks.setdefault(circuit_id, asyncio.Lock())
        async with lock:
            state = await self.read_state(circuit_id)
            updates = mutator(state)
            if updates is None:
                return state
            return await self.transition(circuit_id, updates)

    async def record_sequence(self, circuit_id: str, sequence: list[Mapping[str, Any]]) -> CircuitState:
        sequence_hash = self.sequence_hash(sequence)

        def mutator(state: CircuitState) -> Mapping[str, Any]:
            repeated = state.repeated_sequence_count + 1 if state.last_sequence_hash == sequence_hash else 1
            return {
                "last_sequence_hash": sequence_hash,
                "repeated_sequence_count": repeated,
                "failure_count": state.failure_count + 1,
            }

        return await self._mutate(circuit_id, mutator)

    async def open_circuit(self, circuit_id: str, reason: str) -> CircuitState:
        def mutator(state: CircuitState) -> Mapping[str, Any]:
            return {
                "status": "open",
                "opened_reason": reason,
                "failure_count": state.failure_count + 1,
            }

        return await self._mutate(circuit_id, mutator)

    async def reset_circuit(self, circuit_id: str, reason: str = "explicit reset") -> CircuitState:
        """Close a latched circuit and clear loop-detection counters."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reset reason must be a non-empty string")

        def mutator(state: CircuitState) -> Mapping[str, Any]:
            metadata = dict(state.metadata or {})
            metadata["reset_reason"] = reason
            return {
                "status": "closed",
                "failure_count": 0,
                "last_sequence_hash": None,
                "repeated_sequence_count": 0,
                "opened_reason": None,
                "tool_call_timestamps": (),
                "progress_timestamps": (),
                "metadata": metadata,
            }

        return await self._mutate(circuit_id, mutator)

    async def record_tool_call(self, circuit_id: str, window_seconds: float) -> CircuitState:
        now = time.time()

        def mutator(state: CircuitState) -> Mapping[str, Any]:
            timestamps = tuple(ts for ts in state.tool_call_timestamps if now - ts <= window_seconds) + (now,)
            return {"tool_call_timestamps": timestamps}

        return await self._mutate(circuit_id, mutator)

    async def record_progress(self, circuit_id: str) -> CircuitState:
        now = time.time()

        def mutator(state: CircuitState) -> Mapping[str, Any]:
            return {"progress_timestamps": state.progress_timestamps + (now,)}

        return await self._mutate(circuit_id, mutator)

    @staticmethod
    def sequence_hash(sequence: list[Mapping[str, Any]]) -> str:
        encoded = json.dumps(sequence, sort_keys=True, default=str).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()
