"""Signed execution manifests for offline audit and handoff.

A manifest is a compact, deterministic record of one runtime run: its policy
fingerprint, warrant binding, event history, and a hash chain over that history.
The body is signed with HMAC-SHA256 using the same symmetric-key model as agent
warrants. Verification is offline and does not require the runtime store.
"""

from __future__ import annotations

import secrets
import time
from typing import Any, Mapping, Optional

from agent_circuit_breaker.warrant import (
    fingerprint,
    sign_document,
    verify_document,
)


MANIFEST_SCHEMA_VERSION = 1


class ManifestError(ValueError):
    """A manifest is malformed, unsigned, or internally inconsistent."""


def build_execution_manifest(
    state: Mapping[str, Any],
    *,
    key: Optional[str | bytes] = None,
    key_id: Optional[str] = None,
    issued_at: Optional[float] = None,
    manifest_id: Optional[str] = None,
) -> dict:
    """Build a manifest from a runtime state mapping or ``RuntimeState``.

    When ``key`` is provided the returned document is signed. Without a key the
    manifest is unsigned and can only be used for local inspection.
    """
    if hasattr(state, "to_dict"):
        payload = state.to_dict()  # type: ignore[union-attr]
    elif isinstance(state, Mapping):
        payload = dict(state)
    else:
        raise ManifestError("runtime state must be an object or RuntimeState")
    run_id = payload.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise ManifestError("runtime state is missing run_id")
    events = payload.get("events")
    if not isinstance(events, list):
        raise ManifestError("runtime state events must be a list")
    contract = payload.get("contract")
    if not isinstance(contract, Mapping):
        raise ManifestError("runtime state contract must be an object")
    chain = event_chain(events)
    body: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "manifest_id": manifest_id or f"mft_{secrets.token_urlsafe(18)}",
        "run_id": run_id,
        "status": payload.get("status"),
        "created_at": payload.get("created_at"),
        "expires_at": payload.get("expires_at"),
        "version": payload.get("version"),
        "policy_fingerprint": contract.get("policy_fingerprint"),
        "warrant_fingerprint": (contract.get("warrant") or {}).get("fingerprint")
        if isinstance(contract.get("warrant"), Mapping)
        else None,
        "last_reason": payload.get("last_reason"),
        "blockers": list(payload.get("blockers") or []),
        "event_count": len(events),
        "event_chain": chain,
        "event_chain_head": chain[-1] if chain else None,
        "issued_at": time.time() if issued_at is None else float(issued_at),
        "events": events,
    }
    if key is not None:
        return sign_document(body, key, key_id=key_id)
    return body


def event_chain(events: list[Mapping[str, Any]]) -> list[str]:
    """Return a deterministic hash chain over runtime events."""
    chain: list[str] = []
    previous: Optional[str] = None
    for index, event in enumerate(events):
        if not isinstance(event, Mapping):
            raise ManifestError(f"event {index} must be an object")
        chain.append(fingerprint({"previous": previous, "event": dict(event)}))
        previous = chain[-1]
    return chain


def verify_execution_manifest(
    manifest: Mapping[str, Any],
    key: Optional[str | bytes] = None,
    *,
    require_signature: bool = True,
) -> dict:
    """Verify a manifest signature and its internal hash chain."""
    if not isinstance(manifest, Mapping):
        return _result(False, ["manifest must be an object"])
    body = dict(manifest)
    body.pop("signature", None)
    if body.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        return _result(False, ["unsupported manifest schema_version"])
    if not isinstance(body.get("run_id"), str) or not body.get("run_id"):
        return _result(False, ["manifest is missing run_id"])
    events = body.get("events")
    if not isinstance(events, list):
        return _result(False, ["manifest events must be a list"])
    if body.get("event_count") != len(events):
        return _result(False, ["manifest event_count does not match events"])
    chain = event_chain(events)
    if body.get("event_chain") != chain:
        return _result(False, ["manifest event hash chain does not match events"])
    if body.get("event_chain_head") != (chain[-1] if chain else None):
        return _result(False, ["manifest event_chain_head does not match events"])
    if not isinstance(body.get("policy_fingerprint"), str) or not body.get("policy_fingerprint"):
        return _result(False, ["manifest is missing policy_fingerprint"])
    issued_at = body.get("issued_at")
    if not isinstance(issued_at, (int, float)):
        return _result(False, ["manifest issued_at must be a number"])

    if key is None:
        if require_signature:
            return _result(False, ["verification key is required"])
        result = {
            "is_valid": True,
            "errors": [],
            "signature": body.get("signature"),
            "fingerprint": fingerprint(body),
        }
    else:
        result = verify_document(manifest, key, require_signature=require_signature)
    result["manifest_id"] = body.get("manifest_id")
    result["run_id"] = body.get("run_id")
    result["event_count"] = body.get("event_count")
    result["event_chain_head"] = body.get("event_chain_head")
    result["fingerprint"] = fingerprint(body)
    return result


def _result(valid: bool, errors: list[str]) -> dict:
    return {
        "is_valid": valid,
        "errors": errors,
        "signature": None,
        "fingerprint": None,
        "manifest_id": None,
        "run_id": None,
        "event_count": None,
        "event_chain_head": None,
    }
