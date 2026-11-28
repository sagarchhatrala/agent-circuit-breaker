"""Signed, bounded authority for one agent run.

A warrant is a small JSON document that binds a principal, a run, an expiry,
and a set of action bounds. It is signed with HMAC-SHA256 using a key held by
the trusted integration. RuntimeGate verifies the signature before accepting
the warrant and enforces the bounds on every proposal and execution start.

HMAC is symmetric: the verifier must hold the same secret as the issuer. This
module does not claim public-key non-repudiation. Use a protected key
distribution path and rotate keys outside the agent process.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Mapping, Optional


WARRANT_SCHEMA_VERSION = 1
WARRANT_SIGNATURE_ALGORITHM = "hmac-sha256"
SUPPORTED_SIGNATURE_ALGORITHMS = (WARRANT_SIGNATURE_ALGORITHM,)


class WarrantError(ValueError):
    """A warrant is malformed, unsigned, expired, or outside its parent."""


def canonical_json(value: Any) -> bytes:
    """Return deterministic UTF-8 JSON for signing and verification."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def fingerprint(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _key_bytes(key: str | bytes) -> bytes:
    if isinstance(key, bytes):
        if not key:
            raise ValueError("warrant key must not be empty")
        return key
    if isinstance(key, str):
        if not key:
            raise ValueError("warrant key must not be empty")
        return key.encode("utf-8")
    raise ValueError("warrant key must be a non-empty string or bytes")


def sign_document(payload: Mapping[str, Any], key: str | bytes, *, key_id: Optional[str] = None) -> dict:
    """Return a signed copy of ``payload``."""
    body = dict(payload)
    body.pop("signature", None)
    signature = {
        "algorithm": WARRANT_SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "value": hmac.new(_key_bytes(key), canonical_json(body), hashlib.sha256).hexdigest(),
    }
    body["signature"] = signature
    return body


def verify_document(
    document: Mapping[str, Any],
    key: str | bytes,
    *,
    require_signature: bool = True,
) -> dict:
    """Verify a signed document and return a structured result."""
    result: dict = {"is_valid": True, "errors": [], "signature": None, "fingerprint": None}
    if not isinstance(document, Mapping):
        result["is_valid"] = False
        result["errors"] = ["signed document must be an object"]
        return result
    signature = document.get("signature")
    result["signature"] = signature
    body = dict(document)
    body.pop("signature", None)
    result["fingerprint"] = fingerprint(body)
    if signature is None:
        if require_signature:
            result["is_valid"] = False
            result["errors"] = ["signature is required"]
        return result
    if not isinstance(signature, Mapping):
        result["is_valid"] = False
        result["errors"] = ["signature must be an object"]
        return result
    algorithm = signature.get("algorithm")
    if algorithm not in SUPPORTED_SIGNATURE_ALGORITHMS:
        result["is_valid"] = False
        result["errors"] = [f"unsupported signature algorithm: {algorithm!r}"]
        return result
    value = signature.get("value")
    if not isinstance(value, str) or not value:
        result["is_valid"] = False
        result["errors"] = ["signature value is missing"]
        return result
    expected = hmac.new(_key_bytes(key), canonical_json(body), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, value):
        result["is_valid"] = False
        result["errors"] = ["signature does not match the document"]
    return result


@dataclass(frozen=True)
class WarrantBounds:
    """Outer limits that a warrant places on one run."""

    max_actions: Optional[int] = None
    allowed_action_types: tuple[str, ...] = ()
    allowed_targets: tuple[str, ...] = ()
    allowed_actors: tuple[str, ...] = ()
    allowed_delegations: tuple[tuple[str, str], ...] = ()
    allowed_capabilities: tuple[str, ...] = ()
    effect_limits: Mapping[str, int] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, value: Optional[Mapping[str, Any]]) -> "WarrantBounds":
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise ValueError("warrant bounds must be an object")
        max_actions = value.get("max_actions")
        if max_actions is not None and (
            isinstance(max_actions, bool) or not isinstance(max_actions, int) or max_actions < 0
        ):
            raise ValueError("warrant bounds.max_actions must be a non-negative integer")
        effect_limits = value.get("effect_limits") or {}
        if not isinstance(effect_limits, Mapping):
            raise ValueError("warrant bounds.effect_limits must be an object")
        parsed_limits: dict[str, int] = {}
        for metric, limit in effect_limits.items():
            if not isinstance(metric, str) or not metric:
                raise ValueError("warrant effect limit names must be non-empty strings")
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
                raise ValueError(f"warrant effect limit {metric} must be a non-negative integer")
            parsed_limits[metric] = limit
        return cls(
            max_actions=max_actions,
            allowed_action_types=tuple(_string_tuple(value.get("allowed_action_types"), "allowed_action_types")),
            allowed_targets=tuple(_string_tuple(value.get("allowed_targets"), "allowed_targets")),
            allowed_actors=tuple(_string_tuple(value.get("allowed_actors"), "allowed_actors")),
            allowed_delegations=tuple(_delegation_pairs(value.get("allowed_delegations"))),
            allowed_capabilities=tuple(_string_tuple(value.get("allowed_capabilities"), "allowed_capabilities")),
            effect_limits=parsed_limits,
        )

    def to_dict(self) -> dict:
        return {
            "max_actions": self.max_actions,
            "allowed_action_types": list(self.allowed_action_types),
            "allowed_targets": list(self.allowed_targets),
            "allowed_actors": list(self.allowed_actors),
            "allowed_delegations": [
                {"from": source, "to": target}
                for source, target in self.allowed_delegations
            ],
            "allowed_capabilities": list(self.allowed_capabilities),
            "effect_limits": dict(self.effect_limits),
        }

    def validate_action(self, action: Mapping[str, Any], *, action_count: int) -> Optional[tuple[str, str]]:
        """Return ``(reason_code, reason)`` when an action exceeds these bounds."""
        action_type = str(action.get("action_type") or "command")
        target = action.get("target_resource")
        actor = action.get("actor")
        delegated_by = action.get("delegated_by")
        capability_id = action.get("capability_id")

        if self.max_actions is not None and action_count >= self.max_actions:
            return "WARRANT_ACTION_LIMIT_EXCEEDED", "warrant max_actions is exhausted"
        if self.allowed_action_types and action_type not in self.allowed_action_types:
            return "WARRANT_ACTION_SCOPE_MISMATCH", "warrant does not permit this action type"
        if self.allowed_targets:
            if not isinstance(target, str) or not any(_target_matches(scope, target) for scope in self.allowed_targets):
                return "WARRANT_TARGET_SCOPE_MISMATCH", "warrant does not permit this target resource"
        if self.allowed_actors and (not isinstance(actor, str) or actor not in self.allowed_actors):
            return "WARRANT_ACTOR_SCOPE_MISMATCH", "warrant does not permit this actor"
        if self.allowed_delegations and delegated_by is not None:
            if (str(delegated_by), str(actor)) not in self.allowed_delegations:
                return "WARRANT_DELEGATION_SCOPE_MISMATCH", "warrant does not permit this delegation"
        if self.allowed_capabilities and (
            not isinstance(capability_id, str) or capability_id not in self.allowed_capabilities
        ):
            return "WARRANT_CAPABILITY_SCOPE_MISMATCH", "warrant does not permit this capability"
        return None

    def permits_scope(
        self,
        *,
        action_types: Iterable[str] = (),
        target_resources: Iterable[str] = (),
        actors: Iterable[str] = (),
        capability_id: Optional[str] = None,
    ) -> Optional[tuple[str, str]]:
        """Check a requested capability scope before a JIT grant is approved."""
        for action_type in action_types:
            if self.allowed_action_types and action_type not in self.allowed_action_types:
                return "WARRANT_ACTION_SCOPE_MISMATCH", "warrant does not permit the requested action type"
        for target in target_resources:
            if self.allowed_targets and not any(_target_matches(scope, target) for scope in self.allowed_targets):
                return "WARRANT_TARGET_SCOPE_MISMATCH", "warrant does not permit the requested target"
        for actor in actors:
            if self.allowed_actors and actor not in self.allowed_actors:
                return "WARRANT_ACTOR_SCOPE_MISMATCH", "warrant does not permit the requested actor"
        if capability_id is not None and self.allowed_capabilities and capability_id not in self.allowed_capabilities:
            return "WARRANT_CAPABILITY_SCOPE_MISMATCH", "warrant does not permit the requested capability"
        return None

    def inherit_missing_from(self, parent: "WarrantBounds") -> "WarrantBounds":
        """Fill unspecified child bounds from the parent.

        Attenuation narrows only the fields the child explicitly sets; an empty
        child list means "inherit", not "unbounded".
        """
        return WarrantBounds(
            max_actions=self.max_actions if self.max_actions is not None else parent.max_actions,
            allowed_action_types=self.allowed_action_types or parent.allowed_action_types,
            allowed_targets=self.allowed_targets or parent.allowed_targets,
            allowed_actors=self.allowed_actors or parent.allowed_actors,
            allowed_delegations=self.allowed_delegations or parent.allowed_delegations,
            allowed_capabilities=self.allowed_capabilities or parent.allowed_capabilities,
            effect_limits={**parent.effect_limits, **self.effect_limits},
        )

    def is_subset_of(self, parent: "WarrantBounds") -> Optional[str]:
        """Return an error string when this bounds object widens ``parent``."""
        if parent.max_actions is not None:
            if self.max_actions is None or self.max_actions > parent.max_actions:
                return "child max_actions exceeds parent"
        if parent.allowed_action_types:
            if not self.allowed_action_types or not set(self.allowed_action_types) <= set(parent.allowed_action_types):
                return "child action types exceed parent"
        if parent.allowed_targets:
            if not self.allowed_targets or not all(
                any(_target_subset(child, scope) for scope in parent.allowed_targets)
                for child in self.allowed_targets
            ):
                return "child targets exceed parent"
        if parent.allowed_actors:
            if not self.allowed_actors or not set(self.allowed_actors) <= set(parent.allowed_actors):
                return "child actors exceed parent"
        if parent.allowed_delegations:
            if not set(self.allowed_delegations) <= set(parent.allowed_delegations):
                return "child delegations exceed parent"
        if parent.allowed_capabilities:
            if not self.allowed_capabilities or not set(self.allowed_capabilities) <= set(parent.allowed_capabilities):
                return "child capabilities exceed parent"
        for metric, limit in self.effect_limits.items():
            parent_limit = parent.effect_limits.get(metric)
            if parent_limit is not None and limit > parent_limit:
                return f"child effect limit {metric} exceeds parent"
        return None


@dataclass(frozen=True)
class AgentWarrant:
    """A signed, bounded grant of authority for one run."""

    warrant_id: str
    run_id: str
    principal: str
    issued_at: float
    expires_at: float
    bounds: WarrantBounds = field(default_factory=WarrantBounds)
    policy_fingerprint: Optional[str] = None
    parent_warrant_id: Optional[str] = None
    nonce: str = ""
    signature: Optional[Mapping[str, Any]] = field(default=None, repr=False, compare=False)

    @classmethod
    def issue(
        cls,
        *,
        run_id: str,
        principal: str,
        expires_at: Optional[float] = None,
        ttl_seconds: Optional[float] = None,
        bounds: Optional[WarrantBounds | Mapping[str, Any]] = None,
        policy_fingerprint: Optional[str] = None,
        parent_warrant_id: Optional[str] = None,
        warrant_id: Optional[str] = None,
        now: Optional[float] = None,
    ) -> "AgentWarrant":
        if not isinstance(run_id, str) or not run_id:
            raise ValueError("warrant run_id must be a non-empty string")
        if not isinstance(principal, str) or not principal:
            raise ValueError("warrant principal must be a non-empty string")
        issued = time.time() if now is None else float(now)
        if expires_at is None:
            if ttl_seconds is None or ttl_seconds <= 0:
                raise ValueError("warrant requires a positive ttl_seconds or an explicit expires_at")
            expires_at = issued + float(ttl_seconds)
        if expires_at <= issued:
            raise ValueError("warrant expires_at must be after issued_at")
        parsed_bounds = bounds if isinstance(bounds, WarrantBounds) else WarrantBounds.from_mapping(bounds)
        return cls(
            warrant_id=warrant_id or f"wrt_{secrets.token_urlsafe(18)}",
            run_id=run_id,
            principal=principal,
            issued_at=issued,
            expires_at=float(expires_at),
            bounds=parsed_bounds,
            policy_fingerprint=policy_fingerprint,
            parent_warrant_id=parent_warrant_id,
            nonce=secrets.token_urlsafe(18),
        )

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "AgentWarrant":
        if not isinstance(value, Mapping):
            raise ValueError("warrant must be an object")
        for field_name in ("warrant_id", "run_id", "principal"):
            if not isinstance(value.get(field_name), str) or not value.get(field_name):
                raise ValueError(f"warrant {field_name} must be a non-empty string")
        issued_at = value.get("issued_at")
        expires_at = value.get("expires_at")
        if not isinstance(issued_at, (int, float)) or not isinstance(expires_at, (int, float)):
            raise ValueError("warrant issued_at and expires_at must be numbers")
        signature = value.get("signature")
        if signature is not None and not isinstance(signature, Mapping):
            raise ValueError("warrant signature must be an object")
        return cls(
            warrant_id=str(value["warrant_id"]),
            run_id=str(value["run_id"]),
            principal=str(value["principal"]),
            issued_at=float(issued_at),
            expires_at=float(expires_at),
            bounds=WarrantBounds.from_mapping(value.get("bounds")),
            policy_fingerprint=value.get("policy_fingerprint"),
            parent_warrant_id=value.get("parent_warrant_id"),
            nonce=str(value.get("nonce") or ""),
            signature=signature,
        )

    def payload(self) -> dict:
        return {
            "schema_version": WARRANT_SCHEMA_VERSION,
            "warrant_id": self.warrant_id,
            "run_id": self.run_id,
            "principal": self.principal,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "bounds": self.bounds.to_dict(),
            "policy_fingerprint": self.policy_fingerprint,
            "parent_warrant_id": self.parent_warrant_id,
            "nonce": self.nonce,
        }

    def to_dict(self) -> dict:
        payload = self.payload()
        if self.signature is not None:
            payload["signature"] = dict(self.signature)
        return payload

    def fingerprint(self) -> str:
        return fingerprint(self.payload())

    def sign(self, key: str | bytes, *, key_id: Optional[str] = None) -> "AgentWarrant":
        signed = sign_document(self.payload(), key, key_id=key_id)
        return replace(self, signature=signed["signature"])

    def attenuate(
        self,
        *,
        run_id: Optional[str] = None,
        bounds: Optional[WarrantBounds | Mapping[str, Any]] = None,
        expires_at: Optional[float] = None,
        warrant_id: Optional[str] = None,
        now: Optional[float] = None,
    ) -> "AgentWarrant":
        """Create an unsigned child warrant that cannot exceed this one."""
        issued = time.time() if now is None else float(now)
        child_bounds = self.bounds if bounds is None else (
            bounds if isinstance(bounds, WarrantBounds) else WarrantBounds.from_mapping(bounds)
        )
        child_bounds = child_bounds.inherit_missing_from(self.bounds)
        error = child_bounds.is_subset_of(self.bounds)
        if error is not None:
            raise WarrantError(error)
        child_expiry = self.expires_at if expires_at is None else float(expires_at)
        if child_expiry > self.expires_at:
            raise WarrantError("child expiry exceeds parent warrant")
        return AgentWarrant(
            warrant_id=warrant_id or f"wrt_{secrets.token_urlsafe(18)}",
            run_id=run_id or self.run_id,
            principal=self.principal,
            issued_at=issued,
            expires_at=child_expiry,
            bounds=child_bounds,
            policy_fingerprint=self.policy_fingerprint,
            parent_warrant_id=self.warrant_id,
            nonce=secrets.token_urlsafe(18),
        )

    def verify(
        self,
        key: str | bytes,
        *,
        now: Optional[float] = None,
        require_signature: bool = True,
    ) -> dict:
        result = verify_document(self.to_dict(), key, require_signature=require_signature)
        result["warrant_id"] = self.warrant_id
        result["fingerprint"] = self.fingerprint()
        if now is not None and float(now) >= self.expires_at:
            result["is_valid"] = False
            result["errors"].append("warrant is expired")
        return result

    def is_subset_of(self, parent: "AgentWarrant") -> Optional[str]:
        if self.principal != parent.principal:
            return "child principal differs from parent"
        if self.expires_at > parent.expires_at:
            return "child expiry exceeds parent warrant"
        return self.bounds.is_subset_of(parent.bounds)


def verify_warrant(
    warrant: AgentWarrant | Mapping[str, Any],
    key: str | bytes,
    *,
    now: Optional[float] = None,
    require_signature: bool = True,
) -> dict:
    parsed = warrant if isinstance(warrant, AgentWarrant) else AgentWarrant.from_mapping(warrant)
    return parsed.verify(key, now=now, require_signature=require_signature)


def _target_matches(scope: str, target: str) -> bool:
    if scope.endswith("*"):
        return target.startswith(scope[:-1])
    return target == scope


def _target_subset(child: str, parent: str) -> bool:
    if parent.endswith("*"):
        return child.startswith(parent[:-1])
    return child == parent


def _string_tuple(value: Any, field_name: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"warrant {field_name} must be a list of non-empty strings")
    return list(value)


def _delegation_pairs(value: Any) -> list[tuple[str, str]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("warrant allowed_delegations must be a list")
    pairs: list[tuple[str, str]] = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise ValueError(f"warrant allowed_delegations[{index}] must be an object")
        source = item.get("from")
        target = item.get("to")
        if not isinstance(source, str) or not source or not isinstance(target, str) or not target:
            raise ValueError(f"warrant allowed_delegations[{index}] must contain from and to")
        pairs.append((source, target))
    return pairs
