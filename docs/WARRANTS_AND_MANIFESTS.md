# Warrants, attenuation, JIT capabilities, and execution manifests (v1.7.3)

This is a working reference. See `docs/releases/v1.7.3.md` for the full feature
note and `docs/RUNTIME_PRINCIPALS_AND_CAPABILITIES.md` for the identity model.

## Agent warrant

`agent_circuit_breaker.warrant.AgentWarrant`

```json
{
  "schema_version": 1,
  "warrant_id": "wrt_...",
  "run_id": "release-1",
  "principal": "agent.release",
  "issued_at": 100.0,
  "expires_at": 3700.0,
  "bounds": {
    "max_actions": 10,
    "allowed_action_types": ["command"],
    "allowed_targets": ["/workspace/reports/*"],
    "allowed_actors": ["orchestrator"],
    "allowed_delegations": [{"from": "orchestrator", "to": "subagent"}],
    "allowed_capabilities": ["write-reports"],
    "effect_limits": {"file_bytes": 1000000}
  },
  "policy_fingerprint": null,
  "parent_warrant_id": null,
  "nonce": "...",
  "signature": {"algorithm": "hmac-sha256", "key_id": "prod-key-1", "value": "hex"}
}
```

- `max_actions`: proposals in the run counted against this bound (checked before
  the proposal is added; also re-checked at execution start).
- `allowed_action_types`: `command`, `write`, etc. Empty = unconstrained.
- `allowed_targets`: exact or trailing-`*` prefix. Empty = unconstrained. When
  set, `target_resource` is required.
- `allowed_actors`: exact `actor`. Empty = unconstrained.
- `allowed_delegations`: list of `{from, to}`; checked when `delegated_by` set.
- `allowed_capabilities`: capability ids. When set, `capability_id` required and
  must be listed. JIT grants must fit.
- `effect_limits`: integer per-metric limits, merged with runtime effect limits
  (runtime still enforces cumulative budgets).
- `policy_fingerprint`: when present must equal the run contract fingerprint
  (fingerprint excludes `warrant`; the signed warrant has its own `warrant.fingerprint`, separate from `policy_fingerprint`).

Signing body = canonical JSON (sorted keys, compact separators, UTF-8, no
`signature`). `signature.value` = `hmac-sha256(key, body)`. Key comes from
`RuntimeGate(warrant_key=...)` or `warrant_key_resolver(key_id)`. Wrong key,
missing key, unsupported `algorithm`, missing/tampered fields, wrong `run_id`,
expired `expires_at`, or policy mismatch raise `WarrantError` at `create_run`
and/or deny authorization. Reason codes: `WARRANT_INVALID`, `WARRANT_EXPIRED`,
`WARRANT_PRINCIPAL_MISMATCH`, `WARRANT_ACTION_LIMIT_EXCEEDED`,
`WARRANT_ACTION_SCOPE_MISMATCH`, `WARRANT_TARGET_SCOPE_MISMATCH`,
`WARRANT_ACTOR_SCOPE_MISMATCH`, `WARRANT_DELEGATION_SCOPE_MISMATCH`,
`WARRANT_CAPABILITY_SCOPE_MISMATCH`.

## Attenuation

`WarrantBounds` and `AgentWarrant.attenuate`. Unspecified child fields inherit
parent. `max_actions` cannot increase; lists cannot add; `effect_limits` cannot
raise; `expires_at` cannot exceed parent; `principal` cannot change;
`parent_warrant_id` is set. `WarrantBounds.is_subset_of` returns `None` or an
error string. The CLI `warrant attenuate` mirrors this and signs the child with
the same trusted key. No re-delegation key escalation.

## Just-in-time capability requests

Events `capability_request`, `capability_grant`, `capability_denial`; field
`request_id`. Request payload in `trajectory.details`. Grant in
`capability_grant.trajectory.details.capability` and appended to
`RuntimeState.granted_capabilities` (`id`, `principal`, `action_types`,
`target_resources`, `actors`, `expires_at`). `RuntimeCapabilityRequest` returned
to the caller has `status` `pending` / `granted` / `denied`. Approval uses
`approver_tokens`, `allow_self_approval`, and existing `APPROVER_TOKEN_INVALID`
/ `APPROVAL_SELF_DENIED` semantics; self-approval check uses request `principal`.
Grant expiry is min(request/approver `expires_at`, warrant expiry). Grant is
checked again at execution start. Capability grant does not clear run blockers.

## Execution manifest

`agent_circuit_breaker.manifest`.

`build_execution_manifest(state, key=..., key_id=..., issued_at=..., manifest_id=...)`.
Accepts `RuntimeState` or its `to_dict()` JSON. Signed with same HMAC model.
`verify_execution_manifest(manifest, key, require_signature=True)` returns
`{is_valid, errors, signature, fingerprint, manifest_id, run_id, event_count,
event_chain_head}`. `ManifestError`. `schema_version=1`. `events_included` always
true. `event_chain` list of sha256; `event_chain_head` last or `null`.
`blockers` copied. `warrant_fingerprint` from `contract.warrant.fingerprint`.
`last_reason` copied (not a verification input). Unknown signature `key_id` is
not itself invalid; key resolution is caller's job.

## CLI

```text
agent-circuit-breaker warrant issue   --run-id --principal --ttl|--expires-at \
    [--max-actions N] [--action-type T]... [--target S]... [--actor A]... \
    [--delegation FROM:TO]... [--capability C]... [--effect-limit M=V]... \
    [--policy-fingerprint F] [--parent-warrant-id ID] [--warrant-id ID] \
    --key-file|--key-env|--key K [--key-id ID] [--out FILE]
agent-circuit-breaker warrant verify  warrant.json --key-file|--key-env|--key K \
    [--at SECONDS] [--allow-unsigned] [--key-id ID]
agent-circuit-breaker warrant attenuate warrant.json [--run-id] [--ttl|--expires-at] \
    [bounds...] --key-file|--key-env|--key K [--key-id ID] [--out FILE]
agent-circuit-breaker manifest create --state state.json \
    --key-file|--key-env|--key K [--key-id ID] [--manifest-id ID] [--issued-at S] [--out FILE]
agent-circuit-breaker manifest verify manifest.json \
    --key-file|--key-env|--key K [--allow-unsigned]
```

Keys on the command line may leak in process lists; use `--key-file`/`--key-env`.
Output JSON. Exit `0` valid / `1` invalid / `2` usage error. Stdlib only.
