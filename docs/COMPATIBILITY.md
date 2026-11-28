# Compatibility Policy

This policy describes the intended stability contract for Agent Circuit Breaker.

The project is stable at v1.x. The public API, CLI contract, rule schema version, and decision contract described here are additive compatibility contracts.

## Versioning

After v1.0, the project intends to use semantic versioning:

- Patch releases fix bugs without intentional behavior breaks.
- Minor releases add compatible features.
- Major releases may include breaking changes.

Security hardening can add fail-closed validation in any compatible release when needed to preserve the safety contract.

## Public Python API

The public Python API is:

- `evaluate_action(action, rule_file_path=None)`
- `evaluate_trajectory(actions, contract=None, rule_file_path=None)`
- `validate_rule_file(path)`
- `rule_schema_metadata()`
- `Decision`
- `Rule`
- `Engine`
- `EvaluationRequest`
- `DecisionResult`
- `Finding`
- pipeline SDK DTOs and `AgentCircuitBreaker`

The stable result shape for `evaluate_action` includes:

- `command`
- `verdict`
- `decision`
- `matched_rule`
- `rule_details`
- `operation_analysis`
- `command_analysis`
- `sql_analysis`
- `risk_score`
- `error`

When a custom rule file is provided, results may also include:

- `custom_rules`

New fields may be added in minor releases. Existing fields should not be removed or renamed without a major release.

Typed decision primitives added in v1.6.0 are additive. They may be used by
advanced integrations, but `evaluate_action(...)` continues to return the stable
dictionary shape above.

## CLI Contract

The stable CLI commands are:

- `agent-circuit-breaker check <action>`
- `agent-circuit-breaker validate-rules <path>`
- `agent-circuit-breaker -c <action>`
- `agent-circuit-breaker explain <action>`
- `agent-circuit-breaker scan <path...>`
- `agent-circuit-breaker trajectory <run.json>`
- `agent-circuit-breaker rules test <path>`
- `agent-circuit-breaker schemas [name]`
- `agent-circuit-breaker catalog`

The published console entry points are:

- `agent-circuit-breaker`
- `agent-circuit-breaker-mcp-proxy`

The stable output modes are:

- text output.
- JSON output through `--format json`.
- JSON output through `--json`.

The stable exit codes are:

- `0`: allowed.
- `1`: blocked or error.
- `2`: unknown.
- `3`: pending approval.

## Decision Contract

The stable decision values are:

- `ALLOW`
- `BLOCK`
- `ERROR`
- `UNKNOWN`
- `PENDING_APPROVAL`

The stable verdict values are:

- `allow`
- `block`
- `error`
- `unknown`
- `pending_approval`

`UNKNOWN` does not mean safe. Integrations should treat it as review-required unless they have a separate allowlist.

## Rule Schema

The current external JSON rule schema version is `1`.

Stable schema version 1 includes:

- top-level `version`.
- top-level `rules`.
- optional top-level `signature`.
- rule fields `id`, `title`, `severity`, `response`, `matcher`, and optional `metadata`.
- responses `allow`, `block`, and `approval`.
- matcher fields `type`, `value`, `matchers`, and `matcher`.
- matcher types `contains`, `equals`, `prefix`, `regex`, `all_of`, `any_of`, and `not`.

Unsupported features remain unsupported unless a future schema version adds them:

- YAML.
- remote rule fetching.
- arbitrary Python matchers.

Signed rule and policy JSON support currently requires authenticity when `--require-signature` is used. `hmac-sha256` signatures are accepted; checksum-only `sha256` documents are not accepted as required signatures.

## Policy Source Trust

Explicit `--policy` paths, `ACB_POLICY`, and caller-selected remote policy URLs are
treated as caller-selected sources. Auto-discovered repository policy is treated as
repository-sourced policy.

Repository-sourced policy may strengthen enforcement by default. It cannot add
allow rules, select `advisory` mode, select the `solo` profile, or explicitly set
`strict` to `false` unless the caller passes `--trust-repository-policy`.

## Resource Limits

Policy, rule, trajectory, approval, and MCP inputs are subject to explicit resource limits. Oversized inputs fail closed with validation errors or error verdicts. Limit values may become stricter in compatible v1.x releases when required for security.

## Behavior Compatibility

Built-in rule coverage may expand in compatible releases. That means an action that was previously `UNKNOWN` may become `BLOCK`.

An action that is currently `BLOCK` for a built-in catastrophic pattern should not become `ALLOW` without a major release and explicit migration guidance.

Fail-closed behavior for malformed input, invalid rule files, oversized inputs, signature failures, and evaluator errors is part of the compatibility contract.

v1.6.2 adds `inspection_coverage`, `decision_validation`, and `engine_version`
as additive action-result fields. Existing fields keep their v1.x meaning.
Automatic known-safe `ALLOW` now requires complete single-segment inspection.
A chained action that previously inherited a safe first segment may now remain
`UNKNOWN` unless a rule or policy mode produces a stricter decision.

v1.6.3 expands built-in command hardening for dangerous commands wrapped behind
common shell/interpreter execution flags. Some actions that were previously
`UNKNOWN`, such as `bash -c "rm -rf /"`, now return `BLOCK`. Pipeline SDK
results also include additive validation metadata; an applicable guard returning
`UNKNOWN` prevents another guard's `ALLOW` from becoming the aggregate verdict.

v1.6.4 adds canonical decision summaries, trajectory `run_fingerprint`, MCP
coverage/state metadata, and approval revalidation helpers as additive evidence.
Cleartext `http://` remote policy URLs now require explicit opt-in with
`--allow-insecure-remote-policy`; HTTPS and local policy loading remain
compatible.

v1.6.5 keeps the CLI/API action result contract intact but tightens executable
adapter defaults. MCP proxy forwarding and the pipeline SDK facade stop core
`UNKNOWN` results by default. Callers that intentionally rely on a separate
allowlist can opt in with `agent-circuit-breaker-mcp-proxy --allow-unknown` or
`AgentCircuitBreaker(allow_core_unknown=True)`.

v1.6.6 expands built-in command hardening for encoded PowerShell and common
interpreter execution APIs. Some actions that previously returned `UNKNOWN`,
such as `node -e "require('child_process').execSync('rm -rf /')"`, now return
`BLOCK`. Rule plugins may now return validated declarative rule dictionaries in
addition to `Rule` objects. Persisted-record redaction covers more common secret
shapes without changing audit, approval, or ledger schemas.

v1.6.7 is a repository governance, CI/CD hardening, documentation, and
packaging metadata release. It does not intentionally change runtime CLI,
Python API, MCP, pipeline, policy, rule, approval, audit, ledger, or schema
semantics.

## v1.7.0 migration

The existing evaluation APIs, CLI decision codes, RuntimeGate defaults and rule
schema remain supported. New typed workflows and packaged demo are additive.
They require POSIX file descriptor support; generic evaluation remains portable.

Unverified native Codex, Gemini and Copilot hook generators are retired with an
explicit error. Use documented project MCP configuration for Codex. Claude and
Cursor scaffolds now translate actual host payloads with separate schemas and
fail-closed settings; uninstall/restore is handled by `integrate`. Generic
pre-command scaffolds now stop on UNKNOWN and missing commands. Old generated
files are not silently rewritten: review/remove them and reinstall deliberately.

Catalog hashing includes complete tool definitions, including output schemas and
annotations. Existing legacy pins can therefore require explicit owner review.
New tools no longer silently extend a previously pinned catalog. Same-tool secret
relay is no longer exempt from legacy taint checks. These are security hardening
changes; no supported evaluator/runtime API was removed.

Typed workflows opt into compact persisted trajectory summaries. Default
RuntimeGate event shape is unchanged. Capability expiration is rechecked at atomic
execution start; unresolved executions prevent other preauthorized starts.


## v1.7.2 additions

The requested 1.7.2 release adds opt-in owner operations without replacing existing
evaluation, proxy, Workflow or RuntimeGate APIs. Existing unbudgeted contracts
retain their fingerprints. The six-tool Workflow catalog is unchanged; the owner
route has a separate expanded catalog. Use Linux/macOS for the Unix service.

`owner` commands return 3 for pending approval, 2 for unknown, 1 for block/error
and 0 for successful commands. Administrative preview success does not imply
execution. The owner service's JSON/schema is versioned implementation surface;
consult [its guide](OWNER_SERVICE.md) for bounded SQLite and S3 support.

New budgeted contracts require trusted effect declarations. Failed/uncertain starts
retain reservations. Export is paginated; retain every page and check the state
version for a consistent snapshot. Same-UID development mode is not containment.


## v1.7.3 additions

v1.7.3 is additive. Optional signed `warrant`, `parent_run_id`, `delegated_by`
in run contracts; `warrant_key`/`warrant_key_resolver` on `RuntimeGate`;
`AgentWarrant`, `WarrantBounds`, `WarrantError`, `verify_warrant`;
`agent_circuit_breaker.manifest`; `RuntimeCapabilityRequest`;
`request_capability`/`decide_capability_request`; `evaluate_trajectory_incremental`;
`StateManager.reset_circuit`; store-side `mutate_state`. `RuntimeState` gains
optional `blockers`, `granted_capabilities`; events gain optional `request_id`;
`RuntimeDecision` gains `blockers`. F1–F6 corrections are behavioral fixes, not
API removals. Unsigned/no-warrant runs and existing event output are unchanged.
`runtime_runs.state_json` optional new fields decode safely on older rows.
No third-party runtime dependency. HMAC keys are trusted-integration secrets.
CLI `warrant`/`manifest` subcommands are additive. See
[WARRANTS_AND_MANIFESTS.md](WARRANTS_AND_MANIFESTS.md) and
[release notes](releases/v1.7.3.md). Deferred: PostgreSQL adapter, red-team
fuzzer, benchmark corpus, native-host certification.
