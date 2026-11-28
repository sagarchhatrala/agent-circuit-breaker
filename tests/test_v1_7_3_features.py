"""Regression tests for the v1.7.3 runtime and pipeline fixes."""

import asyncio
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from agent_circuit_breaker import AgentContext
from agent_circuit_breaker.cli import manifest_main, warrant_main
from agent_circuit_breaker.guards import SequenceBreakerGuard
from agent_circuit_breaker.manifest import (
    build_execution_manifest,
    verify_execution_manifest,
)
from agent_circuit_breaker.runtime import InMemoryRunStore, RuntimeGate, SQLiteRunStore
from agent_circuit_breaker.state import InMemoryStore, StateManager
from agent_circuit_breaker.trajectory import (
    evaluate_trajectory,
    evaluate_trajectory_incremental,
)
from agent_circuit_breaker.warrant import AgentWarrant, WarrantBounds, WarrantError


KEY = b"test-warrant-key-material-32-bytes"


def _evaluator(action):
    if action == "rm -rf /":
        return {"verdict": "block", "decision": "BLOCK", "risk_score": 100}
    return {"verdict": "allow", "decision": "ALLOW", "risk_score": 0}


def _run(coroutine):
    return asyncio.run(coroutine)


class TestWarrants(unittest.TestCase):
    def test_signed_warrant_verifies_and_tampering_is_detected(self):
        warrant = AgentWarrant.issue(
            run_id="run-1",
            principal="agent.release",
            ttl_seconds=300,
            bounds=WarrantBounds.from_mapping({"max_actions": 2}),
        ).sign(KEY, key_id="test-key")

        valid = warrant.verify(KEY, now=warrant.issued_at + 1)
        self.assertTrue(valid["is_valid"], valid)

        tampered = warrant.to_dict()
        tampered["bounds"]["max_actions"] = 200
        result = AgentWarrant.from_mapping(tampered).verify(KEY, now=warrant.issued_at + 1)
        self.assertFalse(result["is_valid"])
        self.assertIn("signature", " ".join(result["errors"]))

    def test_expired_warrant_and_wrong_key_are_rejected(self):
        warrant = AgentWarrant.issue(run_id="run-1", principal="agent", ttl_seconds=10).sign(KEY)
        self.assertFalse(warrant.verify(KEY, now=warrant.expires_at + 1)["is_valid"])
        self.assertFalse(warrant.verify(b"another-key", now=warrant.issued_at + 1)["is_valid"])

    def test_attenuation_only_narrows_parent(self):
        parent = AgentWarrant.issue(
            run_id="run-1",
            principal="agent",
            ttl_seconds=300,
            bounds=WarrantBounds.from_mapping(
                {
                    "max_actions": 5,
                    "allowed_targets": ["/workspace/*"],
                    "allowed_capabilities": ["read", "write"],
                }
            ),
        )
        child = parent.attenuate(
            bounds=WarrantBounds.from_mapping(
                {"max_actions": 2, "allowed_targets": ["/workspace/reports/*"]}
            ),
            now=parent.issued_at + 1,
        )
        self.assertIsNone(child.is_subset_of(parent))
        self.assertLessEqual(child.expires_at, parent.expires_at)

        with self.assertRaises(WarrantError):
            parent.attenuate(
                bounds=WarrantBounds.from_mapping({"max_actions": 10}),
                now=parent.issued_at + 1,
            )
        with self.assertRaises(WarrantError):
            parent.attenuate(expires_at=parent.expires_at + 1, now=parent.issued_at + 1)

    def test_gate_verifies_warrant_and_enforces_bounds(self):
        async def scenario():
            warrant = AgentWarrant.issue(
                run_id="run-warrant",
                principal="agent.release",
                ttl_seconds=300,
                bounds=WarrantBounds.from_mapping(
                    {
                        "max_actions": 3,
                        "allowed_action_types": ["command"],
                        "allowed_actors": ["orchestrator"],
                    }
                ),
            ).sign(KEY)
            gate = RuntimeGate(evaluator=_evaluator, warrant_key=KEY)
            run = await gate.create_run({"warrant": warrant.to_dict()}, run_id="run-warrant")
            first = await gate.propose_action(
                run.run_id,
                {
                    "command": "mkdir /tmp/acb-demo",
                    "principal": "agent.release",
                    "actor": "orchestrator",
                },
            )
            second = await gate.propose_action(
                run.run_id,
                {
                    "command": "mkdir /tmp/acb-demo",
                    "principal": "agent.release",
                    "actor": "orchestrator",
                },
            )
            wrong_actor = await gate.propose_action(
                run.run_id,
                {
                    "command": "mkdir /tmp/acb-demo",
                    "principal": "agent.release",
                    "actor": "subagent",
                },
            )
            return warrant, run, first, second, wrong_actor

        warrant, run, first, second, wrong_actor = _run(scenario())
        self.assertTrue(first.authorized, first.reason)
        self.assertTrue(second.authorized, second.reason)
        self.assertFalse(wrong_actor.authorized)
        self.assertEqual(wrong_actor.reason_code, "WARRANT_ACTOR_SCOPE_MISMATCH")
        self.assertEqual(run.contract["warrant"]["id"], warrant.warrant_id)

        async def exhausted_scenario():
            warrant = AgentWarrant.issue(
                run_id="run-warrant-limit",
                principal="agent.release",
                ttl_seconds=300,
                bounds=WarrantBounds.from_mapping({"max_actions": 1}),
            ).sign(KEY)
            gate = RuntimeGate(evaluator=_evaluator, warrant_key=KEY)
            run = await gate.create_run({"warrant": warrant.to_dict()}, run_id="run-warrant-limit")
            first = await gate.propose_action(
                run.run_id,
                {"command": "mkdir /tmp/acb-demo", "principal": "agent.release"},
            )
            second = await gate.propose_action(
                run.run_id,
                {"command": "mkdir /tmp/acb-demo", "principal": "agent.release"},
            )
            return first, second

        first, second = _run(exhausted_scenario())
        self.assertTrue(first.authorized, first.reason)
        self.assertFalse(second.authorized)
        self.assertEqual(second.reason_code, "WARRANT_ACTION_LIMIT_EXCEEDED")

    def test_warrant_policy_fingerprint_binding(self):
        async def scenario():
            from agent_circuit_breaker.runtime import RunContract

            base = RunContract(max_actions=1)
            fingerprint = base.policy_fingerprint
            warrant = AgentWarrant.issue(
                run_id="run-policy-bound",
                principal="agent",
                ttl_seconds=300,
                policy_fingerprint=fingerprint,
            ).sign(KEY)
            gate = RuntimeGate(evaluator=_evaluator, warrant_key=KEY)
            run = await gate.create_run(
                {"warrant": warrant.to_dict(), "max_actions": 1},
                run_id="run-policy-bound",
            )
            self.assertEqual(run.contract["policy_fingerprint"], fingerprint)
            with self.assertRaises(WarrantError):
                bad = AgentWarrant.from_mapping(warrant.to_dict())
                object.__setattr__(bad, "policy_fingerprint", "0" * 64)
                bad = bad.sign(KEY)
                await RuntimeGate(evaluator=_evaluator, warrant_key=KEY).create_run(
                    {"warrant": bad.to_dict(), "max_actions": 1}, run_id="run-policy-bound"
                )

        _run(scenario())

    def test_gate_rejects_tampered_missing_key_and_wrong_run(self):
        async def scenario():
            warrant = AgentWarrant.issue(
                run_id="run-warrant",
                principal="agent",
                ttl_seconds=300,
            ).sign(KEY)
            tampered = warrant.to_dict()
            tampered["principal"] = "someone.else"
            gate = RuntimeGate(evaluator=_evaluator, warrant_key=KEY)
            with self.assertRaises(WarrantError):
                await gate.create_run({"warrant": tampered}, run_id="run-warrant")
            with self.assertRaises(WarrantError):
                await RuntimeGate(evaluator=_evaluator).create_run(
                    {"warrant": warrant.to_dict()}, run_id="run-warrant"
                )
            with self.assertRaises(WarrantError):
                await gate.create_run({"warrant": warrant.to_dict()}, run_id="another-run")

        _run(scenario())


class TestCapabilityRequests(unittest.TestCase):
    def test_jit_request_grants_capability_after_approval(self):
        async def scenario():
            gate = RuntimeGate(evaluator=_evaluator)
            run = await gate.create_run(
                {
                    "capabilities": [
                        {
                            "id": "read",
                            "principal": "agent",
                            "action_types": ["read"],
                            "target_resources": ["/workspace/*"],
                        }
                    ],
                    "approver_tokens": {"owner": "owner-secret"},
                },
                run_id="run-jit",
            )
            request = await gate.request_capability(
                run.run_id,
                {
                    "principal": "agent",
                    "capability_id": "write-reports",
                    "action_types": ["write"],
                    "target_resources": ["/workspace/reports/*"],
                    "reason": "publish the report",
                },
            )
            self.assertEqual(request.status, "pending")
            with self.assertRaisesRegex(ValueError, "own capability"):
                await gate.decide_capability_request(
                    run.run_id, request.request_id, approver="agent", approver_token="owner-secret"
                )
            with self.assertRaisesRegex(ValueError, "approver token"):
                await gate.decide_capability_request(
                    run.run_id, request.request_id, approver="owner", approver_token="wrong"
                )
            granted = await gate.decide_capability_request(
                run.run_id,
                request.request_id,
                approver="owner",
                approver_token="owner-secret",
            )
            self.assertEqual(granted.status, "granted")
            decision = await gate.propose_action(
                run.run_id,
                {
                    "command": "write report",
                    "principal": "agent",
                    "capability_id": "write-reports",
                    "action_type": "write",
                    "target_resource": "/workspace/reports/q4.md",
                },
            )
            state = await gate.read_run(run.run_id)
            return decision, state

        decision, state = _run(scenario())
        self.assertTrue(decision.authorized, decision.reason)
        self.assertEqual(len(state.granted_capabilities), 1)
        self.assertEqual(state.granted_capabilities[0]["id"], "write-reports")

    def test_jit_request_outside_warrant_scope_is_rejected(self):
        async def scenario():
            warrant = AgentWarrant.issue(
                run_id="run-jit-warrant",
                principal="agent",
                ttl_seconds=300,
                bounds=WarrantBounds.from_mapping({"allowed_capabilities": ["read"]}),
            ).sign(KEY)
            gate = RuntimeGate(evaluator=_evaluator, warrant_key=KEY)
            run = await gate.create_run({"warrant": warrant.to_dict()}, run_id="run-jit-warrant")
            with self.assertRaisesRegex(ValueError, "requested capability"):
                await gate.request_capability(
                    run.run_id,
                    {
                        "principal": "agent",
                        "capability_id": "write",
                        "reason": "needs write",
                    },
                )

        _run(scenario())


class TestExecutionManifest(unittest.TestCase):
    def test_manifest_round_trip_and_tamper_detection(self):
        state = {
            "run_id": "run-manifest",
            "status": "blocked",
            "created_at": 100.0,
            "expires_at": 200.0,
            "version": 2,
            "contract": {"policy_fingerprint": "a" * 64},
            "last_reason": "run has unresolved execution",
            "blockers": ["EXECUTION_UNRESOLVED"],
            "events": [
                {"sequence": 0, "event_type": "proposal", "verdict": "allow"},
                {"sequence": 1, "event_type": "started", "verdict": "allow"},
            ],
        }
        manifest = build_execution_manifest(state, key=KEY, key_id="test-key")
        result = verify_execution_manifest(manifest, KEY)
        self.assertTrue(result["is_valid"], result)
        self.assertEqual(result["event_count"], 2)

        tampered = json.loads(json.dumps(manifest))
        tampered["events"][1]["verdict"] = "block"
        result = verify_execution_manifest(tampered, KEY)
        self.assertFalse(result["is_valid"])
        self.assertTrue(
            any("chain" in error or "signature" in error for error in result["errors"]),
            result["errors"],
        )

        wrong_key = verify_execution_manifest(manifest, b"wrong-key")
        self.assertFalse(wrong_key["is_valid"])

    def test_cli_warrant_and_manifest_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            key_path = Path(directory) / "key"
            key_path.write_text(KEY.decode("utf-8"), encoding="utf-8")
            warrant_path = Path(directory) / "warrant.json"
            state_path = Path(directory) / "state.json"
            manifest_path = Path(directory) / "manifest.json"

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = warrant_main(
                    [
                        "issue",
                        "--run-id",
                        "run-cli",
                        "--principal",
                        "agent",
                        "--ttl",
                        "300",
                        "--max-actions",
                        "2",
                        "--key-file",
                        str(key_path),
                        "--out",
                        str(warrant_path),
                    ]
                )
            self.assertEqual(code, 0, output.getvalue())
            self.assertTrue(warrant_path.is_file())

            with contextlib.redirect_stdout(io.StringIO()):
                code = warrant_main(
                    ["verify", str(warrant_path), "--key-file", str(key_path)]
                )
            self.assertEqual(code, 0)

            state = {
                "run_id": "run-cli",
                "status": "active",
                "created_at": 1.0,
                "expires_at": None,
                "version": 0,
                "contract": {"policy_fingerprint": "b" * 64},
                "events": [],
            }
            state_path.write_text(json.dumps(state), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                code = manifest_main(
                    [
                        "create",
                        "--state",
                        str(state_path),
                        "--key-file",
                        str(key_path),
                        "--out",
                        str(manifest_path),
                    ]
                )
            self.assertEqual(code, 0)
            with contextlib.redirect_stdout(io.StringIO()):
                code = manifest_main(
                    ["verify", str(manifest_path), "--key-file", str(key_path)]
                )
            self.assertEqual(code, 0)


class TestIncrementalTrajectory(unittest.TestCase):
    def test_incremental_reuses_prior_evaluations_only_for_matching_prefix(self):
        actions = ["git status", "mkdir /tmp/acb-demo"]
        first = evaluate_trajectory_incremental(actions, _evaluator)
        self.assertEqual(first["incremental"]["reused_evaluations"], 0)

        second = evaluate_trajectory_incremental(
            actions + ["git diff"], _evaluator, previous=first
        )
        self.assertEqual(second["incremental"]["reused_evaluations"], 2)
        self.assertEqual(second["actions"], evaluate_trajectory(actions + ["git diff"], _evaluator)["actions"])

        changed = evaluate_trajectory_incremental(
            ["rm -rf /"] + actions[1:], _evaluator, previous=first
        )
        self.assertEqual(changed["incremental"]["reused_evaluations"], 0)


class TestRuntimeStateMachineFixes(unittest.TestCase):
    def test_incremental_trajectory_reduces_evaluator_calls(self):
        calls = {"count": 0}

        def counting_evaluator(command):
            calls["count"] += 1
            return {"verdict": "allow", "decision": "ALLOW", "risk_score": 0}

        actions = ["git status"]
        previous = None
        for index in range(50):
            previous = evaluate_trajectory_incremental(
                actions, counting_evaluator, previous=previous
            )
            actions.append("git status")
        self.assertEqual(calls["count"], 50)

    def test_f1_cancelled_and_expired_runs_are_terminal(self):
        async def scenario():
            now = 1000.0
            gate = RuntimeGate(evaluator=_evaluator, clock=lambda: now)
            cancelled = await gate.create_run(run_id="run-cancel-terminal")
            await gate.cancel_run(cancelled.run_id, "done")
            with self.assertRaisesRegex(ValueError, "cancelled"):
                await gate.suspend_run(cancelled.run_id, "should fail")
            with self.assertRaisesRegex(ValueError, "cancelled"):
                await gate.resume_run(cancelled.run_id, "should fail")
            expired = await gate.create_run({"ttl_seconds": 1}, run_id="run-expire-terminal")
            now = 1002.0
            decision = await gate.propose_action(
                expired.run_id, {"command": "mkdir /tmp/acb-demo"}
            )
            self.assertEqual(decision.run_status, "expired")
            with self.assertRaisesRegex(ValueError, "expired"):
                await gate.suspend_run(expired.run_id, "should fail")
            with self.assertRaisesRegex(ValueError, "expired"):
                await gate.resume_run(expired.run_id, "should fail")

        _run(scenario())

    def test_f2_unknown_reconciliation_does_not_clear_uncertainty(self):
        async def scenario():
            gate = RuntimeGate(evaluator=_evaluator)
            run = await gate.create_run(
                {"reconciler_tokens": {"operator": "secret"}},
                run_id="run-unknown-reconcile",
            )
            decision = await gate.propose_action(run.run_id, {"command": "mkdir /tmp/acb-demo"})
            started = await gate._mark_execution_started(run.run_id, decision.authorization_id)
            await gate.record_outcome(
                run.run_id,
                authorization_id=decision.authorization_id,
                outcome="unknown_execution_status",
            )
            await gate.reconcile_execution(
                run.run_id,
                authorization_id=decision.authorization_id,
                action_fingerprint=started.action_fingerprint,
                outcome="unknown_execution_status",
                reconciler="operator",
                reconciler_token="secret",
                evidence={"note": "still unknown"},
            )
            blocked = await gate.propose_action(run.run_id, {"command": "mkdir /tmp/acb-demo"})
            self.assertFalse(blocked.authorized)
            self.assertEqual(blocked.reason_code, "EXECUTION_OUTCOME_UNKNOWN")

            await gate.reconcile_execution(
                run.run_id,
                authorization_id=decision.authorization_id,
                action_fingerprint=started.action_fingerprint,
                outcome="executed",
                reconciler="operator",
                reconciler_token="secret",
                evidence={"external_status": "completed"},
            )
            allowed = await gate.propose_action(run.run_id, {"command": "mkdir /tmp/acb-demo"})
            self.assertTrue(allowed.authorized, allowed.reason)

        _run(scenario())

    def test_f3_structured_blockers_survive_repeated_denials(self):
        async def scenario():
            gate = RuntimeGate(evaluator=_evaluator)
            run = await gate.create_run(
                {"reconciler_tokens": {"operator": "secret"}},
                run_id="run-blockers",
            )
            decision = await gate.propose_action(run.run_id, {"command": "mkdir /tmp/acb-demo"})
            started = await gate._mark_execution_started(run.run_id, decision.authorization_id)
            first = await gate.propose_action(run.run_id, {"command": "mkdir /tmp/acb-demo"})
            second = await gate.propose_action(run.run_id, {"command": "mkdir /tmp/acb-demo"})
            self.assertEqual(first.blockers, ("EXECUTION_UNRESOLVED",))
            self.assertEqual(second.blockers, ("EXECUTION_UNRESOLVED",))

            await gate.reconcile_execution(
                run.run_id,
                authorization_id=decision.authorization_id,
                action_fingerprint=started.action_fingerprint,
                outcome="skipped",
                reconciler="operator",
                reconciler_token="secret",
            )
            state = await gate.read_run(run.run_id)
            self.assertEqual(state.status, "active")
            self.assertEqual(state.blockers, ())
            allowed = await gate.propose_action(run.run_id, {"command": "mkdir /tmp/acb-demo"})
            self.assertTrue(allowed.authorized, allowed.reason)

        _run(scenario())

    def test_f6_consumed_approval_cannot_be_revoked_in_either_store(self):
        async def scenario(store):
            gate = RuntimeGate(store=store, evaluator=_evaluator)
            run = await gate.create_run(
                {"approval_required_action_types": ["command"]},
                run_id=f"run-approval-{type(store).__name__}",
            )
            decision = await gate.propose_action(run.run_id, {"command": "mkdir /tmp/acb-demo"})
            approval = await gate.grant_approval(
                run.run_id,
                {"command": "mkdir /tmp/acb-demo"},
                approver="owner",
                reason="approved",
            )
            await gate.execute_approved(
                run.run_id,
                {"command": "mkdir /tmp/acb-demo"},
                approval_id=approval.approval_id,
                executor=lambda action: "done",
            )
            with self.assertRaisesRegex(ValueError, "consumed"):
                await gate.revoke_approval(run.run_id, approval.approval_id, "too late")

        _run(scenario(InMemoryRunStore()))
        with tempfile.TemporaryDirectory() as directory:
            _run(scenario(SQLiteRunStore(str(Path(directory) / "runtime.sqlite3"))))

    def test_f5_state_manager_counter_updates_are_atomic(self):
        async def scenario():
            manager = StateManager(InMemoryStore())
            sequence = [{"tool": "shell", "command": "git status"}]
            await asyncio.gather(
                *(manager.record_sequence("loop", sequence) for _ in range(20))
            )
            state = await manager.read_state("loop")
            return state

        state = _run(scenario())
        self.assertEqual(state.repeated_sequence_count, 20)
        self.assertEqual(state.version, 20)

    def test_f4_sequence_circuit_latches_until_explicit_reset(self):
        async def scenario():
            manager = StateManager()
            guard = SequenceBreakerGuard(manager, max_repeats=2)
            repeated = AgentContext(
                "req-1", "agent", "shell", {"command": "git status"}, circuit_id="loop"
            )
            different = AgentContext(
                "req-2", "agent", "shell", {"command": "git diff"}, circuit_id="loop"
            )
            first = await guard.evaluate(repeated)
            second = await guard.evaluate(repeated)
            third = await guard.evaluate(different)
            await manager.reset_circuit("loop", "operator reset")
            fourth = await guard.evaluate(different)
            return first, second, third, fourth

        first, second, third, fourth = _run(scenario())
        self.assertEqual(first.verdict, "allow")
        self.assertEqual(second.verdict, "deny")
        self.assertEqual(third.verdict, "deny")
        self.assertIn("explicit reset", third.reason)
        self.assertEqual(fourth.verdict, "allow")
