from __future__ import annotations

import concurrent.futures
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from core.assistant_actions import (
    ActionDenied, ActionUnavailable, AssistantActionBroker, AssistantActionError,
    ConfirmationBinding, InvalidConfirmation,
    parse_assistant_action,
)
from core.contracts import AuthorizationDecision, ClientContext, Identity
from core.assistant_action_store import (
    EXECUTION_LEASE_SECONDS, ActionAlreadyRunning, ActionLedgerError, ActionOutcomeUncertain,
    IdempotencyConflict, SQLiteActionStateStore,
)


class Clock:
    def __init__(self, value=1_800_000_000):
        self.value = value

    def __call__(self):
        return self.value


def binding(*, parameters_hash="a" * 64, key="request_key_00000001"):
    return ConfirmationBinding(
        actor_id="synthetic-actor-a", account_id="synthetic-account-a",
        action_id="test_plugin.resource.create", action_version="1.0.0",
        parameters_hash=parameters_hash, resource_id=None, idempotency_key=key,
        client_id="synthetic-oauth-client", session_version=7,
        oauth_scope_hash="b" * 64, oauth_family_id="synthetic-family")


def pending_payload(current):
    return {"action_id": current.action_id, "action_version": current.action_version,
            "parameters": {"synthetic": "disposable"},
            "idempotency_key": current.idempotency_key,
            "actor_id": current.actor_id,
            "session_version": current.session_version,
            "family_id": current.oauth_family_id}


def manifest_action():
    return {
        "id": "resource.create", "name": {"pt": "Criar recurso", "en": "Create resource"},
        "description": {"pt": "Cria recurso sintético", "en": "Creates a synthetic resource"},
        "result": {"pt": "Referência criada", "en": "Created reference"},
        "version": "1.0.0", "parameters": {
            "type": "object", "properties": {
                "label": {"type": "string", "minLength": 1, "maxLength": 80}},
            "required": ["label"], "additionalProperties": False,
        }, "capability": "fixture:create", "scope": "account",
        "resource_type": None, "risk": "medium", "effect": "write",
        "confirmation_required": True, "oauth_scope": "mcp:write",
    }


class AllowAuthorization:
    def authorize(self, _request):
        return AuthorizationDecision(True)


class ActionAudit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))


class SQLiteActionStateStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "actions.sqlite3"
        # Production initializes action tables in the already-created private DB.
        sqlite3.connect(self.path).close()
        self.clock = Clock()
        self.store = SQLiteActionStateStore(
            self.path, key=b"synthetic-action-ledger-key-32-bytes!!", clock=self.clock)
        self.store.initialize_schema()

    def tearDown(self):
        self.temp.cleanup()

    def test_oauth_account_context_is_encrypted_family_bound_and_expires(self):
        expiry = int(self.clock()) + 60
        self.assertTrue(self.store.select_oauth_account_context(
            family_id="family-a", client_id="client-a", actor_id="actor-a",
            session_version=4, account_id="synthetic-account-a", expires_at=expiry))
        self.assertEqual(self.store.selected_oauth_account_context(
            family_id="family-a", client_id="client-a", actor_id="actor-a",
            session_version=4), "synthetic-account-a")
        self.assertIsNone(self.store.selected_oauth_account_context(
            family_id="family-b", client_id="client-a", actor_id="actor-a",
            session_version=4))
        self.assertIsNone(self.store.selected_oauth_account_context(
            family_id="family-a", client_id="client-a", actor_id="actor-b",
            session_version=4))
        self.assertIsNone(self.store.selected_oauth_account_context(
            family_id="family-a", client_id="client-a", actor_id="actor-a",
            session_version=5))
        self.clock.value += 61
        self.assertIsNone(self.store.selected_oauth_account_context(
            family_id="family-a", client_id="client-a", actor_id="actor-a",
            session_version=4))

    def test_oauth_account_context_fails_closed_after_unversioned_key_change(self):
        self.assertTrue(self.store.select_oauth_account_context(
            family_id="family-a", client_id="client-a", actor_id="actor-a",
            session_version=4, account_id="synthetic-account-a",
            expires_at=int(self.clock()) + 60))
        rotated = SQLiteActionStateStore(
            self.path, key=b"different-synthetic-ledger-key-32bytes", clock=self.clock)
        self.assertIsNone(rotated.selected_oauth_account_context(
            family_id="family-a", client_id="client-a", actor_id="actor-a",
            session_version=4))

    def test_confirmation_is_bound_one_shot_and_persistent(self):
        current = binding()
        ticket = self.store.issue(current, ttl_seconds=300, payload=pending_payload(current))
        self.assertIsNotNone(ticket.operation_id)
        self.assertIsNone(ticket.token)
        reopened = SQLiteActionStateStore(
            self.path, key=b"synthetic-action-ledger-key-32-bytes!!", clock=self.clock)
        self.assertTrue(reopened.approve(ticket.operation_id, current,
            approver_actor_id=current.actor_id, approver_session_version=current.session_version))
        self.assertFalse(reopened.approve(ticket.operation_id, current,
            approver_actor_id=current.actor_id, approver_session_version=current.session_version))
        claim = reopened.claim(current, confirmation_token=None,
                               confirmation_required=True)
        self.assertEqual(claim.operation_id, ticket.operation_id)
        with self.assertRaises(ActionAlreadyRunning):
            reopened.claim(current, confirmation_token=None,
                           confirmation_required=True)
        reopened.finish(claim.operation_id, success=True, result_digest="c" * 64)
        replay = reopened.claim(current, confirmation_token=None,
                                confirmation_required=True)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.state, "completed")
        self.assertEqual(replay.result_digest, "c" * 64)

    def test_idempotency_rejects_changed_payload_and_never_reexecutes_completed(self):
        current = binding()
        first = self.store.claim(current, confirmation_token=None,
                                 confirmation_required=False)
        self.store.finish(first.operation_id, success=True, result_digest="d" * 64)
        replay = self.store.claim(current, confirmation_token=None,
                                  confirmation_required=False)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.operation_id, first.operation_id)
        with self.assertRaises(IdempotencyConflict):
            self.store.claim(binding(parameters_hash="e" * 64), confirmation_token=None,
                             confirmation_required=False)

    def test_confirmation_issue_atomically_returns_completed_receipt(self):
        current = binding()
        claim = self.store.claim(current, confirmation_token=None,
                                 confirmation_required=False)
        self.store.finish(claim.operation_id, success=True, result_digest="f" * 64)

        replay = self.store.issue(current, ttl_seconds=300, payload={})

        self.assertTrue(replay.replayed)
        self.assertEqual(replay.operation_id, claim.operation_id)
        self.assertEqual(replay.result_digest, "f" * 64)

    def test_concurrent_same_key_claim_has_exactly_one_executor(self):
        current = binding()
        barrier = threading.Barrier(8)

        def claim():
            barrier.wait()
            try:
                result = self.store.claim(current, confirmation_token=None,
                                          confirmation_required=False)
                return ("claimed", result.operation_id)
            except ActionAlreadyRunning:
                return ("running", None)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(lambda _i: claim(), range(8)))
        self.assertEqual(sum(status == "claimed" for status, _ in outcomes), 1)
        self.assertEqual(sum(status == "running" for status, _ in outcomes), 7)

    def test_crashed_execution_lease_is_quarantined_and_never_replayed(self):
        current = binding()
        claim = self.store.claim(current, confirmation_token=None,
                                 confirmation_required=False)
        self.clock.value += EXECUTION_LEASE_SECONDS + 1

        self.assertEqual(self.store.reconcile_stale_executions(), 1)
        self.assertEqual(self.store.receipt(current).state, "uncertain")
        with self.assertRaises(ActionOutcomeUncertain):
            self.store.claim(current, confirmation_token=None,
                             confirmation_required=False)
        with self.assertRaises(ActionLedgerError):
            self.store.finish(claim.operation_id, success=True, result_digest="a" * 64)
        self.assertEqual(self.store.reconcile_stale_executions(), 0)

    def test_live_long_execution_renews_lease_before_stale_reconciliation(self):
        current = binding()
        claim = self.store.claim(current, confirmation_token=None,
                                 confirmation_required=False)
        self.clock.value += EXECUTION_LEASE_SECONDS - 10
        self.assertTrue(self.store.renew_execution_lease(claim.operation_id))
        self.clock.value += EXECUTION_LEASE_SECONDS - 10

        self.assertEqual(self.store.reconcile_stale_executions(), 0)
        with self.assertRaises(ActionAlreadyRunning):
            self.store.claim(current, confirmation_token=None,
                             confirmation_required=False)
        self.assertEqual(self.store.receipt(current).state, "executing")

    def test_stale_execution_concurrent_retries_are_all_quarantined(self):
        current = binding()
        self.store.claim(current, confirmation_token=None, confirmation_required=False)
        self.clock.value += EXECUTION_LEASE_SECONDS + 1
        barrier = threading.Barrier(8)

        def claim():
            barrier.wait()
            try:
                self.store.claim(current, confirmation_token=None,
                                 confirmation_required=False)
                return "claimed"
            except ActionOutcomeUncertain:
                return "uncertain"
            except ActionAlreadyRunning:
                return "running"

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(lambda _i: claim(), range(8)))
        self.assertEqual(outcomes.count("claimed"), 0)
        self.assertEqual(outcomes.count("running"), 0)
        self.assertEqual(outcomes.count("uncertain"), 8)
        self.assertEqual(self.store.receipt(current).state, "uncertain")

    def test_confirmation_replay_race_has_one_executor(self):
        current = binding()
        ticket = self.store.issue(current, ttl_seconds=300, payload=pending_payload(current))
        self.assertTrue(self.store.approve(ticket.operation_id, current,
            approver_actor_id=current.actor_id, approver_session_version=current.session_version))
        barrier = threading.Barrier(8)

        def claim():
            barrier.wait()
            try:
                return self.store.claim(current, confirmation_token=None,
                                        confirmation_required=True).operation_id
            except ActionAlreadyRunning:
                return "running"
            except ActionLedgerError:
                return "rejected"

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(lambda _i: claim(), range(8)))
        self.assertEqual(sum(value == ticket.operation_id for value in outcomes), 1)
        self.assertEqual(sum(value in {"running", "rejected"} for value in outcomes), 7)

    def test_expired_confirmation_and_cleanup_keep_idempotency_tombstone(self):
        current = binding()
        ticket = self.store.issue(current, ttl_seconds=30, payload=pending_payload(current))
        self.clock.value += 31
        self.assertEqual(self.store.cleanup_expired_confirmations(), 1)
        receipt = self.store.receipt(current)
        self.assertEqual(receipt.operation_id, ticket.operation_id)
        self.assertEqual(receipt.state, "expired")

    def test_unknown_external_outcome_is_not_replayed(self):
        current = binding()
        claim = self.store.claim(current, confirmation_token=None,
                                 confirmation_required=False)
        self.store.finish(claim.operation_id, success=False, uncertain=True,
                          error_code="provider_timeout")
        with self.assertRaises(ActionOutcomeUncertain):
            self.store.claim(current, confirmation_token=None,
                             confirmation_required=False)

    def test_database_contains_no_raw_ticket_or_actor_account_values(self):
        current = binding()
        ticket = self.store.issue(current, ttl_seconds=300, payload=pending_payload(current))
        raw = self.path.read_bytes()
        for secretish in (current.actor_id.encode(), current.account_id.encode(),
                          current.idempotency_key.encode(), b"disposable"):
            self.assertNotIn(secretish, raw)
        self.assertIsNone(ticket.token)

    def test_pending_parameters_are_encrypted_and_visible_only_to_owner_session(self):
        current = binding()
        payload = pending_payload(current)
        ticket = self.store.issue(current, ttl_seconds=300, payload=payload)
        self.assertIsNone(self.store.pending_for_approval(ticket.operation_id,
            actor_id="another-actor", session_version=current.session_version))
        self.assertIsNone(self.store.pending_for_approval(ticket.operation_id,
            actor_id=current.actor_id, session_version=current.session_version + 1))
        visible = self.store.pending_for_approval(ticket.operation_id,
            actor_id=current.actor_id, session_version=current.session_version)
        self.assertEqual(visible["parameters"], {"synthetic": "disposable"})

    def test_broker_uses_durable_claim_oauth_scope_and_single_dispatch(self):
        action = parse_assistant_action(
            manifest_action(), plugin_id="fixture", plugin_permissions=("fixture:create",))
        calls = []
        audit = ActionAudit()
        broker = AssistantActionBroker(
            actions={action.id: action},
            handlers={action.id: lambda **kwargs: calls.append(kwargs) or {"created": True}},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", "synthetic-account", "client"),
            client_context=lambda: ClientContext("synthetic-account", "synthetic-account"),
            authorization=AllowAuthorization(), audit=audit,
            confirmation_store=self.store,
            oauth_account_context=lambda _principal, account_id: ClientContext(
                account_id, account_id),
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "ref-" + value,
            oauth_context=lambda: {
                "client_id": "synthetic-client", "scopes": ["mcp:write"],
                "session_version": 3, "account_ids": ["synthetic-account"],
                "family_id": "synthetic-family",
            }, oauth_family_is_active=lambda family, client: (
                family == "synthetic-family" and client == "synthetic-client"),
            require_durable_ledger=True)
        parameters = {"label": "disposable"}
        key = "broker_request_key_00001"
        ticket = broker.request_confirmation(action.id, parameters,
            idempotency_key=key)
        pending = self.store.pending_for_approval(ticket.operation_id,
            actor_id="synthetic-actor", session_version=3)
        self.assertEqual(pending["parameters"], parameters)

        with self.assertRaises(InvalidConfirmation):
            broker.invoke(action.id, parameters, idempotency_key=key)
        self.assertTrue(self.store.approve_pending(ticket.operation_id,
            approver_actor_id="synthetic-actor", approver_session_version=3))

        first = broker.execute_approved(ticket.operation_id)
        replay = broker.invoke(action.id, parameters, idempotency_key=key)
        self.assertEqual(first, {"created": True})
        self.assertEqual(len(calls), 1)
        self.assertEqual(replay["status"], "completed")
        self.assertEqual(replay["operation_id"], ticket.operation_id)
        self.assertEqual(audit.events[0][0], "assistant_action_confirmation_requested")
        self.assertEqual(audit.events[1][0], "assistant_action_started")
        self.assertEqual(audit.events[-1][0], "assistant_action_executed")
        self.assertNotIn("label", audit.events[0][1])

    def test_broker_denies_action_when_oauth_scope_is_missing(self):
        action = parse_assistant_action(
            manifest_action(), plugin_id="fixture", plugin_permissions=("fixture:create",))
        calls = []
        broker = AssistantActionBroker(
            actions={action.id: action},
            handlers={action.id: lambda **kwargs: calls.append(kwargs)},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", "synthetic-account", "client"),
            client_context=lambda: ClientContext("synthetic-account", "synthetic-account"),
            authorization=AllowAuthorization(), audit=ActionAudit(),
            confirmation_store=self.store,
            oauth_account_context=lambda _principal, account_id: ClientContext(
                account_id, account_id),
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "ref-" + value,
            oauth_context=lambda: {
                "client_id": "synthetic-client", "scopes": ["mcp:read"],
                "session_version": 3, "account_ids": ["synthetic-account"],
                "family_id": "synthetic-family",
            }, oauth_family_is_active=lambda family, client: (
                family == "synthetic-family" and client == "synthetic-client"),
            require_durable_ledger=True)
        with self.assertRaises(ActionDenied):
            broker.request_confirmation(action.id, {"label": "disposable"},
                idempotency_key="broker_request_key_00002")
        self.assertEqual(calls, [])

    def test_broker_uses_only_the_server_selected_consented_account(self):
        action = parse_assistant_action(
            manifest_action(), plugin_id="fixture", plugin_permissions=("fixture:create",))
        calls = []
        broker = AssistantActionBroker(
            actions={action.id: action},
            handlers={action.id: lambda **kwargs: calls.append(kwargs)},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", None, "client"),
            client_context=lambda: None,
            authorization=AllowAuthorization(), audit=ActionAudit(),
            confirmation_store=self.store,
            oauth_account_context=lambda _principal, account_id: ClientContext(
                account_id, account_id),
            oauth_active_account=lambda _principal: "synthetic-account-a",
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "ref-" + value,
            oauth_context=lambda: {
                "client_id": "synthetic-client", "scopes": ["mcp:write"],
                "session_version": 3,
                "family_id": "synthetic-family",
                "account_ids": ["synthetic-account-a"],
            }, oauth_family_is_active=lambda family, client: (
                family == "synthetic-family" and client == "synthetic-client"),
            require_durable_ledger=True)
        rows = broker.discover()
        self.assertNotIn("available_accounts", rows[0])
        ticket = broker.request_confirmation(action.id, {"label": "disposable"},
            idempotency_key="broker_request_key_00003")
        pending = self.store.pending_for_approval(
            ticket.operation_id, actor_id="synthetic-actor", session_version=3)
        self.assertEqual(pending["account_id"], "synthetic-account-a")
        with self.assertRaises(InvalidConfirmation):
            broker.invoke(action.id, {"label": "disposable"},
                idempotency_key="broker_request_key_00003")
        self.assertEqual(calls, [])

    def test_broker_rejects_known_cross_tenant_reference_in_nested_parameters(self):
        value = manifest_action()
        value["parameters"]["properties"]["related_ref"] = {
            "type": "string", "format": "resource_ref",
            "resource_type": "fixture.resource", "minLength": 1, "maxLength": 128}
        value["parameters"]["required"].append("related_ref")
        action = parse_assistant_action(
            value, plugin_id="fixture", plugin_permissions=("fixture:create",),
            plugin_resource_types=("fixture.resource",))
        calls = []
        audit = ActionAudit()
        broker = AssistantActionBroker(
            actions={action.id: action}, handlers={action.id: lambda **kw: calls.append(kw)},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", None, "superadmin"),
            client_context=lambda: None,
            authorization=AllowAuthorization(), audit=audit,
            confirmation_store=self.store,
            oauth_account_context=lambda _principal, account_id: ClientContext(
                account_id, account_id),
            resource_check=lambda _action, _type, resource_id, _client:
                resource_id == "synthetic-a-ref",
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "ref-" + value,
            oauth_context=lambda: {
                "client_id": "synthetic-client", "scopes": ["mcp:write"],
                "session_version": 3, "account_ids": ["synthetic-account-a"],
                "family_id": "synthetic-family",
            }, oauth_family_is_active=lambda family, client: (
                family == "synthetic-family" and client == "synthetic-client"),
            require_durable_ledger=True)
        with self.assertRaises(ActionDenied):
            broker.request_confirmation(action.id,
                {"label": "disposable", "related_ref": "synthetic-b-ref"},
                idempotency_key="nested_reference_request_01")
        self.assertEqual(calls, [])
        self.assertNotIn("synthetic-b-ref", repr(audit.events))

    def test_broker_fails_closed_when_oauth_family_was_revoked(self):
        action = parse_assistant_action(
            manifest_action(), plugin_id="fixture", plugin_permissions=("fixture:create",))
        calls = []
        broker = AssistantActionBroker(
            actions={action.id: action},
            handlers={action.id: lambda **kwargs: calls.append(kwargs)},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", "synthetic-account", "client"),
            client_context=lambda: ClientContext("synthetic-account", "synthetic-account"),
            authorization=AllowAuthorization(), audit=ActionAudit(),
            confirmation_store=self.store,
            oauth_account_context=lambda _principal, account_id: ClientContext(
                account_id, account_id),
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "ref-" + value,
            oauth_context=lambda: {
                "client_id": "synthetic-client", "scopes": ["mcp:write"],
                "session_version": 3, "account_ids": ["synthetic-account"],
                "family_id": "synthetic-family",
            }, oauth_family_is_active=lambda _family, _client: False,
            require_durable_ledger=True)
        with self.assertRaises(ActionDenied):
            broker.request_confirmation(action.id, {"label": "disposable"},
                idempotency_key="broker_request_key_00004")
        self.assertEqual(calls, [])

    def test_confirmed_resource_revision_change_blocks_execution(self):
        value = manifest_action()
        value.update(scope="resource", resource_type="fixture.resource")
        action = parse_assistant_action(value, plugin_id="fixture",
                                        plugin_permissions=("fixture:create",))
        calls = []
        revision = ["revision-1"]
        broker = AssistantActionBroker(
            actions={action.id: action},
            handlers={action.id: lambda **kwargs: calls.append(kwargs)},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", "synthetic-account", "client"),
            client_context=lambda: ClientContext("synthetic-account", "synthetic-account"),
            authorization=AllowAuthorization(), audit=ActionAudit(),
            confirmation_store=self.store,
            oauth_account_context=lambda _principal, account_id: ClientContext(
                account_id, account_id),
            resource_check=lambda _action, _type, _id, _client: True,
            resource_revision=lambda _action, _id, _client: revision[0],
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "ref-" + value,
            oauth_context=lambda: {
                "client_id": "synthetic-client", "scopes": ["mcp:write"],
                "session_version": 3, "account_ids": ["synthetic-account"],
                "family_id": "synthetic-family",
            }, oauth_family_is_active=lambda family, client: (
                family == "synthetic-family" and client == "synthetic-client"),
            require_durable_ledger=True)
        key = "resource_revision_request_1"
        ticket = broker.request_confirmation(action.id, {"label": "disposable"},
            resource_id="synthetic-resource", idempotency_key=key)
        self.assertTrue(self.store.approve_pending(ticket.operation_id,
            approver_actor_id="synthetic-actor", approver_session_version=3))
        revision[0] = "revision-2"
        with self.assertRaises(AssistantActionError):
            broker.invoke(action.id, {"label": "disposable"},
                resource_id="synthetic-resource", idempotency_key=key)
        self.assertEqual(calls, [])

    def test_audit_failure_invalidates_pending_confirmation(self):
        class FailingAudit:
            def emit(self, _event, _fields):
                raise RuntimeError("synthetic audit outage")

        action = parse_assistant_action(
            manifest_action(), plugin_id="fixture", plugin_permissions=("fixture:create",))
        broker = AssistantActionBroker(
            actions={action.id: action}, handlers={action.id: lambda **_kwargs: None},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", "synthetic-account", "client"),
            client_context=lambda: ClientContext("synthetic-account", "synthetic-account"),
            authorization=AllowAuthorization(), audit=FailingAudit(),
            confirmation_store=self.store,
            oauth_account_context=lambda _principal, account_id: ClientContext(
                account_id, account_id),
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "ref-" + value,
            oauth_context=lambda: {
                "client_id": "synthetic-client", "scopes": ["mcp:write"],
                "session_version": 3, "account_ids": ["synthetic-account"],
                "family_id": "synthetic-family",
            }, oauth_family_is_active=lambda family, client: (
                family == "synthetic-family" and client == "synthetic-client"),
            require_durable_ledger=True)
        with self.assertRaises(ActionUnavailable):
            broker.request_confirmation(action.id, {"label": "disposable"},
                idempotency_key="audit_failure_request_key")
        db = sqlite3.connect(self.path)
        try:
            row = db.execute("SELECT operation_id,state,payload_ciphertext FROM "
                             "assistant_action_invocations").fetchone()
        finally:
            db.close()
        self.assertEqual(row[1], "failed")
        self.assertIsNone(row[2])
        self.assertFalse(self.store.approve_pending(row[0],
            approver_actor_id="synthetic-actor", approver_session_version=3))


if __name__ == "__main__":
    unittest.main()
