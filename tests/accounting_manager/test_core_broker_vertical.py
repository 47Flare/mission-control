"""Synthetic vertical against the real Core broker and Accounting handler.

This verifies the Core v1 handler context contract, Core's durable action
ledger, and reconciliation through an atomic Accounting command receipt.
Accounting's ledger remains a separate domain store; it does not share a
distributed transaction with Core.
"""
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from types import SimpleNamespace
import hashlib
import tempfile
import unittest
from unittest.mock import patch

from accounting_manager import AccountingService, AccountingStore, FinancialScope, LedgerScope, Money
from accounting_manager.plugin import AccountingManagerPlugin, _ASSISTANT_ACTIONS
from core.assistant_action_store import SQLiteActionStateStore
from core.assistant_actions import (ActionDenied, ActionUnavailable, AssistantActionBroker,
                                    AssistantActionError, parse_assistant_action)
from core.contracts import AuthorizationDecision, ClientContext, Identity
from core.authorization_coordinator import CoreAuthorizationCoordinator


ACCOUNT = "acct-synthetic-a"
RESOURCE = "res_synthetic-ledger-a"
SERVICE_KEY = "accounting-manager.platform-billing"
SERVICE_ID = "svc-synthetic-platform-billing-a"
ACTOR = "synthetic-superadmin"
ACTION_ID = "accounting-manager.receivables.create"


class _ActionAudit:
    def __init__(self):
        self.events = []
        self.fail_executed_once = False

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))
        if event == "assistant_action_executed" and self.fail_executed_once:
            self.fail_executed_once = False
            raise OSError("synthetic audit response loss")


class _ResourcePort:
    def __init__(self, *, live):
        self.live = live
        self.calls = []

    def resolve_service_id(self, service_key, *, permission, context):
        self.calls.append(("service", service_key, permission, context.access_account_id))
        if (self.live and service_key == SERVICE_KEY and context.access_account_id == ACCOUNT
                and permission == "accounting:manage"):
            return SERVICE_ID
        return None

    def get(self, resource_id, *, permission, context):
        self.calls.append(("get", resource_id, permission, context.access_account_id))
        if not (self.live and resource_id == RESOURCE
                and context.access_account_id == ACCOUNT
                and permission == "accounting:manage"):
            return None
        return SimpleNamespace(id=RESOURCE, type="financial-ledger", account_id=ACCOUNT,
            provider_id="accounting-manager", service_id=SERVICE_ID,
            status="active", revision=7, metadata={"ledger_scope": "platform_customer"})


class _Lease:
    def __init__(self):
        self.active = True


class CoreBrokerAccountingVerticalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.scope = FinancialScope(ACCOUNT, LedgerScope.PLATFORM_CUSTOMER)
        self.accounting_store = AccountingStore.for_testing(root / "accounting.sqlite3")
        self.accounting_store.migrate()
        self.accounting = AccountingService(self.accounting_store)
        pending = self.accounting_store.begin_ledger_provision(
            self.scope, service_key=SERVICE_KEY, service_id=SERVICE_ID,
            actor_ref="synthetic-provisioner", idempotency_key="synthetic-ledger-setup-01")
        self.accounting_store.mark_registry_provision_attempt(self.scope, pending["operation_id"])
        self.accounting_store.complete_ledger_provision(self.scope,
            operation_id=pending["operation_id"], resource_id=RESOURCE,
            actor_ref="synthetic-provisioner")
        self.customer_id = self.accounting.add_party(self.scope, kind="customer",
            name="Synthetic customer", actor_ref="synthetic-provisioner",
            party_id="party-synthetic-customer")

        self.superadmin = Identity(ACTOR, None, "superadmin", True)
        self.client = ClientContext(ACCOUNT, ACCOUNT, False)
        self.current_authorized = True
        self.resources_live = True
        self.resources = _ResourcePort(live=True)
        self.action_audit = _ActionAudit()
        self.plugin_audit_events = []
        self.plugin = AccountingManagerPlugin()
        self.plugin._database = self.accounting
        self.plugin._context = SimpleNamespace(services=SimpleNamespace(
            identity=SimpleNamespace(current_identity=lambda: self.superadmin),
            resources=self.resources,
            plugin_ports={"core.service_entitlements": SimpleNamespace(
                limits_for_service=lambda *args, **kwargs: {})},
            audit=SimpleNamespace(emit=lambda *args, **kwargs:
                self.plugin_audit_events.append((args, kwargs)))))

        action_decl = next(item for item in _ASSISTANT_ACTIONS
                           if item["id"] == "receivables.create")
        action_decl = {**action_decl, "result_schema": {
            "type": "object", "properties": {"entry_id": {
                "type": "string", "minLength": 1, "maxLength": 128}},
            "required": ["entry_id"], "additionalProperties": False}}
        self.action = parse_assistant_action(action_decl,
            plugin_id="accounting-manager",
            plugin_permissions=("accounting:read", "accounting:manage",
                                "accounting:payments_manage"),
            plugin_resource_types=("financial-ledger",))
        self.identity_port = SimpleNamespace(current_identity=lambda: self.superadmin,
            client_context=lambda: None)
        self.receipt_store = SQLiteActionStateStore(root / "core-actions.sqlite3",
            key=b"synthetic-core-action-store-key-0001")
        self.receipt_store.initialize_schema()
        self.authorization_coordinator = CoreAuthorizationCoordinator(
            root / "authorization-coordinator.sqlite3")
        real_handler = self.plugin._assistant_action_handler("receivables.create")
        self.handler_calls = 0

        def tracked_handler(*, assistant_action_context=None, **kwargs):
            self.handler_calls += 1
            return real_handler(assistant_action_context=assistant_action_context,
                                **kwargs)

        @contextmanager
        def action_scope(_action, _principal, _client):
            lease = _Lease()
            try:
                yield lease
            finally:
                lease.active = False

        self.broker = AssistantActionBroker(
            actions={self.action.id: self.action},
            handlers={self.action.id: tracked_handler},
            receipt_resolvers={self.action.id: self.plugin._assistant_receipt_resolver},
            plugin_states={"accounting-manager": "enabled"},
            identity=self.identity_port.current_identity,
            client_context=self.identity_port.client_context,
            authorization=SimpleNamespace(authorize=lambda request:
                AuthorizationDecision(self.current_authorized, "synthetic policy")),
            audit=self.action_audit,
            confirmation_store=self.receipt_store,
            resource_check=lambda action, resource_type, resource_id, client:
                self.resources_live and resource_type == "financial-ledger"
                and resource_id == RESOURCE and client == self.client,
            availability_check=lambda action, client: self.resources_live and client == self.client,
            audit_reference=lambda value: hashlib.sha256(value.encode()).hexdigest(),
            oauth_context=lambda: {"client_id": "synthetic-client",
                "scopes": ["mcp:read", "mcp:write"], "session_version": 4,
                "account_ids": [ACCOUNT], "family_id": "synthetic-family"},
            oauth_family_is_active=lambda family, client_id:
                family == "synthetic-family" and client_id == "synthetic-client",
            oauth_account_context=lambda principal, account_id:
                self.client if account_id == ACCOUNT else None,
            oauth_active_account=lambda principal: ACCOUNT,
            superadmin_action_preflight=lambda *args: self.current_authorized,
            superadmin_action_authorizer=lambda *args: self.current_authorized,
            confirmation_policy=lambda action: None,
            resource_revision=lambda action, resource_id, client: "registry-revision-7"
                if self.resources_live and resource_id == RESOURCE and client == self.client
                else None,
            handler_context_scope=action_scope,
            authorization_coordinator=self.authorization_coordinator,
            require_durable_ledger=True)

    def tearDown(self):
        self.temp.cleanup()

    def _params(self):
        return {"customer_id": self.customer_id, "amount_minor": 12345,
            "currency": "EUR", "due_date": "2027-01-15",
            "description": "Synthetic broker vertical"}

    def _confirm(self, key):
        ticket = self.broker.request_confirmation(ACTION_ID, self._params(),
            resource_id=RESOURCE, idempotency_key=key)
        self.assertTrue(ticket.operation_id)
        self.assertTrue(self.receipt_store.approve_pending(ticket.operation_id,
            approver_actor_id=ACTOR, approver_session_version=4))
        return ticket

    def test_real_broker_injects_context_completes_and_replays_once(self):
        key = "synthetic-accounting-write-0001"
        ticket = self._confirm(key)
        first = self.broker.execute_approved(ticket.operation_id)
        self.assertTrue(first["entry_id"])
        self.assertEqual(self.accounting_store.counts(self.scope)["entries"], 1)
        receipt = self._binding_receipt(key)
        self.assertEqual(receipt.state, "completed")
        replay = self.broker.invoke(ACTION_ID, self._params(), resource_id=RESOURCE,
            idempotency_key=key)
        self.assertEqual(replay["status"], "completed")
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["result_digest"], receipt.result_digest)
        self.assertEqual(self.accounting_store.counts(self.scope)["entries"], 1)
        self.assertIn(self.action.id, self.broker.receipt_resolvers)

    def test_revocation_after_confirmation_denies_before_accounting_effect(self):
        ticket = self._confirm("synthetic-accounting-revoke-0001")
        self.current_authorized = False
        with self.assertRaises((ActionDenied, ActionUnavailable, AssistantActionError)):
            self.broker.execute_approved(ticket.operation_id)
        self.assertEqual(self.accounting_store.counts(self.scope)["entries"], 0)
        receipt = self._binding_receipt("synthetic-accounting-revoke-0001")
        self.assertNotEqual(receipt.state, "completed")

    def test_lost_core_audit_marks_uncertain_and_retry_never_redispatches(self):
        key = "synthetic-accounting-uncertain-0001"
        ticket = self._confirm(key)
        self.action_audit.fail_executed_once = True
        with self.assertRaisesRegex(ActionUnavailable, "outcome could not be durably audited"):
            self.broker.execute_approved(ticket.operation_id)
        self.assertEqual(self.accounting_store.counts(self.scope)["entries"], 1)
        self.assertEqual(self._binding_receipt(key).state, "uncertain")
        receipt_calls = 0
        original_resolver = self.accounting.assistant_action_receipt

        def count_receipt(**kwargs):
            nonlocal receipt_calls
            receipt_calls += 1
            return original_resolver(**kwargs)

        with patch.object(self.accounting, "assistant_action_receipt",
                          side_effect=count_receipt):
            replay = self.broker.invoke(ACTION_ID, self._params(), resource_id=RESOURCE,
                idempotency_key=key)
        self.assertEqual(replay, {"entry_id": self.accounting.list_entries(self.scope)[0]["entry_id"]})
        self.assertEqual(receipt_calls, 1)
        self.assertEqual(self.handler_calls, 1)
        self.assertEqual(self.accounting_store.counts(self.scope)["entries"], 1)
        self.assertEqual(self._binding_receipt(key).state, "completed")

    def _binding_receipt(self, key):
        principal = self.broker._principal()
        client = self.broker._context_for_action(self.action, principal)
        binding = self.broker._binding(self.action, principal, self._params(), RESOURCE,
                                       key, client)
        return self.receipt_store.receipt(binding)


if __name__ == "__main__":
    unittest.main()
