from __future__ import annotations

import time
import concurrent.futures
from contextlib import contextmanager
import threading
import unittest
from contextvars import copy_context
from dataclasses import replace
from unittest.mock import patch

from core.assistant_action_runtime import AssistantActionRuntime
from core.assistant_actions import (ActionDenied, ActionUnavailable, AssistantActionError, AssistantActionBroker,
                                    ConfirmationTicket, parse_assistant_action)
from core.assistant_action_store import (ActionClaim, ActionOutcomeUncertain,
                                         ActionReceipt)
from core.contracts import AuthorizationDecision, ClientContext, Identity
from core.service_entitlements import (AccountServiceEntitlements,
                                       ServiceEntitlementsDenied)


class Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))


class Authorization:
    def __init__(self, allowed=True):
        self.allowed = allowed

    def authorize(self, _request):
        return AuthorizationDecision(self.allowed)


class Confirmation:
    def issue(self, _binding, *, ttl_seconds, payload=None):
        return ConfirmationTicket(None, time.time() + ttl_seconds, "a" * 32)


def action(*, effect="read", confirmation=False):
    return parse_assistant_action({
        "id": "fixture.lookup", "name": {"pt": "Consultar", "en": "Lookup"},
        "description": {"pt": "Consulta fixture", "en": "Looks up fixture"},
        "result": {"pt": "Resultado", "en": "Result"}, "version": "1.0.0",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "minLength": 1, "maxLength": 80}},
            "required": ["query"], "additionalProperties": False},
        "capability": "fixture:view", "scope": "account", "resource_type": None,
        "risk": "low", "effect": effect, "confirmation_required": confirmation,
    }, plugin_id="fixture", plugin_permissions=("fixture:view",))


class AssistantActionRuntimeTests(unittest.TestCase):
    def make_broker(self, *, effect="read", confirmation=False, allowed=True):
        selected = action(effect=effect, confirmation=confirmation)
        audit = Audit()
        broker = AssistantActionBroker(
            actions={selected.id: selected},
            handlers={selected.id: lambda **_kwargs: {"matches": ["synthetic"]}},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", "synthetic-account", "client"),
            client_context=lambda: ClientContext("synthetic-account", "synthetic-account"),
            authorization=Authorization(allowed), audit=audit,
            confirmation_store=Confirmation() if confirmation else None,
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "synthetic-ref-" + value,
        )
        return broker, audit

    def test_catalog_and_read_execution_use_normalized_correlated_results(self):
        broker, audit = self.make_broker()
        runtime = AssistantActionRuntime(broker)
        catalog = runtime.list_actions()
        result = runtime.call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_request_key_00001",
        })
        self.assertEqual(catalog["status"], "ok")
        self.assertEqual([item["id"] for item in catalog["actions"]],
                         ["fixture.fixture.lookup"])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["result"], {"matches": ["synthetic"]})
        self.assertRegex(catalog["correlation_id"], r"^[0-9a-f]{32}$")
        self.assertRegex(result["correlation_id"], r"^[0-9a-f]{32}$")
        execution = [fields for event, fields in audit.events
                     if event == "assistant_action_executed"]
        self.assertEqual(len(execution), 1)
        self.assertEqual(execution[0]["correlation_id"], result["correlation_id"])

    def test_handler_action_context_is_exact_and_expires_after_return(self):
        selected = action()
        audit = Audit()
        captured = []
        copied = []

        class HostLease:
            active = True

        @contextmanager
        def handler_scope(_action, _principal, _client):
            lease = HostLease()
            try:
                yield lease
            finally:
                lease.active = False

        def handler(*, assistant_action_context, **_kwargs):
            captured.append(assistant_action_context)
            copied.append(copy_context())
            self.assertEqual(assistant_action_context.action_id, selected.id)
            self.assertEqual(assistant_action_context.action_version, "1.0.0")
            self.assertEqual(assistant_action_context.capability, "fixture:view")
            self.assertTrue(assistant_action_context.require_current())
            return {"matches": ["synthetic"]}

        broker = AssistantActionBroker(
            actions={selected.id: selected}, handlers={selected.id: handler},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", "synthetic-account", "client"),
            client_context=lambda: ClientContext("synthetic-account", "synthetic-account"),
            authorization=Authorization(True), audit=audit,
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "synthetic-ref-" + value,
            handler_context_scope=handler_scope)
        result = broker.invoke(selected.id, {"query": "synthetic"},
            idempotency_key="action_context_request_01")

        self.assertEqual(result, {"matches": ["synthetic"]})
        with self.assertRaises(ActionDenied):
            captured[0].require_current()
        with self.assertRaises(ActionDenied):
            _ = captured[0].action_id
        with self.assertRaises(ActionDenied):
            copied[0].run(captured[0].require_current)

    def test_handler_action_context_expires_after_handler_exception(self):
        selected = action()
        captured = []

        class HostLease:
            active = True

        @contextmanager
        def handler_scope(_action, _principal, _client):
            lease = HostLease()
            try:
                yield lease
            finally:
                lease.active = False

        def handler(*, assistant_action_context, **_kwargs):
            captured.append(assistant_action_context)
            self.assertTrue(assistant_action_context.require_current())
            raise RuntimeError("synthetic handler failure")

        broker = AssistantActionBroker(
            actions={selected.id: selected}, handlers={selected.id: handler},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", "synthetic-account", "client"),
            client_context=lambda: ClientContext("synthetic-account", "synthetic-account"),
            authorization=Authorization(True), audit=Audit(),
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "synthetic-ref-" + value,
            handler_context_scope=handler_scope)
        with self.assertRaises(RuntimeError):
            broker.invoke(selected.id, {"query": "synthetic"},
                idempotency_key="action_context_request_02")
        with self.assertRaises(ActionDenied):
            captured[0].require_current()

    def test_handler_action_context_rechecks_live_core_authorization(self):
        selected = action()
        authorization = Authorization(True)
        observed = []

        class HostLease:
            active = True

        @contextmanager
        def handler_scope(_action, _principal, _client):
            lease = HostLease()
            try:
                yield lease
            finally:
                lease.active = False

        def handler(*, assistant_action_context, **_kwargs):
            self.assertTrue(assistant_action_context.require_current())
            authorization.allowed = False
            with self.assertRaises(ActionDenied):
                assistant_action_context.require_current()
            observed.append("revocation observed")
            return {"matches": ["synthetic"]}

        broker = AssistantActionBroker(
            actions={selected.id: selected}, handlers={selected.id: handler},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", "synthetic-account", "client"),
            client_context=lambda: ClientContext("synthetic-account", "synthetic-account"),
            authorization=authorization, audit=Audit(),
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "synthetic-ref-" + value,
            handler_context_scope=handler_scope)
        result = broker.invoke(selected.id, {"query": "synthetic"},
            idempotency_key="action_context_request_03")
        self.assertEqual(result, {"matches": ["synthetic"]})
        self.assertEqual(observed, ["revocation observed"])

    def test_handler_action_context_fails_closed_without_host_scope(self):
        selected = action()
        calls = []

        def handler(*, assistant_action_context, **_kwargs):
            calls.append(assistant_action_context)
            return {"matches": ["synthetic"]}

        broker = AssistantActionBroker(
            actions={selected.id: selected}, handlers={selected.id: handler},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", "synthetic-account", "client"),
            client_context=lambda: ClientContext("synthetic-account", "synthetic-account"),
            authorization=Authorization(True), audit=Audit(),
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "synthetic-ref-" + value)

        with self.assertRaises(ActionUnavailable):
            broker.invoke(selected.id, {"query": "synthetic"},
                idempotency_key="action_context_missing_scope_01")
        self.assertEqual(calls, [])

    def test_privileged_edge_action_requires_exact_host_class_and_factory(self):
        def edge_action(risk="critical", confirmation=True):
            return parse_assistant_action({
                "id": "domain.associate_account",
                "name": {"pt": "Associar", "en": "Associate"},
                "description": {"pt": "Associa domínio", "en": "Associate domain"},
                "result": {"pt": "Estado", "en": "Status"}, "version": "1.0.0",
                "parameters": {"type": "object", "properties": {
                    "domain_ref": {"type": "string", "format": "resource_ref",
                        "resource_type": "domain", "minLength": 1, "maxLength": 64}},
                    "required": ["domain_ref"], "additionalProperties": False},
                "result_schema": {"type": "object", "properties": {
                    "status": {"type": "string", "enum": ["associated"],
                        "minLength": 1, "maxLength": 32}},
                    "required": ["status"], "additionalProperties": False},
                "capability": "fixture:admin", "scope": "resource",
                "resource_type": "domain", "service": "fixture.domains",
                "risk": risk, "effect": "write", "operation": "admin",
                "oauth_scope": "mcp:admin", "confirmation_required": confirmation,
            }, plugin_id="fixture", plugin_permissions=("fixture:admin",),
                plugin_resource_types=("domain",))

        def make(selected, confirmation_policy):
            return AssistantActionBroker(
                actions={selected.id: selected},
                handlers={selected.id: lambda **_kwargs: {"status": "associated"}},
                plugin_states={"fixture": "enabled"},
                identity=lambda: Identity("synthetic-admin", None, "superadmin", True),
                client_context=lambda: ClientContext("synthetic-account",
                                                     "synthetic-account", True),
                authorization=Authorization(True), audit=Audit(),
                availability_check=lambda _action, _context: True,
                confirmation_policy=confirmation_policy,
                audit_reference=lambda value: "synthetic-ref-" + value,
            )

        approved = edge_action()
        without_policy = make(approved, lambda _action: None)
        self.assertEqual(AssistantActionRuntime(without_policy).list_actions()["actions"], [])
        with self.assertRaises(ActionUnavailable):
            without_policy.invoke(approved.id, {"domain_ref": "domain-a"}, resource_id="domain-a",
                idempotency_key="edge_policy_request_0001")

        underdeclared = edge_action(risk="low")
        downgraded = make(underdeclared, lambda _action: ("invalid", "invalid"))
        self.assertEqual(AssistantActionRuntime(downgraded).list_actions()["actions"], [])
        with self.assertRaises(ActionUnavailable):
            downgraded.invoke(underdeclared.id, {"domain_ref": "domain-a"}, resource_id="domain-a",
                idempotency_key="edge_policy_request_0002")
        with self.assertRaises(ValueError):
            edge_action(confirmation=False)

    def test_privileged_edge_catalog_requires_read_and_admin_scopes(self):
        selected = parse_assistant_action({
            "id": "domain.associate_account",
            "name": {"pt": "Associar", "en": "Associate"},
            "description": {"pt": "Associa domínio", "en": "Associate domain"},
            "result": {"pt": "Estado", "en": "Status"}, "version": "1.0.0",
            "parameters": {"type": "object", "properties": {
                "domain_ref": {"type": "string", "format": "resource_ref",
                    "resource_type": "domain", "minLength": 1, "maxLength": 64}},
                "required": ["domain_ref"], "additionalProperties": False},
            "result_schema": {"type": "object", "properties": {
                "status": {"type": "string", "enum": ["associated"],
                    "minLength": 1, "maxLength": 32}},
                "required": ["status"], "additionalProperties": False},
            "capability": "fixture:admin", "scope": "resource",
            "resource_type": "domain", "service": "fixture.domains",
            "risk": "critical", "effect": "write", "operation": "admin",
            "oauth_scope": "mcp:admin", "confirmation_required": True,
        }, plugin_id="fixture", plugin_permissions=("fixture:admin",),
            plugin_resource_types=("domain",))

        calls = []

        def broker_for(scopes):
            return AssistantActionBroker(
                actions={selected.id: selected},
                handlers={selected.id: lambda **_kwargs: calls.append("called") or {
                    "status": "associated"}},
                plugin_states={"fixture": "enabled"},
                identity=lambda: Identity("synthetic-admin", None, "superadmin", True),
                client_context=lambda: None,
                authorization=Authorization(True), audit=Audit(),
                availability_check=lambda _action, _context: True,
                oauth_context=lambda: {
                    "client_id": "synthetic-client", "scopes": list(scopes),
                    "session_version": 3, "account_ids": ["synthetic-account"],
                    "family_id": "synthetic-family"},
                oauth_family_is_active=lambda _family, _client: True,
                oauth_active_account=lambda _principal: "synthetic-account",
                oauth_account_context=lambda _principal, account: ClientContext(
                    account, account, True),
                superadmin_action_preflight=lambda *_values: True,
                confirmation_policy=lambda _action: ("privileged", "policy-v1"),
                host_command_factories={selected.id: lambda **_kwargs: None},
                host_receipt_resolvers={selected.id: lambda **_kwargs: None},
            )

        read_only = broker_for(("mcp:read",))
        self.assertEqual(AssistantActionRuntime(read_only).list_actions()["actions"], [])
        with self.assertRaises(ActionDenied):
            read_only.invoke(selected.id, {"domain_ref": "domain-a"},
                resource_id="domain-a", idempotency_key="edge_scope_read_only_01")
        for unrelated_scope in ("mcp:write", "mcp:delete", "mcp:execute"):
            broker = broker_for(("mcp:read", unrelated_scope))
            self.assertEqual(AssistantActionRuntime(broker).list_actions()["actions"], [])
            with self.assertRaises(ActionDenied):
                broker.invoke(selected.id, {"domain_ref": "domain-a"},
                    resource_id="domain-a",
                    idempotency_key="edge_scope_unrelated_" + unrelated_scope.rsplit(":", 1)[-1])
        visible = AssistantActionRuntime(
            broker_for(("mcp:read", "mcp:admin"))).list_actions()["actions"]
        self.assertEqual([item["id"] for item in visible], [selected.id])
        self.assertEqual(calls, [])

    def test_explicit_foreign_resource_is_denied_under_selected_account(self):
        selected = parse_assistant_action({
            "id": "database.inspect",
            "name": {"pt": "Consultar base", "en": "Inspect database"},
            "description": {"pt": "Consulta metadata", "en": "Read metadata"},
            "result": {"pt": "Resultado", "en": "Result"}, "version": "1.0.0",
            "parameters": {"type": "object", "properties": {
                "database_ref": {"type": "string", "format": "resource_ref",
                    "resource_type": "database", "minLength": 1, "maxLength": 64}},
                "required": ["database_ref"], "additionalProperties": False},
            "result_schema": {"type": "object", "properties": {
                "found": {"type": "boolean"}}, "required": ["found"],
                "additionalProperties": False},
            "capability": "fixture:view", "scope": "resource",
            "resource_type": "database", "service": "fixture.sql",
            "risk": "low", "effect": "read", "operation": "read",
            "oauth_scope": "mcp:read", "confirmation_required": False,
        }, plugin_id="fixture", plugin_permissions=("fixture:view",),
            plugin_resource_types=("database",))
        calls = []
        broker = AssistantActionBroker(
            actions={selected.id: selected},
            handlers={selected.id: lambda **_kwargs: calls.append("called") or {"found": True}},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-client", "account-a", "client"),
            client_context=lambda: ClientContext("account-a", "account-a"),
            authorization=Authorization(True), audit=Audit(),
            availability_check=lambda _action, context: (
                context is not None and context.access_account_id == "account-a"),
            audit_reference=lambda _value: "synthetic-ref",
            resource_check=lambda _action, resource_type, resource_id, context: (
                resource_type == "database" and resource_id == "db-a"
                and context is not None and context.access_account_id == "account-a"),
        )
        self.assertEqual(broker.invoke(selected.id, {"database_ref": "db-a"},
            resource_id="db-a", idempotency_key="db_a_read_request_0001"), {"found": True})
        with self.assertRaises(ActionDenied):
            broker.invoke(selected.id, {"database_ref": "db-b"}, resource_id="db-b",
                idempotency_key="db_b_cross_account_request_01")
        self.assertEqual(calls, ["called"])

    def test_superadmin_single_account_consent_needs_explicit_selected_context(self):
        selected = action()
        broker = AssistantActionBroker(
            actions={selected.id: selected},
            handlers={selected.id: lambda **_kwargs: {"matches": ["synthetic"]}},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-admin", None, "superadmin", True),
            client_context=lambda: None,
            authorization=Authorization(True), audit=Audit(),
            oauth_context=lambda: {
                "client_id": "synthetic-client", "scopes": ["mcp:read"],
                "session_version": 3, "account_ids": ["synthetic-account"],
                "family_id": "synthetic-family"},
            oauth_family_is_active=lambda _family, _client: True,
            oauth_active_account=lambda _principal: None,
            oauth_account_context=lambda _principal, account: ClientContext(account, account),
            availability_check=lambda _action, _context: True,
        )
        runtime = AssistantActionRuntime(broker)
        self.assertEqual(runtime.list_actions()["actions"], [])
        with self.assertRaises(ActionDenied):
            broker.invoke(selected.id, {"query": "synthetic"},
                idempotency_key="superadmin_missing_binding_01")

    def test_oauth_action_cannot_use_browser_entitlement_port_with_supplied_context(self):
        selected = replace(action(), service="maily.email")
        calls = []
        copied_contexts = []

        class LimitsStore:
            def service_limits_for_account(self, account_id, service_key):
                calls.append((account_id, service_key))
                return {"mailboxes": {"value": 3, "unit": "count"}}

        entitlement_port = AccountServiceEntitlements(
            LimitsStore(),
            identity=type("NoBrowserIdentity", (), {
                "current_identity": lambda _self: None})(),
            authorization=Authorization(False), client_context=lambda: None,
            account_context_resolver=lambda _account_id: None,
            service_id_resolver=lambda account_id, service_key, plugin_id:
                "svc-synthetic" if (account_id, service_key, plugin_id) == (
                    "synthetic-account", "maily.email", "fixture") else None)
        view = entitlement_port.for_plugin("fixture", ("fixture:view",))

        def handler(**kwargs):
            copied_contexts.append(copy_context())
            limits = view.limits_for_service(
                "maily.email", permission="fixture:view", context=kwargs["client"])
            return {"mailboxes": limits["mailboxes"]["value"]}

        broker = AssistantActionBroker(
            actions={selected.id: selected}, handlers={selected.id: handler},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", None, "client"),
            client_context=lambda: None, authorization=Authorization(True),
            audit=Audit(), audit_reference=lambda value: "ref-" + value,
            availability_check=lambda _action, context: bool(
                context and context.access_account_id == "synthetic-account"),
            oauth_context=lambda: {
                "client_id": "synthetic-client", "scopes": ["mcp:read"],
                "session_version": 3, "account_ids": ["synthetic-account"],
                "family_id": "synthetic-family",
            },
            oauth_family_is_active=lambda family_id, client_id: (
                family_id == "synthetic-family" and client_id == "synthetic-client"),
            oauth_active_account=lambda _principal: "synthetic-account",
            oauth_account_context=lambda _principal, account_id: ClientContext(
                account_id, account_id, True))

        result = AssistantActionRuntime(broker).call_action(selected.id, {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_entitlements_request_001",
        })
        self.assertNotEqual(result["status"], "completed")
        self.assertEqual(calls, [])
        with self.assertRaises(ServiceEntitlementsDenied):
            copied_contexts[-1].run(view.limits_for_service,
                "maily.email", permission="fixture:view",
                context=ClientContext("synthetic-account", "synthetic-account", True))
        self.assertEqual(calls, [])

        def failing_handler(**_kwargs):
            copied_contexts.append(copy_context())
            raise RuntimeError("synthetic handler failure")

        broker.handlers[selected.id] = failing_handler
        failed = AssistantActionRuntime(broker).call_action(selected.id, {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_entitlements_exception_001",
        })
        self.assertEqual(failed["status"], "failed")
        with self.assertRaises(ServiceEntitlementsDenied):
            copied_contexts[-1].run(view.limits_for_service,
                "maily.email", permission="fixture:view",
                context=ClientContext("synthetic-account", "synthetic-account", True))
        self.assertEqual(calls, [])

    def test_oauth_action_handler_deny_does_not_read_limits_after_revocation(self):
        selected = replace(action(), service="maily.email", capability="fixture:manage")
        state = {"family": True, "permissions": {"fixture:manage", "fixture:view"},
                 "service": True, "revoke": None}
        limit_reads = []

        class LimitsStore:
            def service_limits_for_account(self, account_id, service_key):
                limit_reads.append((account_id, service_key))
                return {"mailboxes": {"value": 3, "unit": "count"}}

        authorization = Authorization(True)
        entitlement_port = AccountServiceEntitlements(
            LimitsStore(), identity=type("NoBrowserIdentity", (), {
                "current_identity": lambda _self: None})(),
            authorization=Authorization(False), client_context=lambda: None,
            account_context_resolver=lambda _account_id: None,
            service_id_resolver=lambda *_args: "svc-synthetic")
        view = entitlement_port.for_plugin("fixture", ("fixture:view", "fixture:manage"))

        class DynamicAuthorization(Authorization):
            def authorize(self, request):
                return AuthorizationDecision(request.permission in state["permissions"])

        def handler(**kwargs):
            if state["revoke"] == "action_permission":
                state["permissions"].discard("fixture:manage")
            elif state["revoke"] == "entitlement_permission":
                state["permissions"].discard("fixture:view")
            elif state["revoke"] == "family":
                state["family"] = False
            elif state["revoke"] == "service":
                state["service"] = False
            limits = view.limits_for_service(
                "maily.email", permission="fixture:view", context=kwargs["client"])
            return {"mailboxes": limits["mailboxes"]["value"]}

        broker = AssistantActionBroker(
            actions={selected.id: selected}, handlers={selected.id: handler},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", None, "client"),
            client_context=lambda: None, authorization=DynamicAuthorization(True),
            audit=Audit(), audit_reference=lambda value: "ref-" + value,
            availability_check=lambda _action, _context: state["service"],
            oauth_context=lambda: {
                "client_id": "synthetic-client", "scopes": ["mcp:read"],
                "session_version": 3, "account_ids": ["synthetic-account"],
                "family_id": "synthetic-family",
            },
            oauth_family_is_active=lambda _family, _client: state["family"],
            oauth_active_account=lambda _principal: "synthetic-account",
            oauth_account_context=lambda _principal, account_id: ClientContext(
                account_id, account_id, True))

        runtime = AssistantActionRuntime(broker)
        for index, revocation in enumerate(("action_permission", "entitlement_permission",
                                            "family", "service"), start=1):
            state.update(family=True, permissions={"fixture:manage", "fixture:view"},
                         service=True, revoke=revocation)
            before = len(limit_reads)
            result = runtime.call_action(selected.id, {
                "parameters": {"query": "synthetic"},
                "idempotency_key": f"runtime_entitlements_revoke_{index:03d}",
            })
            self.assertNotEqual(result["status"], "completed")
            self.assertEqual(len(limit_reads), before)

    def test_write_action_returns_confirmation_operation_without_dispatch(self):
        broker, _audit = self.make_broker(effect="write", confirmation=True)
        called = []
        broker.handlers["fixture.fixture.lookup"] = lambda **kwargs: called.append(kwargs)
        result = AssistantActionRuntime(broker).call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_request_key_00002",
        })
        self.assertEqual(result["status"], "awaiting_confirmation")
        self.assertEqual(result["operation_id"], "a" * 32)
        self.assertEqual(called, [])

    def test_completed_confirmation_replay_returns_receipt_without_new_ticket(self):
        broker, audit = self.make_broker(effect="write", confirmation=True)

        class CompletedReceiptStore:
            def receipt(self, _binding):
                return ActionReceipt("a" * 32, "completed", "d" * 64)

            def issue(self, *_args, **_kwargs):
                raise AssertionError("completed idempotency key must not issue a ticket")

        broker.confirmation_store = CompletedReceiptStore()
        result = AssistantActionRuntime(broker).call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_request_replay_0001",
        })

        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["replayed"])
        self.assertEqual(result["result_digest"], "d" * 64)
        self.assertEqual([event for event, _fields in audit.events],
                         ["assistant_action_catalog_discovered",
                          "assistant_action_replayed"])

    def test_completion_between_receipt_lookup_and_issue_is_still_idempotent(self):
        broker, audit = self.make_broker(effect="write", confirmation=True)
        calls = []
        broker.handlers["fixture.fixture.lookup"] = lambda **kwargs: calls.append(kwargs)

        class InterleavedCompletionStore:
            def receipt(self, _binding):
                # Another request completes after this miss and before issue().
                return None

            def issue(self, *_args, **_kwargs):
                return ConfirmationTicket(None, time.time(), "a" * 32,
                                          replayed=True, result_digest="e" * 64)

        broker.confirmation_store = InterleavedCompletionStore()
        result = AssistantActionRuntime(broker).call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_interleaved_replay_01",
        })

        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["replayed"])
        self.assertEqual(result["result_digest"], "e" * 64)
        self.assertEqual(calls, [])
        self.assertEqual([event for event, _fields in audit.events],
                         ["assistant_action_catalog_discovered",
                          "assistant_action_replayed"])

    def test_completed_nonconfirmation_retry_is_marked_replayed(self):
        broker, _audit = self.make_broker()

        class CompletedClaimStore:
            def claim(self, *_args, **_kwargs):
                return ActionClaim("b" * 32, replayed=True, state="completed",
                                   result_digest="c" * 64)

        broker.confirmation_store = CompletedClaimStore()
        result = AssistantActionRuntime(broker).call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_nonconfirm_replay_1",
        })

        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["replayed"])
        self.assertEqual(result["result_digest"], "c" * 64)

    def test_denial_unknown_tool_and_bad_request_are_sanitized(self):
        denied, _audit = self.make_broker(allowed=False)
        runtime = AssistantActionRuntime(denied)
        result = runtime.call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_request_key_00003",
        })
        unknown = runtime.call_action("fixture.unlisted", {})
        invalid = runtime.call_action("fixture.fixture.lookup", {"unexpected": "value"})
        self.assertEqual(result["status"], "denied")
        self.assertEqual(result["reason_code"], "action_unavailable")
        self.assertEqual(unknown["reason_code"], "action_unavailable")
        self.assertEqual(invalid["reason_code"], "request_shape_invalid")
        self.assertNotIn("synthetic-account", repr(result | unknown | invalid))

    def test_write_only_value_is_absent_from_handler_errors_and_audit(self):
        broker, audit = self.make_broker()
        selected = broker.actions["fixture.fixture.lookup"]
        selected.parameters["properties"]["operator_note"] = {
            "type": "string", "minLength": 1, "maxLength": 80, "writeOnly": True}
        marker = "SYNTH_WRITEONLY_ERROR_4ad1"
        broker.handlers[selected.id] = lambda **_kwargs: (_ for _ in ()).throw(
            RuntimeError(marker))
        result = AssistantActionRuntime(broker).call_action(selected.id, {
            "parameters": {"query": "synthetic", "operator_note": marker},
            "idempotency_key": "runtime_writeonly_error_0001",
        })
        self.assertEqual(result["status"], "failed")
        self.assertNotIn(marker, repr(result))
        self.assertNotIn(marker, repr(audit.events))

    def test_model_cannot_select_or_override_account_context(self):
        broker, _audit = self.make_broker()
        result = AssistantActionRuntime(broker).call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_request_key_00004",
            "target_account_id": "synthetic-account-b",
        })
        self.assertEqual(result["status"], "invalid_request")
        self.assertEqual(result["reason_code"], "request_shape_invalid")
        self.assertNotIn("synthetic-account-b", repr(result))

    def test_execution_lease_transition_is_audited_once_across_retries(self):
        broker, audit = self.make_broker()

        class StaleExecution:
            transitioned = True

            def claim(self, *_args, **_kwargs):
                changed = self.transitioned
                self.transitioned = False
                raise ActionOutcomeUncertain("uncertain", transitioned=changed)

        broker.confirmation_store = StaleExecution()
        for _ in range(2):
            with self.assertRaises(AssistantActionError):
                broker.invoke("fixture.fixture.lookup", {"query": "synthetic"},
                    idempotency_key="runtime_stale_lease_key_01")
        transitions = [event for event, _fields in audit.events
                       if event == "assistant_action_outcome_uncertain"]
        self.assertEqual(len(transitions), 1)

    def test_running_handler_renews_execution_lease(self):
        broker, _audit = self.make_broker()
        started, release, renewed = threading.Event(), threading.Event(), threading.Event()

        class LeasedStore:
            def claim(self, *_args, **_kwargs):
                return ActionClaim("a" * 32)

            def renew_execution_lease(self, operation_id):
                if operation_id == "a" * 32:
                    renewed.set()
                    return True
                return False

            def digest_result(self, _result):
                return "d" * 64

            def finish(self, *_args, **_kwargs):
                return None

        def handler(**_kwargs):
            started.set()
            if not release.wait(5):
                raise TimeoutError("test did not release action handler")
            return {"matches": ["synthetic"]}

        broker.confirmation_store = LeasedStore()
        broker.handlers["fixture.fixture.lookup"] = handler
        with patch("core.assistant_action_store.EXECUTION_LEASE_SECONDS", 3):
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(broker.invoke, "fixture.fixture.lookup",
                    {"query": "synthetic"}, idempotency_key="runtime_lease_heartbeat_01")
                self.assertTrue(started.wait(1))
                self.assertTrue(renewed.wait(2))
                release.set()
                self.assertEqual(future.result(timeout=2), {"matches": ["synthetic"]})


if __name__ == "__main__":
    unittest.main()
