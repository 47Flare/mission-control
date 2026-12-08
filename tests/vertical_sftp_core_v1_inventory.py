"""Synthetic SFTP inventory vertical against the lease-bound Core v1 broker.

Run with SFTP_CORE_CANDIDATE_ROOT pointing at a Core checkout containing the
AssistantActionContext v1 contract. This test never uses a real agent or host
policy.
"""
from __future__ import annotations

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import unittest

CORE_ROOT = Path(os.environ["SFTP_CORE_CANDIDATE_ROOT"]).resolve()
SFTP_ROOT = Path(__file__).parents[1].resolve()
sys.path.insert(0, str(CORE_ROOT))
sys.path.insert(1, str(SFTP_ROOT))
sys.path.insert(2, str(CORE_ROOT / "tests"))
sys.path.insert(3, str(SFTP_ROOT / "tests"))

from core.assistant_actions import ActionDenied, AssistantActionBroker, parse_assistant_action
from core.contracts import AuthorizationDecision, AuthorizationRequest, ClientContext, Identity
from sftp_manager.assistant_actions import register_actions
from test_sftp_assistant_actions import _Plugin


class _Authorization:
    def authorize(self, request: AuthorizationRequest):
        allowed = (request.permission == "sftp-manager:view"
            and request.identity.subject_id == "user-a"
            and request.identity.role == "client"
            and request.client is not None
            and request.client.access_account_id == "account-a"
            and request.resource_id == "res_host_a"
            and request.resource_type == "hosting")
        return AuthorizationDecision(allowed)


class _Audit:
    def emit(self, _event, _fields):
        pass


class _HostLease:
    active = True


class SftpCoreV1InventoryVertical(unittest.TestCase):
    def test_inventory_positive_cross_account_denial_and_expired_context(self):
        declaration = next(item for item in json.loads(
            (SFTP_ROOT / "sftp_manager" / "manifest.json").read_text(
                encoding="utf-8"))["assistant_actions"]
            if item["id"] == "hosting.inventory")
        action = parse_assistant_action(declaration, plugin_id="sftp-manager",
            plugin_permissions=("sftp-manager:view",),
            plugin_resource_types=("hosting", "sftp_access"))
        plugin = _Plugin()
        handlers = {}
        receipt_resolvers = {}

        def register(action_id, handler, *, receipt_resolver=None):
            self.assertNotIn(action_id, handlers)
            handlers[action_id] = handler
            if receipt_resolver is not None:
                self.assertNotIn(action_id, receipt_resolvers)
                receipt_resolvers[action_id] = receipt_resolver

        register_actions(plugin, register)
        self.assertEqual(set(handlers), {
            "hosting.inventory", "hosting.create",
            "access.replace_key", "access.revoke"})
        self.assertEqual(set(receipt_resolvers), {
            "hosting.create", "access.replace_key", "access.revoke"})
        self.assertTrue(all(callable(value) for value in receipt_resolvers.values()))
        captured_contexts = []

        def capture_context_handler(*, assistant_action_context, **values):
            captured_contexts.append(assistant_action_context)
            return handlers["hosting.inventory"](
                assistant_action_context=assistant_action_context, **values)

        leases = []

        @contextmanager
        def handler_context_scope(_action, _principal, _client):
            lease = _HostLease()
            leases.append(lease)
            try:
                yield lease
            finally:
                lease.active = False

        def resource_check(_action, resource_type, resource_id, client):
            return (resource_type == "hosting" and resource_id == "res_host_a"
                    and client.access_account_id == "account-a")

        broker = AssistantActionBroker(
            actions={action.id: action}, handlers={action.id: capture_context_handler},
            plugin_states={"sftp-manager": "enabled"},
            identity=lambda: Identity("user-a", "account-a", "client", True),
            client_context=lambda: ClientContext("account-a", "account-a"),
            authorization=_Authorization(), audit=_Audit(),
            audit_reference=lambda value: sha256(value.encode()).hexdigest()[:16],
            resource_check=resource_check,
            availability_check=lambda _action, _client: True,
            handler_context_scope=handler_context_scope)

        result = broker.invoke(action.id, {}, resource_id="res_host_a",
            idempotency_key="sftp_inventory_positive_001")
        self.assertEqual(result["hosting_id"], "res_host_a")
        self.assertEqual(result["endpoint"], "192.0.2.10")
        self.assertEqual([row["registry_resource_id"] for row in result["accesses"]],
                         ["res_access_a"])
        self.assertEqual(len(plugin._manager.repository.calls), 1)
        with self.assertRaises(ActionDenied):
            captured_contexts[0].require_current()

        with self.assertRaises(ActionDenied):
            broker.invoke(action.id, {}, resource_id="res_host_b",
                idempotency_key="sftp_inventory_cross_account_01")
        self.assertEqual(len(plugin._manager.repository.calls), 1)
        self.assertEqual(len(leases), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
