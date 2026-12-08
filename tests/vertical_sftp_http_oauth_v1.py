"""Synthetic SFTP inventory through OAuth HTTP, Core broker and PluginManager.

Run with SFTP_CORE_CANDIDATE_ROOT pointing at a Core checkout containing the
lease-bound AssistantActionContext v1 contract. Every resource, Registry row,
repository and agent in this test is disposable and synthetic.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
from types import SimpleNamespace
import unittest

CORE_ROOT = Path(os.environ["SFTP_CORE_CANDIDATE_ROOT"]).resolve()
SFTP_ROOT = Path(__file__).parents[1].resolve()
sys.path.insert(0, str(CORE_ROOT))
sys.path.insert(1, str(SFTP_ROOT))
sys.path.insert(2, str(CORE_ROOT / "tests"))
sys.path.insert(3, str(SFTP_ROOT / "tests"))

from core.assistant_actions import ActionDenied
from core.contracts import AuthorizationRequest
from core.plugin_registry import manifest_from_mapping
from core.plugins import CoreConfig, PluginManager, PluginSource
from core.service_entitlements import AccountServiceEntitlements
from sftp_manager.plugin import SftpManagerPlugin
from sftp_manager.repository import SQLiteAccessRepository
from test_core_external_oauth import CoreExternalOAuthTests
from test_sftp_assistant_action_mutations import _fixture, _key


class _RegistryProvider:
    def __init__(self, base):
        self.base = base
        self.rows = base.rows
        self.rows["res_server_a"] = SimpleNamespace(
            id="res_server_a", type="server", account_id="account-a",
            status="active", metadata={"name": "Synthetic A server"}, revision=1)
        self.rows["res_host_b"] = SimpleNamespace(
            id="res_host_b", type="hosting", account_id="account-b",
            status="active", metadata={"name": "Synthetic B"}, revision=1)
        self.rows["res_server_b"] = SimpleNamespace(
            id="res_server_b", type="server", account_id="account-b",
            status="active", metadata={"name": "Synthetic B server"}, revision=1)
        self.hosting_servers = {"res_server_a": "res_host_a",
                                "res_server_b": "res_host_b"}

    def for_plugin(self, _plugin_id, manifest, *, readable_types=(),
                   readable_relations=(), identity, client_context,
                   authorization, **_kwargs):
        provider = self
        readable_types = frozenset(readable_types)
        readable_relations = frozenset(readable_relations)
        service_keys = frozenset(manifest.services)

        class View:
            def _allowed(self, permission, context, resource_id=None, resource_type=None):
                if context is None or context.access_account_id not in {
                        "account-a", "account-b"}:
                    return False
                current = identity.current_identity()
                if current is None:
                    return False
                request = AuthorizationRequest(identity=current, permission=permission,
                    client=context, resource_id=resource_id, resource_type=resource_type)
                return authorization.authorize(request).allowed is True

            def get(self, resource_id, *, permission, context=None):
                row = provider.rows.get(resource_id)
                if (row is None or row.type not in readable_types
                        or row.account_id != getattr(context, "access_account_id", None)
                        or row.status != "active"
                        or not self._allowed(permission, context, row.id, row.type)):
                    return None
                return row

            def discover(self, resource_type, *, permission, context=None):
                if resource_type not in readable_types or context is None:
                    return ()
                rows = (row for row in provider.rows.values()
                    if row.type == resource_type
                    and row.account_id == context.access_account_id
                    and row.status == "active")
                return tuple(row for row in rows if self._allowed(
                    permission, context, row.id, row.type))

            def resolve_service_id(self, service_key, *, permission=None, context=None):
                if service_key not in service_keys:
                    return None
                selected_context = context
                if selected_context is None:
                    selected_context = (client_context() if callable(client_context)
                                        else client_context)
                if selected_context is None:
                    return None
                service_id = ("service-sftp-a" if selected_context.access_account_id == "account-a"
                              and service_key == "sftp-manager.access" else None)
                if (service_id is None or not self._allowed(
                        permission or "sftp-manager:view", selected_context,
                        service_id, "service")):
                    return None
                return service_id

            def related(self, resource_id, relation_type, *, permission, context=None):
                source = provider.rows.get(resource_id)
                if (relation_type not in readable_relations or source is None
                        or context is None or source.account_id != context.access_account_id
                        or not self._allowed(permission, context, source.id, source.type)):
                    return ()
                if relation_type == "sftp-manager.access.on_hosting":
                    targets = provider.base.related(resource_id, relation_type,
                        permission=permission, context=context)
                    return tuple(target for target in targets
                        if target.type in readable_types
                        and target.account_id == context.access_account_id
                        and target.status == "active"
                        and self._allowed(permission, context, target.id, target.type))
                target_id = provider.hosting_servers.get(resource_id)
                target = provider.rows.get(target_id)
                if (target is None or target.type not in readable_types
                        or target.account_id != context.access_account_id
                        or target.status != "active"
                        or not self._allowed(permission, context, target.id, target.type)):
                    return ()
                return (target,)

            def register(self, *args, **kwargs):
                return provider.base.register(*args, **kwargs)

            def relate(self, *args, **kwargs):
                return provider.base.relate(*args, **kwargs)

            def update(self, *args, **kwargs):
                return provider.base.update(*args, **kwargs)

            def unrelate(self, *args, **kwargs):
                return provider.base.unrelate(*args, **kwargs)

            def invalidate(self, *args, **kwargs):
                return provider.base.invalidate(*args, **kwargs)

        return View()


class _TargetResolver:
    def resolve(self, hosting_id, server_id, account_id):
        if (hosting_id, server_id, account_id) != (
                "res_host_a", "res_server_a", "account-a"):
            return None
        return {"management_state": "ready", "server_resource_id": server_id,
            "server_id": "synthetic-agent-a", "endpoint": "192.0.2.10", "port": 2223,
            "host_key_fingerprint": "SHA256:" + "A" * 43,
            "administrative_ref": "synthetic-opaque-ref",
            "capabilities": ["sftp", "public_key_auth", "restricted_account"]}


class SftpInventoryHttpOAuthV1(CoreExternalOAuthTests):
    def _activate_sftp(self, approved_actions=None):
        approved_actions = (("hosting.inventory", "hosting.create")
            if approved_actions is None else tuple(approved_actions))
        self.store.has_permission = lambda subject, account, permission, _resource=None: (
            subject == "user-1" and account == "account-a"
            and permission in {"sftp-manager:view", "sftp-manager:create",
                "sftp-manager:replace-key", "sftp-manager:revoke"})
        self.store.resource_service_id_for_key = lambda account, key, plugin: (
            "service-sftp-a" if (account, key, plugin) == (
                "account-a", "sftp-manager.access", "sftp-manager") else None)
        self.store.resource_service_is_active = lambda account, service, plugin: (
            account == "account-a" and service == "service-sftp-a"
            and plugin == "sftp-manager")
        self.store.service_limits_for_account = lambda account, key: (
            {"max_accesses": {"value": 1, "unit": "count"}}
            if (account, key) == ("account-a", "sftp-manager.access") else {})

        temp = Path(self.root) / "sftp-http-vertical"
        temp.mkdir()
        prototype, repository, agent, registry = _fixture(temp)
        calls = []
        original_list = repository.list_accesses

        def counted_list(*args, **kwargs):
            calls.append((args, kwargs))
            return original_list(*args, **kwargs)

        repository.list_accesses = counted_list
        registry_provider = _RegistryProvider(registry)
        bundle = {"repository": repository, "agent": agent,
            "clock": prototype._manager.clock,
            "hosting_target_resolver": _TargetResolver()}
        data = json.loads((SFTP_ROOT / "sftp_manager" / "manifest.json").read_text(
            encoding="utf-8"))
        manifest = manifest_from_mapping(data)
        entitlements = AccountServiceEntitlements(self.store,
            self.adapter.identity_service, self.adapter.authorization,
            self.adapter.client_context,
            account_context_resolver=lambda account: None,
            service_id_resolver=lambda account, key, plugin: (
                "service-sftp-a" if (account, key, plugin) == (
                    "account-a", "sftp-manager.access", "sftp-manager") else None),
            audit=self.audit).for_plugin("sftp-manager", manifest.permissions)

        services = SimpleNamespace(identity=self.adapter.identity_service,
            authorization=self.adapter.authorization,
            client_context=self.adapter.client_context, hosting_context=None,
            audit=self.audit, plugin_ports={"sftp-manager": bundle,
                "core.service_entitlements": entitlements},
            resource_registry=registry_provider, plugin_configuration=None,
            account_context=None)
        manager = PluginManager(self.app, services, CoreConfig(),
            trusted_plugins=("sftp-manager",),
            csrf_protector=SimpleNamespace(validate_current_request=lambda: True))
        source = PluginSource(manifest=manifest, loader=SftpManagerPlugin,
            port_keys=("sftp-manager", "core.service_entitlements"),
            approved_assistant_actions=approved_actions,
            resource_read_types=("hosting", "server", "virtual_machine", "container",
                                 "sftp_access"),
            resource_read_relations=("servers-manager.server.hosts_hosting",
                "servers-manager.virtual_machine.hosts_hosting",
                "servers-manager.container.hosts_hosting",
                "sftp-manager.access.on_hosting"))
        manager.discover((source,))
        self.assertEqual(manager.activate({"sftp-manager"}),
                         {"sftp-manager": "enabled"})

        server_manifest = SimpleNamespace(name="servers-manager", permissions=("servers:view",),
            services=(), resource_types=({"id": "hosting", "version": "1.0.0",
                "metadata": {"name": "string"}},))
        manager.sources["servers-manager"] = SimpleNamespace(
            manifest=server_manifest, resource_read_types=(), resource_read_relations=())
        manager.states["servers-manager"] = "enabled"
        handler_id = "sftp-manager.hosting.inventory"
        create_id = "sftp-manager.hosting.create"
        expected_action_ids = {"sftp-manager." + action for action in approved_actions}
        self.assertEqual(set(manager.assistant_actions), expected_action_ids)
        self.assertEqual(set(manager.assistant_action_handlers), expected_action_ids)
        contexts = []
        quota_results = []
        handler = manager.assistant_action_handlers[handler_id]
        create_handler = manager.assistant_action_handlers[create_id]

        def capture_create(*, assistant_action_context, parameters,
                           principal, client, resource_id, idempotency_key,
                           command_id, binding_digest):
            return create_handler(assistant_action_context=assistant_action_context,
                parameters=parameters, principal=principal, client=client,
                resource_id=resource_id, idempotency_key=idempotency_key,
                command_id=command_id, binding_digest=binding_digest)

        manager.assistant_action_handlers[create_id] = capture_create
        receipt_results = []
        create_receipt_resolver = manager.assistant_action_receipt_resolvers[create_id]

        def capture_create_receipt(*, command_id, binding_digest):
            receipt = create_receipt_resolver(command_id=command_id,
                                               binding_digest=binding_digest)
            receipt_results.append(receipt.get("status") if isinstance(receipt, dict)
                                   else None)
            return receipt

        manager.assistant_action_receipt_resolvers[create_id] = capture_create_receipt
        plugin = manager._instances["sftp-manager"][0]

        def capture_context(*, assistant_action_context, **kwargs):
            contexts.append(assistant_action_context)
            quota_results.append(plugin._access_limit(
                SimpleNamespace(client_id="account-a"),
                kwargs["principal"].identity, "sftp-manager:create",
                context=assistant_action_context.client))
            return handler(assistant_action_context=assistant_action_context, **kwargs)

        manager.assistant_action_handlers[handler_id] = capture_context
        self.app.extensions["47flare.plugin_manager"] = manager
        self.adapter.plugin_manager = manager
        self.adapter.authorization.plugin_manager = manager
        self.adapter.resource_registry = registry_provider
        self.adapter.configure_action_runtime(self.root, b"s" * 32)
        return manager, calls, contexts, quota_results, agent, receipt_results

    def test_http_inventory_and_confirmed_create_run_through_core_broker(self):
        manager, repository_calls, contexts, quota_results, agent, receipt_results = self._activate_sftp()
        verifier = "z" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a"],
            scope="mcp:read mcp:write")
        token = self._token(client_id, code, verifier)["access_token"]
        headers = {"Authorization": "Bearer " + token}

        catalog = self.client.get("/oauth/mcp/v1/actions", headers=headers)
        self.assertEqual(catalog.status_code, 200, catalog.get_json())
        self.assertEqual({item["id"] for item in catalog.json["actions"]},
                         {"sftp-manager.hosting.inventory",
                          "sftp-manager.hosting.create"})

        allowed = self.client.post("/oauth/mcp/v1/actions/sftp-manager.hosting.inventory",
            headers=headers, json={"parameters": {}, "resource_id": "res_host_a",
                "idempotency_key": "sftp_http_inventory_a_0001"})
        self.assertEqual(allowed.status_code, 200, allowed.get_json())
        self.assertEqual(allowed.json["status"], "completed")
        self.assertEqual(allowed.json["result"]["hosting_id"], "res_host_a")
        self.assertEqual(allowed.json["result"]["endpoint"], "192.0.2.10")
        self.assertEqual(len(repository_calls), 1)
        self.assertEqual(manager.states["sftp-manager"], "enabled")
        self.assertEqual(quota_results[0], 1)
        with self.assertRaises(ActionDenied):
            contexts[0].require_current()

        denied = self.client.post("/oauth/mcp/v1/actions/sftp-manager.hosting.inventory",
            headers=headers, json={"parameters": {}, "resource_id": "res_host_b",
                "idempotency_key": "sftp_http_inventory_b_0001"})
        self.assertIn(denied.status_code, {403, 404})
        self.assertEqual(len(repository_calls), 1)
        self.assertEqual(len(contexts), 1)
        self.assertEqual(agent.calls, [])

        public_key = _key(41)
        create_response = self.client.post(
            "/oauth/mcp/v1/actions/sftp-manager.hosting.create",
            headers=headers, json={"parameters": {"label": "synthetic HTTP access",
                "public_key": public_key}, "resource_id": "res_host_a",
                "idempotency_key": "sftp_http_create_a_000001"})
        self.assertEqual(create_response.status_code, 202, create_response.get_json())
        self.assertEqual(create_response.json["status"], "awaiting_confirmation")
        self.assertEqual(agent.calls, [])
        operation_id = create_response.json["operation_id"]
        confirmation_page = self.client.get(
            "/dashboard/assistant-actions/" + operation_id + "/confirm")
        self.assertEqual(confirmation_page.status_code, 200)
        self.assertNotIn(public_key.encode(), confirmation_page.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"',
                         confirmation_page.data).group(1).decode()
        confirmed = self.client.post(
            "/dashboard/assistant-actions/" + operation_id + "/confirm",
            data={"csrf": csrf})
        self.assertEqual(confirmed.status_code, 303)
        self.assertEqual(agent.calls, [])
        executed = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertEqual(executed.status_code, 200, executed.get_json())
        self.assertEqual(executed.json["status"], "completed")
        result = executed.json["result"]
        self.assertEqual(result["hosting_id"], "res_host_a")
        self.assertEqual(result["status"], "active")
        self.assertNotIn(public_key, executed.get_data(as_text=True))
        self.assertEqual([call[0] for call in agent.calls], ["create"])
        self.assertEqual(len(manager.assistant_action_handlers), 2)
        created_access_id = result["access_resource_id"]
        self.assertEqual(repository_calls[0][0][0], "account-a")
        self.assertEqual(repository_calls[0][0][1], "res_host_a")
        self.assertTrue(all(args[0] == "account-a" and args[1] == "res_host_a"
                            for args, _kwargs in repository_calls))

        denied_replace = self.client.post(
            "/oauth/mcp/v1/actions/sftp-manager.access.replace_key",
            headers=headers, json={"parameters": {"public_key": _key(42)},
                "resource_id": created_access_id,
                "idempotency_key": "sftp_http_replace_not_approved"})
        denied_revoke = self.client.post(
            "/oauth/mcp/v1/actions/sftp-manager.access.revoke",
            headers=headers, json={"parameters": {"confirm": True},
                "resource_id": created_access_id,
                "idempotency_key": "sftp_http_revoke_not_approved"})
        self.assertIn(denied_replace.status_code, {403, 404})
        self.assertIn(denied_revoke.status_code, {403, 404})
        self.assertEqual([call[0] for call in agent.calls], ["create"])

        receipt = self.client.post(
            "/oauth/mcp/v1/actions/sftp-manager.hosting.create",
            headers=headers, json={"parameters": {"label": "synthetic HTTP access",
                "public_key": public_key}, "resource_id": "res_host_a",
                "idempotency_key": "sftp_http_create_a_000001"})
        self.assertEqual(receipt.status_code, 200, receipt.get_json())
        self.assertIn(receipt.json["status"], {"completed", "replayed"})
        self.assertIs(receipt.json.get("replayed"), True)
        self.assertRegex(receipt.json.get("result_digest", ""), r"^[0-9a-f]{64}$")
        self.assertEqual([call[0] for call in agent.calls], ["create"])
        self.assertNotIn(public_key, repr(self.audit.events))
        self.assertIn("completed", receipt_results)
        plugin = manager._instances["sftp-manager"][0]
        with plugin._manager.repository._connection() as connection:
            receipt_binding = connection.execute("""SELECT command_id,binding_digest
                FROM sftp_assistant_action_receipts""").fetchone()
        durable = SQLiteAccessRepository(plugin._manager.repository.path).get_assistant_action_receipt(
            receipt_binding["command_id"], receipt_binding["binding_digest"])
        self.assertEqual(durable["status"], "completed")
        self.assertEqual(durable["result"], result)

    def test_confirmed_replace_and_revoke_run_through_core_broker(self):
        manager, _repository_calls, _contexts, _quota_results, agent, _receipt_results = self._activate_sftp(
            approved_actions=("hosting.inventory", "hosting.create",
                              "access.replace_key", "access.revoke"))
        verifier = "w" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a"],
            scope="mcp:read mcp:write mcp:delete")
        token = self._token(client_id, code, verifier)["access_token"]
        headers = {"Authorization": "Bearer " + token}
        catalog = self.client.get("/oauth/mcp/v1/actions", headers=headers)
        self.assertEqual(catalog.status_code, 200, catalog.get_json())
        self.assertEqual({row["id"] for row in catalog.json["actions"]}, {
            "sftp-manager.hosting.inventory", "sftp-manager.hosting.create",
            "sftp-manager.access.replace_key", "sftp-manager.access.revoke"})

        original_key = _key(51)
        create = self.client.post("/oauth/mcp/v1/actions/sftp-manager.hosting.create",
            headers=headers, json={"parameters": {"label": "synthetic SFTP write",
                "public_key": original_key}, "resource_id": "res_host_a",
                "idempotency_key": "sftp_http_writes_create_001"})
        self.assertEqual(create.status_code, 202, create.get_json())
        create_operation = create.json["operation_id"]
        page = self.client.get("/dashboard/assistant-actions/" + create_operation + "/confirm")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(original_key.encode(), page.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        self.assertEqual(self.client.post(
            "/dashboard/assistant-actions/" + create_operation + "/confirm",
            data={"csrf": csrf}).status_code, 303)
        created = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": create_operation})
        self.assertEqual(created.status_code, 200, created.get_json())
        access_ref = created.json["result"]["access_resource_id"]
        initial_fingerprint = created.json["result"]["fingerprint"]

        replacement_key = _key(52)
        replace = self.client.post(
            "/oauth/mcp/v1/actions/sftp-manager.access.replace_key", headers=headers,
            json={"parameters": {"public_key": replacement_key},
                "resource_id": access_ref,
                "idempotency_key": "sftp_http_writes_replace_001"})
        self.assertEqual(replace.status_code, 202, replace.get_json())
        replace_operation = replace.json["operation_id"]
        replace_page = self.client.get(
            "/dashboard/assistant-actions/" + replace_operation + "/confirm")
        self.assertEqual(replace_page.status_code, 200)
        self.assertNotIn(replacement_key.encode(), replace_page.data)
        replace_csrf = re.search(rb'name="csrf" value="([^"]+)"',
            replace_page.data).group(1).decode()
        self.assertEqual(self.client.post(
            "/dashboard/assistant-actions/" + replace_operation + "/confirm",
            data={"csrf": replace_csrf}).status_code, 303)
        replaced = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": replace_operation})
        self.assertEqual(replaced.status_code, 200, replaced.get_json())
        self.assertEqual(replaced.json["result"]["status"], "active")
        self.assertNotEqual(replaced.json["result"]["fingerprint"], initial_fingerprint)
        self.assertNotIn(replacement_key, replaced.get_data(as_text=True))

        revoke = self.client.post(
            "/oauth/mcp/v1/actions/sftp-manager.access.revoke", headers=headers,
            json={"parameters": {"confirm": True}, "resource_id": access_ref,
                "idempotency_key": "sftp_http_writes_revoke_001"})
        self.assertEqual(revoke.status_code, 202, revoke.get_json())
        revoke_operation = revoke.json["operation_id"]
        revoke_page = self.client.get(
            "/dashboard/assistant-actions/" + revoke_operation + "/confirm")
        self.assertEqual(revoke_page.status_code, 200)
        revoke_csrf = re.search(rb'name="csrf" value="([^"]+)"',
            revoke_page.data).group(1).decode()
        self.assertEqual(self.client.post(
            "/dashboard/assistant-actions/" + revoke_operation + "/confirm",
            data={"csrf": revoke_csrf}).status_code, 303)
        revoked = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": revoke_operation})
        self.assertEqual(revoked.status_code, 200, revoked.get_json())
        self.assertEqual(revoked.json["result"]["status"], "revoked")
        self.assertEqual([call[0] for call in agent.calls], ["create", "replace", "revoke"])
        plugin = manager._instances["sftp-manager"][0]
        with plugin._manager.repository._connection() as connection:
            receipts = connection.execute("""SELECT command_id,binding_digest,
                action_id,status FROM sftp_assistant_action_receipts
                ORDER BY action_id""").fetchall()
        self.assertEqual({row["action_id"] for row in receipts}, {
            "sftp-manager.hosting.create",
            "sftp-manager.access.replace_key",
            "sftp-manager.access.revoke"})
        self.assertTrue(all(row["status"] == "completed" for row in receipts))
        repository = SQLiteAccessRepository(plugin._manager.repository.path)
        for row in receipts:
            durable = repository.get_assistant_action_receipt(
                row["command_id"], row["binding_digest"])
            self.assertEqual(durable["status"], "completed")
            self.assertEqual(durable["binding_digest"], row["binding_digest"])
            resolver = manager.assistant_action_receipt_resolvers[row["action_id"]]
            resolved = resolver(command_id=row["command_id"],
                                binding_digest=row["binding_digest"])
            self.assertEqual(resolved, durable)
        self.assertEqual([call[0] for call in agent.calls], ["create", "replace", "revoke"])
        self.assertTrue(any(event == "assistant_action_executed"
                            for event, _fields in self.audit.events))
        audit_text = repr(self.audit.events)
        self.assertNotIn(original_key, audit_text)
        self.assertNotIn(replacement_key, audit_text)
        self.assertEqual(manager.states["sftp-manager"], "enabled")

    def test_create_ack_loss_recovers_receipt_without_redispatch(self):
        manager, _repository_calls, _contexts, _quota_results, agent, receipt_results = self._activate_sftp()
        verifier = "q" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a"],
            scope="mcp:read mcp:write")
        token = self._token(client_id, code, verifier)["access_token"]
        headers = {"Authorization": "Bearer " + token}
        public_key = _key(43)
        agent.timeout_after_create_once = True
        request = {"parameters": {"label": "synthetic ack-loss access",
            "public_key": public_key}, "resource_id": "res_host_a",
            "idempotency_key": "sftp_http_ack_loss_create_01"}
        created = self.client.post(
            "/oauth/mcp/v1/actions/sftp-manager.hosting.create",
            headers=headers, json=request)
        self.assertEqual(created.status_code, 202, created.get_json())
        operation_id = created.json["operation_id"]
        confirmation_page = self.client.get(
            "/dashboard/assistant-actions/" + operation_id + "/confirm")
        self.assertEqual(confirmation_page.status_code, 200)
        self.assertNotIn(public_key.encode(), confirmation_page.data)
        csrf = re.search(rb'name="csrf" value="([^\"]+)"',
                         confirmation_page.data).group(1).decode()
        approved = self.client.post(
            "/dashboard/assistant-actions/" + operation_id + "/confirm",
            data={"csrf": csrf})
        self.assertEqual(approved.status_code, 303)

        first_execution = self.client.post(
            "/oauth/mcp/v1/actions/execute-approved", headers=headers,
            json={"operation_id": operation_id})
        self.assertEqual(first_execution.status_code, 200,
                      first_execution.get_json())
        self.assertEqual([call[0] for call in agent.calls], ["create"])
        self.assertEqual(first_execution.json["status"], "completed")
        self.assertEqual(first_execution.json["result"]["status"], "active")
        plugin = manager._instances["sftp-manager"][0]
        with plugin._manager.repository._connection() as connection:
            rows = connection.execute("""SELECT command_id,status,binding_digest
                FROM sftp_assistant_action_receipts""").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "completed")
        self.assertRegex(rows[0]["binding_digest"], r"^[0-9a-f]{64}$")
        self.assertIn("completed", receipt_results)
        reopened = SQLiteAccessRepository(plugin._manager.repository.path)
        durable = reopened.get_assistant_action_receipt(
            rows[0]["command_id"], rows[0]["binding_digest"])
        self.assertEqual(durable["status"], "completed")
        self.assertEqual(len(reopened.list_accesses(
            "account-a", "res_host_a")), 1)
        self.assertEqual([call[0] for call in agent.calls], ["create"])


if __name__ == "__main__":
    suite = unittest.TestSuite([
        SftpInventoryHttpOAuthV1(
            "test_http_inventory_and_confirmed_create_run_through_core_broker"),
        SftpInventoryHttpOAuthV1(
            "test_create_ack_loss_recovers_receipt_without_redispatch"),
        SftpInventoryHttpOAuthV1(
            "test_confirmed_replace_and_revoke_run_through_core_broker"),
    ])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
