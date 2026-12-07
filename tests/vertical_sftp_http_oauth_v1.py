"""Synthetic SFTP inventory through OAuth HTTP, Core broker and PluginManager.

Run with SFTP_CORE_CANDIDATE_ROOT pointing at a Core checkout containing the
lease-bound AssistantActionContext v1 contract. Every resource, Registry row,
repository and agent in this test is disposable and synthetic.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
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
from test_core_external_oauth import CoreExternalOAuthTests
from test_sftp_assistant_action_mutations import _fixture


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

    def for_plugin(self, _plugin_id, _manifest, *, readable_types=(),
                   readable_relations=(), identity, client_context,
                   authorization, **_kwargs):
        provider = self
        readable_types = frozenset(readable_types)
        readable_relations = frozenset(readable_relations)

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

            def related(self, resource_id, relation_type, *, permission, context=None):
                source = provider.rows.get(resource_id)
                if (relation_type not in readable_relations or source is None
                        or context is None or source.account_id != context.access_account_id
                        or not self._allowed(permission, context, source.id, source.type)):
                    return ()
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
    def _activate_sftp(self):
        self.store.has_permission = lambda subject, account, permission, _resource=None: (
            subject == "user-1" and account == "account-a"
            and permission in {"sftp-manager:view", "sftp-manager:create"})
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
            approved_assistant_actions=("hosting.inventory",),
            resource_read_types=("hosting", "server", "virtual_machine", "container"),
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
        self.assertEqual(set(manager.assistant_actions), {handler_id})
        self.assertEqual(set(manager.assistant_action_handlers), {handler_id})
        contexts = []
        quota_results = []
        handler = manager.assistant_action_handlers[handler_id]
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
        return manager, calls, contexts, quota_results, agent

    def test_inventory_runs_through_http_broker_and_denies_foreign_hosting(self):
        manager, repository_calls, contexts, quota_results, agent = self._activate_sftp()
        verifier = "z" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a"], scope="mcp:read")
        token = self._token(client_id, code, verifier)["access_token"]
        headers = {"Authorization": "Bearer " + token}

        catalog = self.client.get("/oauth/mcp/v1/actions", headers=headers)
        self.assertEqual(catalog.status_code, 200, catalog.get_json())
        self.assertEqual([item["id"] for item in catalog.json["actions"]],
                         ["sftp-manager.hosting.inventory"])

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

        write_denied = self.client.post(
            "/oauth/mcp/v1/actions/sftp-manager.hosting.create",
            headers=headers, json={"parameters": {}, "resource_id": "res_host_a",
                "idempotency_key": "sftp_http_create_not_approved_01"})
        self.assertIn(write_denied.status_code, {403, 404})
        self.assertEqual(len(repository_calls), 1)
        self.assertEqual(agent.calls, [])


if __name__ == "__main__":
    suite = unittest.TestSuite([SftpInventoryHttpOAuthV1(
        "test_inventory_runs_through_http_broker_and_denies_foreign_hosting")])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
