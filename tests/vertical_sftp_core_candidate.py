from __future__ import annotations

from hashlib import sha256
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

from test_core_external_oauth import CoreExternalOAuthTests
from core.contracts import (AssistantActionPolicy, ClientContext, CoreConfig)
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginManager, PluginSource
from core.plugin_action_context import active_plugin_action_context
from core.service_entitlements import AccountServiceEntitlements
from sftp_manager.assistant_actions import action_declarations
from sftp_manager.plugin import SftpManagerPlugin
from test_sftp_assistant_action_mutations import _fixture, _key


class _FullRegistryProvider:
    """Disposable typed Registry provider used by PluginManager.activate."""
    def __init__(self, registry):
        self.registry = registry
        registry.rows["res_server_a"] = SimpleNamespace(id="res_server_a", type="server",
            account_id="account-a", status="active", metadata={"name": "Synthetic A server"},
            revision=1)
        registry.rows["res_host_b"] = SimpleNamespace(id="res_host_b", type="hosting",
            account_id="account-b", status="active", metadata={"name": "Synthetic B"},
            revision=1)
        registry.rows["res_server_b"] = SimpleNamespace(id="res_server_b", type="server",
            account_id="account-b", status="active", metadata={"name": "Synthetic B server"},
            revision=1)
        self.hosting_servers = {"res_server_a": "res_host_a", "res_server_b": "res_host_b"}

    def for_plugin(self, _plugin_id, _manifest, **_kwargs):
        provider = self
        base = self.registry

        class View:
            def get(self, resource_id, *, permission, context=None):
                return base.get(resource_id, permission="sftp-manager:view", context=context)

            def discover(self, resource_type, *, permission, context=None):
                if permission not in {"sftp-manager:view", "sftp-manager:create",
                        "sftp-manager:replace-key", "sftp-manager:revoke"} or context is None:
                    return ()
                return tuple(row for row in base.rows.values()
                    if row.type == resource_type and row.account_id == context.access_account_id
                    and row.status == "active")

            def related(self, resource_id, relation_type, *, permission, context=None):
                if relation_type == "sftp-manager.access.on_hosting":
                    return base.related(resource_id, relation_type, permission="sftp-manager:view",
                                        context=context)
                if (relation_type == "servers-manager.server.hosts_hosting"
                        and permission in {"sftp-manager:view", "sftp-manager:create",
                            "sftp-manager:replace-key", "sftp-manager:revoke"}
                        and context is not None):
                    target_id = provider.hosting_servers.get(resource_id)
                    target = base.rows.get(target_id)
                    return ((target,) if target is not None
                        and target.account_id == context.access_account_id else ())
                return ()

            def register(self, *args, **kwargs):
                return base.register(*args, **kwargs)

            def relate(self, *args, **kwargs):
                return base.relate(*args, **kwargs)

            def update(self, *args, **kwargs):
                return base.update(*args, **kwargs)

            def unrelate(self, *args, **kwargs):
                return base.unrelate(*args, **kwargs)

            def invalidate(self, *args, **kwargs):
                return base.invalidate(*args, **kwargs)

            def resolve_service_id(self, service_key, *, permission, context=None):
                if context is None:
                    active = active_plugin_action_context()
                    context = getattr(active, "client", None)
                if (service_key == "sftp-manager.access" and permission in {
                        "sftp-manager:create", "sftp-manager:revoke",
                        "sftp-manager:replace-key"} and context is not None):
                    return "service-sftp-" + context.access_account_id[-1:]
                return None
        return View()


class _SyntheticTargetResolver:
    def resolve(self, hosting_id, server_registry_id, account_id):
        if (hosting_id, server_registry_id, account_id) == (
                "res_host_a", "res_server_a", "account-a"):
            return {"management_state": "ready", "server_resource_id": "res_server_a",
                "server_id": "agent-a", "endpoint": "192.0.2.10", "port": 2223,
                "host_key_fingerprint": "SHA256:" + "A" * 43,
                "administrative_ref": "opaque-ref-a",
                "capabilities": ["sftp", "public_key_auth", "restricted_account"]}
        if (hosting_id, server_registry_id, account_id) == (
                "res_host_b", "res_server_b", "account-b"):
            return {"management_state": "ready", "server_resource_id": "res_server_b",
                "server_id": "agent-b", "endpoint": "192.0.2.11", "port": 2224,
                "host_key_fingerprint": "SHA256:" + "B" * 43,
                "administrative_ref": "opaque-ref-b",
                "capabilities": ["sftp", "public_key_auth", "restricted_account"]}
        return None


class SftpCoreCandidateVertical(CoreExternalOAuthTests):
    def _activate_disposable_sftp_plugin(self, *, timeout_after_create=False,
                                         approved_actions=None):
        self.store.has_permission = lambda subject, account, permission, _resource=None: (
            subject == "user-1" and account == "account-a"
            and permission in {"sftp-manager:view", "sftp-manager:create",
                "sftp-manager:replace-key", "sftp-manager:revoke"})
        self.store.resource_service_id_for_key = lambda account, key, plugin: (
            "service-sftp-a" if (account, key, plugin) ==
            ("account-a", "sftp-manager.access", "sftp-manager") else None)
        self.store.resource_service_is_active = lambda account, service, plugin: (
            account == "account-a" and service == "service-sftp-a"
            and plugin == "sftp-manager")
        self.store.service_limits_for_account = lambda account, key: (
            {"max_accesses": {"value": 1, "unit": "count"}}
            if (account, key) == ("account-a", "sftp-manager.access") else {})
        sftp_temp = Path(self.root) / "sftp-plugin-manager"
        sftp_temp.mkdir()
        prototype, repository, agent, registry = _fixture(sftp_temp)
        agent.timeout_after_create_once = timeout_after_create
        registry_provider = _FullRegistryProvider(registry)
        bundle = {"repository": repository, "agent": agent,
                  "clock": prototype._manager.clock,
                  "hosting_target_resolver": _SyntheticTargetResolver()}
        declaration_data = json.loads((SFTP_ROOT / "sftp_manager" / "manifest.json").read_text(
            encoding="utf-8"))
        self.assertEqual(declaration_data["assistant_actions"], action_declarations())
        manifest = manifest_from_mapping(declaration_data)
        action_ids = tuple(item["id"] for item in manifest.assistant_actions)
        approved_actions = (action_ids if approved_actions is None else approved_actions)
        policies = {item: AssistantActionPolicy(
            "none" if item == "hosting.inventory" else
            "destructive" if item == "access.revoke" else "sensitive",
            sha256(("vertical-policy:" + item).encode()).hexdigest())
            for item in approved_actions}

        def loader():
            return SftpManagerPlugin()

        source = PluginSource(manifest=manifest, loader=loader,
            port_keys=("sftp-manager", "core.service_entitlements"),
            approved_assistant_actions=approved_actions,
            resource_read_types=("hosting", "server", "sftp_access"),
            resource_read_relations=("servers-manager.server.hosts_hosting",
                                     "sftp-manager.access.on_hosting"),
            assistant_action_confirmation_policies=policies)

        def authorize(request_):
            from core.contracts import AuthorizationDecision
            allowed = (request_.identity.subject_id == "user-1"
                and request_.identity.role == "client"
                and request_.permission in {"sftp-manager:view", "sftp-manager:create",
                    "sftp-manager:replace-key", "sftp-manager:revoke"}
                and request_.client is not None
                and request_.client.access_account_id == "account-a"
                and (request_.resource_id is None or request_.resource_id in {
                    "res_host_a", "res_server_a"}
                    or request_.resource_id in registry.rows
                    and registry.rows[request_.resource_id].account_id == "account-a"))
            return AuthorizationDecision(allowed)

        entitlements = AccountServiceEntitlements(
            self.store, self.identity_service, self.adapter.authorization,
            self.adapter.client_context,
            account_context_resolver=lambda account: ClientContext(account, account),
            service_id_resolver=lambda account, key, plugin: (
                "service-sftp-a" if (account, key, plugin) ==
                ("account-a", "sftp-manager.access", "sftp-manager") else None),
            audit=self.audit)

        services = SimpleNamespace(
            identity=self.identity_service,
            authorization=SimpleNamespace(authorize=authorize),
            client_context=self.adapter.client_context,
            hosting_context=None,
            audit=self.audit,
            plugin_ports={"sftp-manager": bundle,
                          "core.service_entitlements": entitlements},
            resource_registry=registry_provider,
            plugin_configuration=None,
            account_context=None)
        manager = PluginManager(self.app, services, CoreConfig(),
            trusted_plugins=("sftp-manager",),
            csrf_protector=SimpleNamespace(validate_current_request=lambda: True))
        manager.discover((source,))
        self.assertEqual(manager.activate({"sftp-manager"}), {"sftp-manager": "enabled"})
        self.assertEqual(set(manager.assistant_actions),
            {"sftp-manager." + action_id for action_id in approved_actions})
        self.assertIsNotNone(manager._instances["sftp-manager"][0]._resources)
        self.app.extensions["47flare.plugin_manager"] = manager
        self.adapter.plugin_manager = manager
        self.adapter.authorization.plugin_manager = manager
        self.adapter.resource_registry = registry_provider
        self.adapter.configure_action_runtime(self.root, b"v" * 32)
        return manager, agent, repository, registry

    def _oauth_headers(self):
        verifier = "z" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), scope="mcp:read mcp:write mcp:delete")
        token = self._token(client_id, code, verifier)["access_token"]
        return {"Authorization": "Bearer " + token}

    def _confirmed_action(self, headers, action_id, parameters, resource_id, idem):
        requested = self._submit_action(headers, action_id, parameters, resource_id, idem)
        self.assertEqual(requested.status_code, 202, requested.get_json())
        operation_id = requested.json["operation_id"]
        page = self.client.get("/dashboard/assistant-actions/" + operation_id + "/confirm")
        self.assertEqual(page.status_code, 200)
        if isinstance(parameters.get("public_key"), str):
            self.assertNotIn(parameters["public_key"].encode(), page.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        approved = self.client.post("/dashboard/assistant-actions/" + operation_id + "/confirm",
            data={"csrf": csrf})
        self.assertEqual(approved.status_code, 303)
        return self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})

    def _submit_action(self, headers, action_id, parameters, resource_id, idem):
        return self.client.post("/oauth/mcp/v1/actions/" + action_id,
            headers=headers, json={"parameters": parameters, "resource_id": resource_id,
                "idempotency_key": idem})

    def test_plugin_manager_catalog_confirmed_create_rotate_revoke_and_account_isolation(self):
        manager, agent, _repository, _registry = self._activate_disposable_sftp_plugin()
        headers = self._oauth_headers()
        catalog = self.client.get("/oauth/mcp/v1/actions", headers=headers)
        self.assertEqual(catalog.status_code, 200, catalog.get_json())
        self.assertEqual(set(item["id"] for item in catalog.json["actions"]),
            {"sftp-manager.hosting.inventory", "sftp-manager.hosting.create",
             "sftp-manager.access.replace_key", "sftp-manager.access.revoke"}, catalog.get_json())
        plugin = manager._instances["sftp-manager"][0]
        context_a = ClientContext("account-a", "account-a")
        self.assertEqual([row.id for row in plugin._resources.discover(
            "hosting", permission="sftp-manager:create", context=context_a)], ["res_host_a"])
        self.assertEqual([row.id for row in plugin._resources.discover(
            "server", permission="sftp-manager:create", context=context_a)], ["res_server_a"])
        self.assertEqual([row.id for row in plugin._resources.related("res_server_a",
            "servers-manager.server.hosts_hosting", permission="sftp-manager:create",
            context=context_a)], ["res_host_a"])
        self.assertIsNotNone(plugin._resolve("account-a", "res_host_a",
            context=context_a,
            permission="sftp-manager:create"))

        calls_before = len(agent.calls)
        cross_account = self.client.post("/oauth/mcp/v1/actions/sftp-manager.hosting.create",
            headers=headers, json={"parameters": {"label": "B denial", "public_key": _key(10)},
                "resource_id": "res_host_b", "idempotency_key": "vertical_account_b_denied_001"})
        self.assertIn(cross_account.status_code, {400, 403, 404})
        self.assertEqual(len(agent.calls), calls_before)

        created = self._confirmed_action(headers, "sftp-manager.hosting.create",
            {"label": "vertical key", "public_key": _key(11)}, "res_host_a",
            "vertical_plugin_create_0001")
        self.assertEqual(created.status_code, 200, created.get_json())
        self.assertEqual(created.json["status"], "completed")
        self.assertEqual(created.json["result"]["status"], "active")
        access_ref = created.json["result"]["access_resource_id"]
        self.assertNotIn("public_key", created.get_data(as_text=True))
        self.assertNotIn("private_key", created.get_data(as_text=True))
        replay_create = self._submit_action(headers, "sftp-manager.hosting.create",
            {"label": "vertical key", "public_key": _key(11)}, "res_host_a",
            "vertical_plugin_create_0001")
        self.assertEqual(replay_create.status_code, 200, replay_create.get_json())
        self.assertTrue(replay_create.json["replayed"])
        self.assertEqual([call[0] for call in agent.calls], ["create"])

        replaced = self._confirmed_action(headers, "sftp-manager.access.replace_key",
            {"public_key": _key(12)}, access_ref, "vertical_plugin_replace_0001")
        self.assertEqual(replaced.status_code, 200, replaced.get_json())
        self.assertEqual(replaced.json["result"]["status"], "active")
        self.assertNotEqual(replaced.json["result"]["fingerprint"],
                            created.json["result"]["fingerprint"])

        revoked = self._confirmed_action(headers, "sftp-manager.access.revoke",
            {"confirm": True}, access_ref, "vertical_plugin_revoke_0001")
        self.assertEqual(revoked.status_code, 200, revoked.get_json())
        self.assertEqual(revoked.json["result"]["status"], "revoked")
        self.assertEqual([call[0] for call in agent.calls], ["create", "replace", "revoke"])
        self.assertTrue(any(event == "assistant_action_executed"
                            for event, _fields in self.audit.events))
        audit_text = repr(self.audit.events)
        self.assertNotIn(_key(11), audit_text)
        self.assertNotIn(_key(12), audit_text)
        self.assertNotIn("opaque-ref-a", audit_text)
        self.assertNotIn("private_key", audit_text)
        self.assertEqual(manager.states["sftp-manager"], "enabled")

    def test_plugin_manager_keeps_mutations_hidden_without_host_approval(self):
        manager, agent, _repository, _registry = self._activate_disposable_sftp_plugin(
            approved_actions=("hosting.inventory",))
        headers = self._oauth_headers()
        catalog = self.client.get("/oauth/mcp/v1/actions", headers=headers)
        self.assertEqual(catalog.status_code, 200, catalog.get_json())
        self.assertEqual([item["id"] for item in catalog.json["actions"]],
                         ["sftp-manager.hosting.inventory"])
        denied = self.client.post("/oauth/mcp/v1/actions/sftp-manager.hosting.create",
            headers=headers, json={"parameters": {"label": "unapproved", "public_key": _key(14)},
                "resource_id": "res_host_a", "idempotency_key": "unapproved_sftp_create_01"})
        self.assertNotEqual(denied.status_code, 200)
        self.assertEqual(agent.calls, [])
        self.assertEqual(set(manager.assistant_actions), {"sftp-manager.hosting.inventory"})

    def test_plugin_manager_timeout_uncertain_receipt_replay_does_not_retry_agent(self):
        manager, agent, repository, _registry = self._activate_disposable_sftp_plugin(
            timeout_after_create=True)
        headers = self._oauth_headers()
        catalog = self.client.get("/oauth/mcp/v1/actions", headers=headers)
        self.assertIn("sftp-manager.hosting.create",
                      [item["id"] for item in catalog.json["actions"]])
        request = self.client.post("/oauth/mcp/v1/actions/sftp-manager.hosting.create",
            headers=headers, json={"parameters": {"label": "uncertain", "public_key": _key(13)},
                "resource_id": "res_host_a", "idempotency_key": "vertical_uncertain_create_001"})
        self.assertEqual(request.status_code, 202, request.get_json())
        operation_id = request.json["operation_id"]
        page = self.client.get("/dashboard/assistant-actions/" + operation_id + "/confirm")
        self.assertEqual(page.status_code, 200)
        invalid = self.client.post("/dashboard/assistant-actions/" + operation_id + "/confirm",
            data={"csrf": "not-the-current-csrf"})
        self.assertEqual(invalid.status_code, 400)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        approved = self.client.post("/dashboard/assistant-actions/" + operation_id + "/confirm",
            data={"csrf": csrf})
        self.assertEqual(approved.status_code, 303)

        executed = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertNotEqual(executed.status_code, 200, executed.get_json())
        accesses = repository.list_accesses("account-a", "res_host_a")
        self.assertEqual(len(accesses), 1)
        self.assertEqual(accesses[0].status, "unknown")
        self.assertEqual([call[0] for call in agent.calls], ["create"])

        replay = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertNotEqual(replay.status_code, 200, replay.get_json())
        self.assertEqual([call[0] for call in agent.calls], ["create"])
        self.assertEqual(manager.states["sftp-manager"], "enabled")
        self.assertTrue(any(event == "sftp-manager.create_outcome_unknown"
                            for event, _fields in self.audit.events),
                        [event for event, _fields in self.audit.events])



if __name__ == "__main__":
    suite = unittest.TestSuite([
        SftpCoreCandidateVertical(
            "test_plugin_manager_catalog_confirmed_create_rotate_revoke_and_account_isolation"),
        SftpCoreCandidateVertical(
            "test_plugin_manager_keeps_mutations_hidden_without_host_approval"),
        SftpCoreCandidateVertical(
            "test_plugin_manager_timeout_uncertain_receipt_replay_does_not_retry_agent"),
    ])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
