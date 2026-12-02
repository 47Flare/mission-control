from __future__ import annotations

import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import sys
from types import MethodType, SimpleNamespace
import unittest

CORE_ROOT = Path(os.environ["SFTP_CORE_CANDIDATE_ROOT"]).resolve()
SFTP_ROOT = Path(__file__).parents[1].resolve()
sys.path.insert(0, str(CORE_ROOT))
sys.path.insert(1, str(SFTP_ROOT))
sys.path.insert(2, str(CORE_ROOT / "tests"))
sys.path.insert(3, str(SFTP_ROOT / "tests"))

from test_core_external_oauth import CoreExternalOAuthTests
from core.assistant_actions import (AssistantActionBroker, apply_host_confirmation_class,
                                    parse_assistant_action)
from core.assistant_action_runtime import AssistantActionRuntime
from core.contracts import (AssistantActionPolicy, ClientContext, CoreConfig)
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginManager, PluginSource
from core.plugin_action_context import active_plugin_action_context
from core.service_entitlements import AccountServiceEntitlements
from sftp_manager.assistant_actions import (action_declarations, create_access_action,
    replace_access_key_action, revoke_access_action)
from sftp_manager.plugin import SftpManagerPlugin
from test_sftp_assistant_action_mutations import _fixture, _key


class _ActionServices:
    def __init__(self, entitlements):
        self.plugin_ports = {"core.service_entitlements": entitlements}

    @property
    def assistant_action_context(self):
        return active_plugin_action_context()


class _ScopedRegistryProvider:
    def __init__(self, registry):
        self.registry = registry

    def for_plugin(self, _plugin_id, _manifest, **_kwargs):
        registry = self.registry

        class View:
            def get(self, resource_id, *, permission, context=None):
                return registry.get(resource_id, permission="sftp-manager:view",
                                    context=context)
        return View()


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


class _SyntheticEntitlements:
    def for_plugin(self, _plugin_id, _permissions):
        class View:
            def limits_for_service(self, service_key, *, permission, context=None):
                if (service_key == "sftp-manager.access"
                        and permission == "sftp-manager:create"
                        and getattr(context, "access_account_id", None) == "account-a"):
                    return {"max_accesses": {"value": 1, "unit": "count"}}
                return {}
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


def _mutation_declarations():
    result = {"type": "object", "properties": {
        "access_resource_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "hosting_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "label": {"type": "string", "minLength": 1, "maxLength": 80},
        "username": {"type": "string", "minLength": 1, "maxLength": 32},
        "fingerprint": {"type": "string", "minLength": 1, "maxLength": 64},
        "status": {"type": "string", "minLength": 1, "maxLength": 16},
        "endpoint": {"type": "string", "minLength": 1, "maxLength": 253},
        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
        "host_key_fingerprint": {"type": "string", "minLength": 1, "maxLength": 64}},
        "required": ["access_resource_id", "hosting_id", "label", "username",
            "fingerprint", "status", "endpoint", "port", "host_key_fingerprint"],
        "additionalProperties": False}
    common = {"name": {"pt": "Ação SFTP sintética", "en": "Synthetic SFTP action"},
        "description": {"pt": "Operação limitada ao recurso sintético", "en": "Synthetic scoped operation"},
        "result": {"pt": "Estado", "en": "Status"}, "version": "1.0.0",
        "result_schema": result, "scope": "resource", "risk": "medium",
        "effect": "write", "confirmation_required": True, "oauth_scope": "mcp:write",
        "service": "sftp-manager.access"}
    return [
        dict(common, id="hosting.create", operation="create", capability="sftp-manager:create",
            resource_type="hosting", parameters={"type": "object", "properties": {
                "label": {"type": "string", "minLength": 1, "maxLength": 80},
                "public_key": {"type": "string", "minLength": 1, "maxLength": 4096}},
                "required": ["label", "public_key"], "additionalProperties": False}),
        dict(common, id="access.replace_key", operation="update", capability="sftp-manager:replace-key",
            resource_type="sftp_access", parameters={"type": "object", "properties": {
                "public_key": {"type": "string", "minLength": 1, "maxLength": 4096}},
                "required": ["public_key"], "additionalProperties": False}),
        dict(common, id="access.revoke", operation="delete", capability="sftp-manager:revoke",
            resource_type="sftp_access", risk="high", oauth_scope="mcp:delete",
            parameters={"type": "object",
                "properties": {"confirmation_note": {"type": "string", "maxLength": 80}},
                "required": [], "additionalProperties": False}),
    ]


class _MutationRegistrationPlugin(SftpManagerPlugin):
    def register(self, context):
        super().register(context)
        def guarded(handler):
            def invoke(**values):
                try:
                    return handler(self, **values)
                except Exception as exc:
                    reason = str(exc)
                    self._vertical_errors.append(reason if re.fullmatch(
                        r"[a-z][a-z0-9_]{0,63}", reason) else type(exc).__name__)
                    raise
            return invoke
        self._vertical_errors = []
        context.register_assistant_action("hosting.create",
            guarded(create_access_action))
        context.register_assistant_action("access.replace_key",
            guarded(replace_access_key_action))
        context.register_assistant_action("access.revoke",
            guarded(revoke_access_action))


class SftpCoreCandidateVertical(CoreExternalOAuthTests):
    def _activate_disposable_sftp_plugin(self, *, timeout_after_create=False):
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
        declaration_data = json.loads((SFTP_ROOT / "sftp_manager" / "manifest.json").read_text())
        mutation_actions = _mutation_declarations()
        declaration_data["assistant_actions"] = action_declarations() + mutation_actions
        manifest = manifest_from_mapping(declaration_data)
        action_ids = tuple(item["id"] for item in manifest.assistant_actions)
        policies = {item: AssistantActionPolicy(
            "none" if item == "hosting.inventory" else
            "destructive" if item == "access.revoke" else "sensitive",
            sha256(("vertical-policy:" + item).encode()).hexdigest())
            for item in action_ids}

        def loader():
            return _MutationRegistrationPlugin()

        source = PluginSource(manifest=manifest, loader=loader,
            port_keys=("sftp-manager", "core.service_entitlements"),
            approved_assistant_actions=action_ids,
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

        services = SimpleNamespace(
            identity=self.identity_service,
            authorization=SimpleNamespace(authorize=authorize),
            client_context=self.adapter.client_context,
            hosting_context=None,
            audit=self.audit,
            plugin_ports={"sftp-manager": bundle,
                          "core.service_entitlements": _SyntheticEntitlements()},
            resource_registry=registry_provider,
            plugin_configuration=None,
            account_context=None)
        manager = PluginManager(self.app, services, CoreConfig(),
            trusted_plugins=("sftp-manager",),
            csrf_protector=SimpleNamespace(validate_current_request=lambda: True))
        manager.discover((source,))
        self.assertEqual(manager.activate({"sftp-manager"}), {"sftp-manager": "enabled"})
        self.assertEqual(set(manager.assistant_actions), {
            "sftp-manager.hosting.inventory", "sftp-manager.hosting.create",
            "sftp-manager.access.replace_key", "sftp-manager.access.revoke"})
        self.assertIs(manager._instances["sftp-manager"][0]._resources is not None, True)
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
        requested = self.client.post("/oauth/mcp/v1/actions/" + action_id,
            headers=headers, json={"parameters": parameters, "resource_id": resource_id,
                "idempotency_key": idem})
        self.assertEqual(requested.status_code, 202, requested.get_json())
        operation_id = requested.json["operation_id"]
        page = self.client.get("/dashboard/assistant-actions/" + operation_id + "/confirm")
        self.assertEqual(page.status_code, 200)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        approved = self.client.post("/dashboard/assistant-actions/" + operation_id + "/confirm",
            data={"csrf": csrf})
        self.assertEqual(approved.status_code, 303)
        return self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})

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
        self.assertEqual(created.status_code, 200, (created.get_json(),
            manager._instances["sftp-manager"][0]._vertical_errors,
            [call[0] for call in agent.calls]))
        self.assertEqual(created.json["status"], "completed")
        self.assertEqual(created.json["result"]["status"], "active")
        access_ref = created.json["result"]["access_resource_id"]
        self.assertNotIn("public_key", created.get_data(as_text=True))
        self.assertNotIn("private_key", created.get_data(as_text=True))

        replaced = self._confirmed_action(headers, "sftp-manager.access.replace_key",
            {"public_key": _key(12)}, access_ref, "vertical_plugin_replace_0001")
        self.assertEqual(replaced.status_code, 200, replaced.get_json())
        self.assertEqual(replaced.json["result"]["status"], "active")
        self.assertNotEqual(replaced.json["result"]["fingerprint"],
                            created.json["result"]["fingerprint"])

        revoked = self._confirmed_action(headers, "sftp-manager.access.revoke",
            {}, access_ref, "vertical_plugin_revoke_0001")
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

    def test_sftp_create_confirmation_timeout_uncertain_and_replay(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.permissions = {"sftp-manager:view", "sftp-manager:create"}
        manager.assistant_action_context_scope = MethodType(
            PluginManager.assistant_action_context_scope, manager)

        self.store.has_permission = lambda subject, account, permission, _resource=None: (
            subject == "user-1" and account == "account-a"
            and permission in {"sftp-manager:view", "sftp-manager:create"})
        self.store.resource_service_id_for_key = lambda account, key, plugin: (
            "service-sftp-a" if (account, key, plugin) ==
            ("account-a", "sftp-manager.access", "sftp-manager") else None)
        self.store.resource_service_is_active = lambda account, service, plugin: (
            account == "account-a" and service == "service-sftp-a"
            and plugin == "sftp-manager")
        self.store.service_limits_for_account = lambda account, key: (
            {"max_accesses": {"value": 1, "unit": "count"}}
            if (account, key) == ("account-a", "sftp-manager.access") else {})

        sftp_temp = Path(self.root) / "sftp"
        sftp_temp.mkdir()
        plugin, repository, agent, registry = _fixture(sftp_temp)
        agent.timeout_after_create_once = True
        entitlements = AccountServiceEntitlements(
            self.store, self.adapter.identity_service, self.adapter.authorization,
            self.adapter.client_context,
            account_context_resolver=lambda account: ClientContext(account, account),
            service_id_resolver=lambda account, key, name: (
                "service-sftp-a" if (account, key, name) ==
                ("account-a", "sftp-manager.access", "sftp-manager") else None),
            audit=self.audit).for_plugin("sftp-manager",
                ("sftp-manager:view", "sftp-manager:create"))
        plugin._context = SimpleNamespace(services=_ActionServices(entitlements))
        plugin._access_limit = lambda hosting, identity, permission, *, context=None: (
            SftpManagerPlugin._access_limit(
                plugin, hosting, identity, permission, context=context))

        self.adapter.resource_registry = _ScopedRegistryProvider(registry)
        declaration = {
            "id": "hosting.create",
            "name": {"pt": "Criar acesso sintético", "en": "Create synthetic access"},
            "description": {"pt": "Cria um acesso descartável", "en": "Creates a disposable access"},
            "result": {"pt": "Estado do acesso", "en": "Access state"},
            "version": "1.0.0",
            "parameters": {"type": "object", "properties": {
                "label": {"type": "string", "minLength": 1, "maxLength": 80},
                "public_key": {"type": "string", "minLength": 1, "maxLength": 4096}},
                "required": ["label", "public_key"], "additionalProperties": False},
            "result_schema": {"type": "object", "properties": {
                "access_resource_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "hosting_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "label": {"type": "string", "minLength": 1, "maxLength": 80},
                "username": {"type": "string", "minLength": 1, "maxLength": 32},
                "fingerprint": {"type": "string", "minLength": 1, "maxLength": 64},
                "status": {"type": "string", "minLength": 1, "maxLength": 16},
                "endpoint": {"type": "string", "minLength": 1, "maxLength": 253},
                "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                "host_key_fingerprint": {"type": "string", "minLength": 1, "maxLength": 64}},
                "required": ["access_resource_id", "hosting_id", "label", "username",
                    "fingerprint", "status", "endpoint", "port", "host_key_fingerprint"],
                "additionalProperties": False},
            "capability": "sftp-manager:create", "scope": "resource",
            "resource_type": "hosting", "risk": "medium", "effect": "write",
            "operation": "create", "oauth_scope": "mcp:write",
            "confirmation_required": True, "service": "sftp-manager.access"}
        action = parse_assistant_action(declaration, plugin_id="sftp-manager",
            plugin_permissions=("sftp-manager:view", "sftp-manager:create"),
            plugin_resource_types=("sftp_access",))
        source = SimpleNamespace(
            manifest=SimpleNamespace(name="sftp-manager",
                permissions=("sftp-manager:view", "sftp-manager:create"),
                services=("sftp-manager.access",), resource_types=(), resource_relations=()),
            resource_read_types=("hosting",), resource_read_relations=(),
            assistant_action_catalog_enabled=False,
            approved_assistant_actions=(), service_less_assistant_actions=(),
            assistant_action_confirmation_policies={})
        action_id = "sftp-manager.hosting.create"
        manager.sources, manager.states = {"sftp-manager": source}, {"sftp-manager": "enabled"}
        manager.assistant_actions = {}
        manager.assistant_action_handlers = {action_id: object()}

        self.adapter.configure_action_runtime(self.root, b"s" * 32)
        action = apply_host_confirmation_class(action, "sensitive", "c" * 64)
        from core.external_oauth import _OAUTH_PRINCIPAL

        def oauth_context():
            principal = _OAUTH_PRINCIPAL.get()
            if principal is None:
                return None
            return {"client_id": principal.client_id,
                "scopes": principal.scope.split(),
                "session_version": principal.session_version,
                "account_ids": list(principal.account_ids),
                "family_id": principal.family_id}

        broker = AssistantActionBroker(
            actions={action.id: action},
            handlers={action.id: lambda **kw: create_access_action(plugin, **kw)},
            plugin_states=manager.states,
            identity=self.adapter.identity_service.current_identity,
            client_context=self.adapter.client_context,
            authorization=self.adapter.authorization,
            audit=self.audit, confirmation_store=self.adapter.action_store,
            resource_check=lambda _action, kind, ref, client: (
                kind == "hosting" and ref == "res_host_a"
                and client is not None and client.access_account_id == "account-a"
                and registry.get(ref, permission="sftp-manager:view", context=client) is not None),
            availability_check=lambda _action, client: (
                client is not None and client.access_account_id == "account-a"),
            service_id_resolver=lambda _action, client: (
                "service-sftp-a" if client is not None
                and client.access_account_id == "account-a" else None),
            audit_reference=lambda value: sha256(value.encode()).hexdigest(),
            oauth_context=oauth_context,
            oauth_family_is_active=self.adapter.oauth_store.family_is_active,
            oauth_account_context=lambda _principal, account: ClientContext(account, account),
            oauth_active_account=lambda principal: (
                "account-a" if "account-a" in principal.account_ids else None),
            resource_revision=lambda _action, ref, client: (
                "1" if ref == "res_host_a" and client is not None
                and client.access_account_id == "account-a" else None),
            plugin_action_context_scope=manager.assistant_action_context_scope,
            require_durable_ledger=True)
        self.adapter.action_runtime = AssistantActionRuntime(broker)
        verifier = "z" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), scope="mcp:read mcp:write")
        token = self._token(client_id, code, verifier)["access_token"]
        headers = {"Authorization": "Bearer " + token}
        catalog = self.client.get("/oauth/mcp/v1/actions", headers=headers)
        self.assertEqual(catalog.status_code, 200)
        self.assertEqual([item.get("id") for item in catalog.json.get("actions", [])],
                         [action_id])
        requested = self.client.post("/oauth/mcp/v1/actions/" + action_id,
            headers=headers, json={"parameters": {"label": "core-vertical", "public_key": _key(7)},
                "resource_id": "res_host_a", "idempotency_key": "sftp_vertical_request_0001"})
        self.assertEqual(requested.status_code, 202, requested.get_json())
        operation_id = requested.json["operation_id"]
        page = self.client.get("/dashboard/assistant-actions/" + operation_id + "/confirm")
        self.assertEqual(page.status_code, 200)
        rejected_csrf = self.client.post("/dashboard/assistant-actions/" + operation_id + "/confirm",
            data={"csrf": "incorrect-synthetic-csrf"})
        self.assertEqual(rejected_csrf.status_code, 400)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        approved = self.client.post("/dashboard/assistant-actions/" + operation_id + "/confirm",
            data={"csrf": csrf})
        self.assertEqual(approved.status_code, 303)

        execute = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertNotEqual(execute.status_code, 200, execute.get_json())
        self.assertEqual(len(agent.calls), 1)
        access = repository.list_accesses("account-a", "res_host_a")[0]
        self.assertEqual(access.status, "unknown")
        replay = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertNotEqual(replay.status_code, 200)
        self.assertEqual(len(agent.calls), 1)


if __name__ == "__main__":
    suite = unittest.TestSuite([
        SftpCoreCandidateVertical(
            "test_plugin_manager_catalog_confirmed_create_rotate_revoke_and_account_isolation"),
        SftpCoreCandidateVertical(
            "test_plugin_manager_timeout_uncertain_receipt_replay_does_not_retry_agent"),
        SftpCoreCandidateVertical(
            "test_sftp_create_confirmation_timeout_uncertain_and_replay"),
    ])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
