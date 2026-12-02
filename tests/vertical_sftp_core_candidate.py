from __future__ import annotations

import base64
from hashlib import sha256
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
from core.contracts import ClientContext
from core.plugins import PluginManager
from core.plugin_action_context import active_plugin_action_context
from core.service_entitlements import AccountServiceEntitlements
from sftp_manager.assistant_actions import create_access_action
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


class SftpCoreCandidateVertical(CoreExternalOAuthTests):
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
    suite = unittest.TestSuite([SftpCoreCandidateVertical(
        "test_sftp_create_confirmation_timeout_uncertain_and_replay")])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
