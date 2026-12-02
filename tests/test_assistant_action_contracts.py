from __future__ import annotations

import unittest
from dataclasses import replace

from core.assistant_actions import (
    ActionDenied, ActionUnavailable, AssistantActionBroker, ConfirmationRequired,
    InMemoryConfirmationStore, InvalidConfirmation, parse_assistant_action,
)
from core.assistant_action_schema import redact_write_only_parameters
from core.contracts import (AuthorizationDecision, ClientContext, Identity)
from core.plugin_registry import PluginManifestError, manifest_from_mapping
from core.plugin_registry import PluginRegistry
from core.plugins import PluginSource
from core.contracts import CoreServices
from core import create_core_app


def manifest_action(*, scope="account", effect="write", confirmation=True,
                   capability="mailbox:create", extra_properties=None):
    properties = {"email": {"type": "string", "minLength": 3, "maxLength": 254}}
    if extra_properties:
        properties.update(extra_properties)
    return {
        "id": "mailbox.create", "name": {"pt": "Criar caixa", "en": "Create mailbox"},
        "description": {"pt": "Cria uma caixa", "en": "Creates a mailbox"},
        "result": {"pt": "Devolve a caixa criada", "en": "Returns the created mailbox"},
        "version": "1.0.0", "parameters": {
            "type": "object", "properties": properties,
            "required": ["email"], "additionalProperties": False,
        }, "capability": capability, "scope": scope,
        "resource_type": "mailbox" if scope == "resource" else None,
        "risk": "low", "effect": effect, "confirmation_required": confirmation,
    }


class Host:
    def __init__(self):
        self.allowed = True
        self.calls = []

    def authorize(self, request):
        self.calls.append(request)
        return AuthorizationDecision(self.allowed)


class Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))


class AssistantActionContractTests(unittest.TestCase):
    def setUp(self):
        self.identity = Identity("synthetic-user", "account-one", "client")
        self.context = ClientContext("account-one", "account-one")
        self.host, self.audit = Host(), Audit()
        self.called = []
        self.action = parse_assistant_action(
            manifest_action(), plugin_id="mailer", plugin_permissions=("mailbox:create",))
        self.store = InMemoryConfirmationStore()
        self.handlers = {"mailer.mailbox.create": lambda **kw: self.called.append(kw) or {"ok": True}}
        self.broker = AssistantActionBroker(
            actions={self.action.id: self.action}, handlers=self.handlers,
            plugin_states={"mailer": "enabled"}, identity=lambda: self.identity,
            client_context=lambda: self.context, authorization=self.host,
            audit=self.audit, confirmation_store=self.store,
            availability_check=lambda _action, _client: True,
            audit_reference=lambda value: "synthetic-ref-" + value)
        self.params = {"email": "apoio@example.invalid"}

    def ticket(self, *, params=None, resource_id=None):
        return self.broker.request_confirmation(
            self.action.id, params or self.params, resource_id=resource_id,
            idempotency_key="request_key_00000001")

    def test_manifest_v1_compatibility_and_typed_action(self):
        old = manifest_from_mapping({
            "name": "legacy", "version": "1.0.0", "entrypoint": "legacy:create_plugin",
            "api_min": "1.1.0", "api_max": "1.1.0", "ai_actions": ["legacy.lookup"],
        })
        self.assertEqual(old.ai_actions, ("legacy.lookup",))
        self.assertEqual(old.assistant_actions, ())
        parsed = manifest_from_mapping({
            "name": "mailer", "version": "1.0.0", "entrypoint": "mailer:create_plugin",
            "api_min": "1.1.0", "api_max": "1.1.0", "permissions": ["mailbox:create"],
            "assistant_actions": [manifest_action()],
        })
        self.assertEqual(parsed.assistant_actions[0]["id"], "mailbox.create")
        source = PluginSource(parsed, object(), approved_assistant_actions=("mailbox.create",))
        exposed = PluginRegistry([source]).describe("mailer", state="discovered")
        self.assertEqual([item["id"] for item in exposed["assistant_actions"]],
                         ["mailbox.create"])
        unapproved = PluginRegistry([PluginSource(parsed, object())]).describe(
            "mailer", state="discovered")
        self.assertEqual(unapproved["assistant_actions"], ())

    def test_manifest_action_resource_refs_are_validated_against_registry_types(self):
        value = manifest_action(scope="account", effect="read", confirmation=False,
                                capability="servers-manager:inventory.read")
        value["id"] = "inventory.search"
        value["parameters"]["properties"]["server_ref"] = {
            "type": "string", "format": "resource_ref",
            "resource_type": "servers-manager.server",
            "minLength": 1, "maxLength": 256}
        value["parameters"]["required"].append("server_ref")
        manifest = {
            "name": "servers-manager", "version": "1.0.0",
            "entrypoint": "servers_manager:create_plugin", "api_min": "1.1.0",
            "api_max": "1.1.0", "permissions": ["servers-manager:inventory.read"],
            "assistant_actions": [value],
            "resource_registry": {"version": 1, "types": [{
                "id": "servers-manager.server", "version": "1.0.0", "metadata": {}}],
                "relations": []},
        }
        parsed = manifest_from_mapping(manifest)
        self.assertEqual(parsed.resource_types[0]["id"], "servers-manager.server")
        self.assertEqual(parsed.assistant_actions[0]["id"], "inventory.search")

        missing_type = {**manifest, "resource_registry": {
            "version": 1, "types": [], "relations": []}}
        with self.assertRaises(PluginManifestError):
            manifest_from_mapping(missing_type)

    def test_manifest_rejects_unowned_permission_and_model_selected_identity(self):
        with self.assertRaises(PluginManifestError):
            manifest_from_mapping({
                "name": "mailer", "version": "1.0.0", "entrypoint": "mailer:create_plugin",
                "api_min": "1.1.0", "api_max": "1.1.0",
                "assistant_actions": [manifest_action()],
            })
        action = manifest_action(extra_properties={
            "account_id": {"type": "string", "maxLength": 80}})
        with self.assertRaises(ValueError):
            parse_assistant_action(action, plugin_id="mailer",
                                   plugin_permissions=("mailbox:create",))

    def test_action_operation_requires_its_exact_oauth_scope(self):
        value = manifest_action(effect="write")
        value["operation"] = "delete"
        value["oauth_scope"] = "mcp:delete"
        parsed = parse_assistant_action(value, plugin_id="mailer",
                                        plugin_permissions=("mailbox:create",))
        self.assertEqual(parsed.operation, "delete")
        self.assertEqual(parsed.oauth_scope, "mcp:delete")
        value["oauth_scope"] = "mcp:write"
        with self.assertRaises(ValueError):
            parse_assistant_action(value, plugin_id="mailer",
                                   plugin_permissions=("mailbox:create",))

    def test_action_can_declare_strict_output_schema(self):
        value = manifest_action(effect="read", confirmation=False)
        value["result_schema"] = {
            "type": "object", "properties": {
                "resource_ref": {"type": "string", "minLength": 1, "maxLength": 128},
            }, "required": ["resource_ref"], "additionalProperties": False,
        }
        parsed = parse_assistant_action(value, plugin_id="mailer",
                                        plugin_permissions=("mailbox:create",))
        self.assertEqual(parsed.result_schema, value["result_schema"])
        value["result_schema"]["properties"]["secret"] = {
            "type": "string", "minLength": 1, "maxLength": 128}
        with self.assertRaises(ValueError):
            parse_assistant_action(value, plugin_id="mailer",
                                   plugin_permissions=("mailbox:create",))

    def test_write_only_input_annotation_is_not_allowed_in_result_schema(self):
        value = manifest_action(effect="read", confirmation=False)
        value["result_schema"] = {"type": "object", "properties": {
            "echo": {"type": "string", "minLength": 1, "maxLength": 80,
                     "writeOnly": True}}, "required": [], "additionalProperties": False}
        with self.assertRaises(ValueError):
            parse_assistant_action(value, plugin_id="mailer",
                                   plugin_permissions=("mailbox:create",))

    def test_confirmation_redaction_does_not_change_bound_parameter_hash(self):
        value = manifest_action(extra_properties={
            "operator_note": {"type": "string", "minLength": 1,
                              "maxLength": 80, "writeOnly": True}})
        action = parse_assistant_action(value, plugin_id="mailer",
                                        plugin_permissions=("mailbox:create",))
        parameters = {"email": "apoio@example.invalid",
                      "operator_note": "SYNTH_WRITEONLY_BINDING_441c"}
        principal = self.broker._principal()
        before = self.broker._binding(action, principal, parameters, None,
                                      "request_key_00000001", self.context)
        display_only = redact_write_only_parameters(action.parameters, parameters)
        after = self.broker._binding(action, principal, parameters, None,
                                     "request_key_00000001", self.context)
        self.assertEqual(before.parameters_hash, after.parameters_hash)
        self.assertEqual(display_only["operator_note"], "[valor sensível omitido]")
        self.assertNotIn("SYNTH_WRITEONLY_BINDING_441c", repr(display_only))

    def test_plugin_context_publishes_only_host_approved_declared_handlers(self):
        manifest = manifest_from_mapping({
            "name": "mailer", "version": "1.0.0", "entrypoint": "mailer:create_plugin",
            "api_min": "1.1.0", "api_max": "1.1.0", "permissions": ["mailbox:create"],
            "assistant_actions": [manifest_action()],
        })

        class Plugin:
            def register(self, context):
                self.registered = context.register_assistant_action(
                    "mailbox.create", lambda **_kwargs: {"ok": True},
                    receipt_resolver=lambda **_kwargs: {"status": "pending",
                        "binding_digest": "a" * 64})
            def initialize(self, _context): pass
            def shutdown(self, _context): pass

        plugin = Plugin()
        source = PluginSource(manifest, lambda: plugin,
                              approved_assistant_actions=("mailbox.create",))
        services = CoreServices(identity=self.host, authorization=self.host, audit=self.audit)
        app = create_core_app(
            secret_key="synthetic-assistant-contract-secret-32-bytes",
            services=services, sources=[source], enabled_plugins={"mailer"},
            trusted_plugins={"mailer"})
        manager = app.extensions["47flare.plugin_manager"]
        self.assertTrue(plugin.registered)
        self.assertEqual(tuple(manager.assistant_action_handlers), ("mailer.mailbox.create",))
        self.assertIn("mailer.mailbox.create",
                      manager.assistant_action_receipt_resolvers)
        broker = AssistantActionBroker.from_manager(
            manager, identity=lambda: self.identity, client_context=lambda: self.context,
            authorization=self.host, audit=self.audit,
            confirmation_store=self.store,
            availability_check=lambda _action, _client: True,
            audit_reference=lambda value: "synthetic-ref-" + value)
        self.assertIn("mailer.mailbox.create", broker.receipt_resolvers)
        self.assertEqual([row["id"] for row in broker.discover()], ["mailer.mailbox.create"])

        unapproved = Plugin()
        app = create_core_app(
            secret_key="synthetic-assistant-contract-secret-32-bytes",
            services=services,
            sources=[PluginSource(manifest, lambda: unapproved)],
            enabled_plugins={"mailer"}, trusted_plugins={"mailer"})
        manager = app.extensions["47flare.plugin_manager"]
        self.assertFalse(unapproved.registered)
        self.assertEqual(manager.assistant_action_handlers, {})
        self.assertEqual(manager.assistant_action_receipt_resolvers, {})

        dynamic = Plugin()
        dynamic_source = PluginSource(
            manifest, lambda: dynamic, assistant_action_catalog_enabled=True)
        app = create_core_app(
            secret_key="synthetic-assistant-contract-secret-32-bytes",
            services=services, sources=[dynamic_source], enabled_plugins={"mailer"},
            trusted_plugins={"mailer"})
        manager = app.extensions["47flare.plugin_manager"]
        self.assertTrue(dynamic.registered)
        self.assertEqual(tuple(manager.assistant_action_handlers), ("mailer.mailbox.create",))
        exposed = PluginRegistry([dynamic_source]).describe("mailer", state="enabled")
        self.assertEqual([item["id"] for item in exposed["assistant_actions"]],
                         ["mailbox.create"])

    def test_authorized_discovery_and_execution(self):
        rows = self.broker.discover()
        self.assertEqual([row["id"] for row in rows], ["mailer.mailbox.create"])
        ticket = self.ticket()
        result = self.broker.invoke(
            self.action.id, self.params, idempotency_key="request_key_00000001",
            confirmation_token=ticket.token)
        self.assertEqual(result, {"ok": True})
        self.assertEqual(len(self.called), 1)
        self.assertEqual([event for event, _fields in self.audit.events],
                         ["assistant_action_catalog_discovered",
                          "assistant_action_confirmation_requested",
                          "assistant_action_started", "assistant_action_executed"])
        self.assertNotIn("email", self.audit.events[-1][1])

    def test_oauth_discovery_uses_only_consent_bound_accounts_for_clients(self):
        identity = Identity("synthetic-client-user", None, "client")
        account_contexts = {
            "synthetic-account-a": ClientContext("synthetic-account-a", "synthetic-account-a"),
            "synthetic-account-b": ClientContext("synthetic-account-b", "synthetic-account-b"),
        }
        broker = AssistantActionBroker(
            actions={self.action.id: self.action}, handlers=self.handlers,
            plugin_states={"mailer": "enabled"}, identity=lambda: identity,
            client_context=lambda: None, authorization=self.host, audit=self.audit,
            availability_check=lambda _action, _client: True,
            audit_reference=lambda value: "synthetic-ref-" + value,
            oauth_context=lambda: {
                "client_id": "synthetic-oauth-client", "scopes": ["mcp:read", "mcp:write"],
                "session_version": 3,
                "account_ids": ["synthetic-account-a", "synthetic-account-b"],
                "family_id": "synthetic-family",
            },
            oauth_family_is_active=lambda family, client: (
                family == "synthetic-family" and client == "synthetic-oauth-client"),
            oauth_account_context=lambda _principal, account_id: account_contexts.get(account_id),
            oauth_active_account=lambda _principal: "synthetic-account-a",
        )

        rows = broker.discover()

        self.assertEqual(len(rows), 1)
        self.assertNotIn("available_accounts", rows[0])
        self.assertNotIn("available_resources", rows[0])
        self.assertTrue(all(call.client.access_account_id in account_contexts
                            for call in self.host.calls))
        self.assertTrue(all(call.client.access_account_id == "synthetic-account-a"
                            for call in self.host.calls))

    def test_permission_revocation_hides_discovery_and_blocks_invoke(self):
        self.host.allowed = False
        self.assertEqual(self.broker.discover(), ())
        with self.assertRaises(ActionDenied):
            self.broker.invoke(self.action.id, self.params,
                idempotency_key="request_key_00000001", confirmation_token="x")

    def test_wrong_account_is_sent_to_authorizer_and_denied(self):
        self.context = ClientContext("account-one", "account-two")
        self.host.allowed = False
        self.assertEqual(self.broker.discover(), ())
        self.assertEqual(self.host.calls[-1].client.access_account_id, "account-two")

    def test_missing_session_and_unavailable_package_or_service_fail_closed(self):
        self.identity = replace(self.identity, authenticated=False)
        with self.assertRaises(ActionDenied):
            self.broker.discover()
        self.identity = replace(self.identity, authenticated=True)
        self.broker.availability_check = lambda _action, _client: False
        self.assertEqual(self.broker.discover(), ())
        with self.assertRaises(ActionUnavailable):
            self.broker.request_confirmation(
                self.action.id, self.params, idempotency_key="request_key_00000001")

    def test_resource_scope_checks_resource_ownership_and_discovery(self):
        action = parse_assistant_action(manifest_action(scope="resource", effect="read",
                                                       confirmation=False),
                                        plugin_id="mailer", plugin_permissions=("mailbox:create",))
        owned = {"box-one"}
        broker = AssistantActionBroker(
            actions={action.id: action}, handlers={action.id: lambda **kw: "ok"},
            plugin_states={"mailer": "enabled"}, identity=lambda: self.identity,
            client_context=lambda: self.context, authorization=self.host, audit=self.audit,
            resource_check=lambda _action, kind, resource, _ctx:
                kind == "mailbox" and resource in owned,
            resources_for_action=lambda _action, _ctx: ("box-one", "box-two"),
            availability_check=lambda _action, _client: True,
            audit_reference=lambda value: "synthetic-ref-" + value)
        self.assertNotIn("available_resources", broker.discover()[0])
        with self.assertRaises(ActionDenied):
            broker.invoke(action.id, self.params, resource_id="box-two",
                          idempotency_key="request_key_00000001")

    def test_disabled_plugin_and_unknown_action_are_unavailable(self):
        self.broker.plugin_states["mailer"] = "disabled"
        self.assertEqual(self.broker.discover(), ())
        with self.assertRaises(ActionUnavailable):
            self.broker.invoke("unknown.run", self.params,
                               idempotency_key="request_key_00000001")

    def test_invalid_parameters_fail_before_authorization_or_handler(self):
        with self.assertRaises(ValueError):
            self.broker.invoke(self.action.id, {"email": "x", "endpoint": "/arbitrary"},
                idempotency_key="request_key_00000001")
        self.assertEqual(self.called, [])

    def test_admin_operation_is_never_available_to_client_identity(self):
        value = manifest_action(scope="user", effect="write", confirmation=True,
                                capability="mailbox:create")
        value["operation"] = "admin"
        action = parse_assistant_action(value, plugin_id="mailer",
                                        plugin_permissions=("mailbox:create",))
        broker = AssistantActionBroker(
            actions={action.id: action}, handlers={action.id: lambda **_kwargs: None},
            plugin_states={"mailer": "enabled"}, identity=lambda: self.identity,
            client_context=lambda: self.context, authorization=self.host,
            audit=self.audit, confirmation_store=self.store,
            availability_check=lambda _action, _client: True,
            audit_reference=lambda value: "synthetic-ref-" + value)
        with self.assertRaises(ActionDenied):
            broker.request_confirmation(action.id, self.params,
                idempotency_key="request_key_00000009")

    def test_superadmin_plugin_permission_without_exact_resource_grant_is_denied(self):
        calls = []
        broker = AssistantActionBroker(
            actions={self.action.id: self.action},
            handlers={self.action.id: lambda **kwargs: calls.append(kwargs)},
            plugin_states={"mailer": "enabled"},
            identity=lambda: Identity("synthetic-admin", None, "superadmin"),
            client_context=lambda: None, authorization=self.host, audit=self.audit,
            confirmation_store=self.store,
            availability_check=lambda _action, _client: True,
            audit_reference=lambda value: "synthetic-ref-" + value,
            oauth_context=lambda: {
                "client_id": "synthetic-admin-client", "scopes": ["mcp:read", "mcp:write"],
                "session_version": 8, "account_ids": ["synthetic-account-a"],
                "family_id": "synthetic-admin-family",
            },
            oauth_family_is_active=lambda family, client: (
                family == "synthetic-admin-family" and client == "synthetic-admin-client"),
            oauth_account_context=lambda _principal, account_id: ClientContext(
                account_id, account_id),
            oauth_active_account=lambda _principal: "synthetic-account-a",
        )
        self.assertEqual(broker.discover(), ())
        with self.assertRaises(ActionDenied):
            broker.request_confirmation(self.action.id, self.params,
                idempotency_key="request_key_00000010")
        self.assertEqual(calls, [])

    def test_confirmation_is_required_expiring_and_single_use(self):
        with self.assertRaises(ConfirmationRequired):
            self.broker.invoke(self.action.id, self.params,
                               idempotency_key="request_key_00000001")
        now = [100.0]
        store = InMemoryConfirmationStore(clock=lambda: now[0])
        self.broker.confirmation_store = store
        ticket = self.ticket()
        now[0] = ticket.expires_at + 1
        with self.assertRaises(InvalidConfirmation):
            self.broker.invoke(self.action.id, self.params,
                idempotency_key="request_key_00000001", confirmation_token=ticket.token)
        self.broker.confirmation_store = self.store
        ticket = self.ticket()
        self.broker.invoke(self.action.id, self.params,
            idempotency_key="request_key_00000001", confirmation_token=ticket.token)
        with self.assertRaises(InvalidConfirmation):
            self.broker.invoke(self.action.id, self.params,
                idempotency_key="request_key_00000001", confirmation_token=ticket.token)

    def test_confirmation_is_bound_to_parameters_and_account(self):
        ticket = self.ticket()
        changed = {"email": "outro@example.invalid"}
        with self.assertRaises(InvalidConfirmation):
            self.broker.invoke(self.action.id, changed,
                idempotency_key="request_key_00000001", confirmation_token=ticket.token)
        ticket = self.ticket()
        self.context = ClientContext("account-one", "account-two")
        with self.assertRaises(InvalidConfirmation):
            self.broker.invoke(self.action.id, self.params,
                idempotency_key="request_key_00000001", confirmation_token=ticket.token)

    def test_rechecks_revoked_grant_after_confirmation_and_before_handler(self):
        ticket = self.ticket()
        self.host.allowed = False
        with self.assertRaises(ActionDenied):
            self.broker.invoke(self.action.id, self.params,
                idempotency_key="request_key_00000001", confirmation_token=ticket.token)
        self.assertEqual(self.called, [])


if __name__ == "__main__":
    unittest.main()
