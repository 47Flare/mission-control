"""Cross-contract smoke test; run with ATLAS_ASSISTANT_ACTIONS_CORE set."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from flask import Flask

from servers_manager.assistant_actions import (
    InventoryActionDenied, action_declarations, build_read_action_handlers,
)
from servers_manager.assistant_action_mutations import (
    build_mutation_action_handlers, mutation_action_declarations,
)
from servers_manager.store import InventoryStore


class CoreCandidateReadActionTests(unittest.TestCase):
    def setUp(self):
        core_path = os.environ.get("ATLAS_ASSISTANT_ACTIONS_CORE")
        if not core_path:
            self.skipTest("set ATLAS_ASSISTANT_ACTIONS_CORE for the Core candidate contract run")
        # This repository has a local `core` package too. Isolate the candidate
        # contract modules even when other test modules imported the local Core
        # first, then restore those modules after this test case.
        self._saved_core_modules = {
            name: module for name, module in sys.modules.items()
            if name == "core" or name.startswith("core.")
        }
        for name in tuple(self._saved_core_modules):
            sys.modules.pop(name, None)
        sys.path.insert(0, core_path)
        def restore_core_modules():
            # The imported Core test harness itself must not retain classes
            # from an earlier candidate module instance between test methods.
            sys.modules.pop("test_core_external_oauth", None)
            for name in tuple(sys.modules):
                if name == "core" or name.startswith("core."):
                    sys.modules.pop(name, None)
            sys.modules.update(self._saved_core_modules)
            try:
                sys.path.remove(core_path)
            except ValueError:
                pass
        self.addCleanup(restore_core_modules)
        from core.assistant_actions import AssistantActionBroker
        from core.contracts import (AuthorizationDecision, ClientContext, Identity)
        from core.plugin_registry import manifest_from_mapping

        self.AssistantActionBroker = AssistantActionBroker
        from core.assistant_actions import ActionDenied
        self.ActionDenied = ActionDenied
        self.ClientContext = ClientContext
        self.Identity = Identity
        self.AuthorizationDecision = AuthorizationDecision
        self.manifest_from_mapping = manifest_from_mapping
        from core.plugins import PluginManager, PluginSource
        from core.contracts import CoreServices
        from core.csrf import SessionCSRF
        self.PluginManager = PluginManager
        self.PluginSource = PluginSource
        self.CoreServices = CoreServices
        self.SessionCSRF = SessionCSRF
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = InventoryStore(str(Path(self.temp.name) / "inventory.sqlite3"))
        self.store.create({
            "name": "Synthetic A only", "description": "", "server_type": "physical",
            "status": "active", "environment": "development", "hostname": "",
            "ip_address": "", "management_port": "", "management_protocol": "",
            "operating_system": "", "ssh_fingerprint": "", "ownership": "unspecified",
        }, "acct_a")
        self.store.create({
            "name": "Synthetic B only", "description": "", "server_type": "physical",
            "status": "active", "environment": "development", "hostname": "",
            "ip_address": "", "management_port": "", "management_protocol": "",
            "operating_system": "", "ssh_fingerprint": "", "ownership": "unspecified",
        }, "acct_b")
        plugin = SimpleNamespace(_store=self.store)
        handlers = build_read_action_handlers(plugin)
        self.handlers = handlers
        declarations = action_declarations()
        self.declarations = declarations
        self.manifest = self.manifest_from_mapping({
            "name": "servers-manager", "version": "1.5.15",
            "entrypoint": "servers_manager:create_plugin", "api_min": "1.1.0",
            "api_max": "1.1.0", "permissions": ["servers-manager:inventory.read"],
            "services": ["servers-manager.inventory"],
            "resource_registry": json.loads((Path(__file__).parents[1] /
                "servers_manager" / "manifest.json").read_text(encoding="utf-8")).get(
                    "resource_registry", {}),
            "assistant_actions": declarations,
        })
        approved = tuple(row["id"] for row in declarations)
        self.approved = approved

        class CandidateReadPlugin:
            def register(_self, context):
                for local_id, handler in handlers.items():
                    context.register_assistant_action(local_id, handler)
            def initialize(_self, _context):
                pass
            def shutdown(_self, _context):
                pass

        class IdentityProvider:
            def current_identity(_self):
                return self.identity

        class Policy:
            def authorize(_self, request):
                return self.AuthorizationDecision(
                    request.identity.role == "client"
                    and request.identity.authenticated is True
                    and request.client is not None
                    and request.client.access_account_id in {"acct_a", "acct_b"}
                    and request.permission == "servers-manager:inventory.read")

        # OAuth's active account is host-held separately from the actor identity.
        self.identity = self.Identity("synthetic-client", None, "client", True)
        self.audit = SimpleNamespace(events=[])
        self.audit.emit = lambda event, fields: self.audit.events.append((event, dict(fields)))
        selected = {"account_id": "acct_a"}
        core_services = self.CoreServices(
            identity=IdentityProvider(), authorization=Policy(), audit=self.audit,
            client_context=lambda: None)
        manager = self.PluginManager(Flask("servers-manager-action-candidate"),
            core_services, trusted_plugins={"servers-manager"},
            csrf_protector=self.SessionCSRF())
        manager.discover([self.PluginSource(self.manifest, CandidateReadPlugin,
            assistant_action_catalog_enabled=True)])
        manager.activate(["servers-manager"])
        self.manager = manager
        self.assertEqual(manager.states["servers-manager"], "enabled")
        self.assertEqual(set(manager.assistant_action_handlers), {
            "servers-manager." + action_id for action_id in approved})
        self.broker = self.AssistantActionBroker.from_manager(
            manager,
            identity=lambda: self.identity, client_context=lambda: None,
            authorization=Policy(), audit=self.audit,
            oauth_context=lambda: {"client_id": "synthetic-mcp-client",
                "scopes": ["mcp:read"], "session_version": 1,
                "account_ids": ["acct_a", "acct_b"], "family_id": "synthetic-oauth-family"},
            oauth_account_context=lambda _principal, account_id: self.ClientContext(
                account_id, account_id),
            oauth_active_account=lambda _principal: selected["account_id"],
            oauth_family_is_active=lambda _family_id, _client_id: True,
            availability_check=lambda action, _client:
                action.service == "servers-manager.inventory",
            audit_reference=lambda value: "synthetic-" + value,
        )
        self.selected_account = selected

    def test_client_oauth_cannot_discover_or_call_superadmin_actions(self):
        """Exercise the candidate host composition and Core REST action boundary."""
        core_path = Path(os.environ["ATLAS_ASSISTANT_ACTIONS_CORE"])
        sys.path.insert(0, str(core_path / "tests"))
        from test_core_external_oauth import CoreExternalOAuthTests
        from core.contracts import CoreServices
        from core.csrf import SessionCSRF
        from core.plugins import PluginManager

        oauth_host = CoreExternalOAuthTests(
            "test_protocol_neutral_action_runtime_catalog_call_and_correlation")
        oauth_host.setUp()
        self.addCleanup(oauth_host.tearDown)
        # A regular OAuth client does not inherit the plugin's Superadmin-only
        # authority, even when it has selected an otherwise active account.
        oauth_host.store.has_permission = lambda _subject, _account_id, _permission, _resource=None: False
        oauth_host.store.resource_service_id_for_key = lambda _account, _service, _plugin: "synthetic-service"
        oauth_host.store.resource_service_is_active = lambda _account, _service_id, _plugin: True
        for account_id, name in (("account-a", "Synthetic A only"),
                                 ("account-b", "Synthetic B only")):
            self.store.create({
                "name": name, "description": "", "server_type": "physical",
                "status": "active", "environment": "development", "hostname": "",
                "ip_address": "", "management_port": "", "management_protocol": "",
                "operating_system": "", "ssh_fingerprint": "", "ownership": "unspecified",
            }, account_id)

        class CandidatePlugin:
            def register(_self, context):
                context.add_permission("servers-manager:inventory.read")
                for local_id, handler in self.handlers.items():
                    context.register_assistant_action(local_id, handler)
            def initialize(_self, _context):
                pass
            def shutdown(_self, _context):
                pass

        core_services = CoreServices(
            identity=oauth_host.adapter.identity_service,
            authorization=oauth_host.adapter.authorization,
            audit=oauth_host.audit,
            client_context=oauth_host.adapter.client_context,
            plugin_ports={"core.account_context": lambda account_id:
                ClientContext(account_id, account_id, True) if account_id == "account-a" else None})
        manager = PluginManager(oauth_host.app, core_services,
            trusted_plugins={"servers-manager"}, csrf_protector=SessionCSRF())
        manager.discover([self.PluginSource(self.manifest, CandidatePlugin,
            assistant_action_catalog_enabled=True)])
        self.assertEqual(manager.activate(["servers-manager"])["servers-manager"], "enabled")
        oauth_host.app.extensions["47flare.plugin_manager"] = manager
        oauth_host.adapter.plugin_manager = manager
        oauth_host.adapter.authorization.plugin_manager = manager
        oauth_host.adapter.configure_action_runtime(oauth_host.root, b"m" * 32)

        verifier = "synthetic-oauth-verifier-000000000000000000000000000000"
        client_id, code = oauth_host._authorize(
            "http://127.0.0.1/callback", oauth_host._challenge(verifier),
            account_ids=["account-a", "account-b"])
        tokens = oauth_host._token(client_id, code, verifier)
        bearer = {"Authorization": "Bearer " + tokens["access_token"]}
        principal = oauth_host.adapter._live_principal(
            oauth_host.adapter.oauth_store.token(tokens["access_token"], "access"))
        self.assertIsNotNone(principal)
        selected = oauth_host.adapter.action_store.select_oauth_account_context(
            family_id=principal.family_id, client_id=principal.client_id,
            actor_id=principal.identity.subject_id,
            session_version=principal.session_version,
            account_id="account-a", expires_at=int(__import__("time").time()) + 600)
        self.assertTrue(selected)

        catalog_response = oauth_host.client.get(
            "/oauth/mcp/v1/actions", headers=bearer)
        self.assertEqual(catalog_response.status_code, 200, catalog_response.get_json())
        self.assertEqual(catalog_response.json["actions"], [])
        denied = oauth_host.client.post(
            "/oauth/mcp/v1/actions/servers-manager.inventory.search",
            headers=bearer, json={"parameters": {"query": "synthetic"},
            "idempotency_key": "servers_mcp_client_denied_0001"})
        self.assertIn(denied.status_code, (403, 404))
        self.assertNotIn("Synthetic A only", denied.get_data(as_text=True))

    def test_write_action_confirmation_execution_receipt_replay_and_revocation(self):
        self._run_edge_association_vertical("site")

    def test_hosting_association_confirmation_receipt_replay_and_revocation(self):
        self._run_edge_association_vertical("hosting")

    def _run_edge_association_vertical(self, resource_type):
        """Run one Servers Manager resource type through Core edge receipt."""
        import time
        from types import SimpleNamespace
        core_path = Path(os.environ["ATLAS_ASSISTANT_ACTIONS_CORE"])
        sys.path.insert(0, str(core_path / "tests"))
        from test_core_external_oauth import CoreExternalOAuthTests
        from core.contracts import CoreServices, Identity, ClientContext, AuthorizationDecision
        from core.csrf import SessionCSRF
        from core.plugins import PluginManager
        from core.resource_authorization import (
            AssistantActionTargetPolicy, PluginResourceAuthorizationPolicy,
            ResourceOperationPolicy, SQLiteResourceAuthorizationProvider)
        from core.resource_registry import SQLiteResourceRegistry

        host = CoreExternalOAuthTests(
            "test_superadmin_action_preflight_confirmation_and_family_bound_execution")
        host.setUp()
        self.addCleanup(host.tearDown)
        host.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        host.auth_store.admin_version = 7
        host.local_authorization.allow_admin = True
        host.local_authorization.allowed_admin_accounts = {"account-a", "account-b"}
        host.account_directory.accounts = [
            {"id": "account-a", "name": "Patricia Example"},
            {"id": "account-b", "name": "Destination Example"}]
        with host.client.session_transaction() as browser_session:
            browser_session["standalone_session_version"] = 7
            browser_session["standalone_gateway_binding"] = "synthetic-admin-session"
        permissions = ["servers-manager:inventory.associate"]
        host.local_authorization.authorize_admin_subject = lambda subject, version, req: (
            AuthorizationDecision(subject == "admin-1" and version == 7
                and req.permission in {"admin:accounts:view", "admin:resources:authorize"}
                and (req.client is None or req.client.access_account_id in {
                    "account-a", "account-b"}), "synthetic_admin_permission"))
        host.store.resource_service_id_for_key = lambda account, _key, _plugin: (
            "service-" + account if account in {"account-a", "account-b"} else None)
        host.store.resource_service_is_active = lambda account, service, plugin: (
            account in {"account-a", "account-b"} and service == "service-" + account
            and plugin == "servers-manager")

        class RegistryAuthorization:
            def authorize(_self, request):
                return host.local_authorization.authorize_admin_subject(
                    "admin-1", 7, request)

        manifest_map = json.loads((Path(__file__).parents[1] / "servers_manager" /
            "manifest.json").read_text(encoding="utf-8"))
        manifest_map["navigation"] = []
        action = next(row for row in mutation_action_declarations()
                      if row["id"] == f"{resource_type}.associate_account")
        manifest_map["assistant_actions"] = [action]
        manifest = self.manifest_from_mapping(manifest_map)
        registry = SQLiteResourceRegistry(Path(host.root) / "core-registry.sqlite3",
            service_is_active=lambda account, service, plugin: (
                account in {"account-a", "account-b"}
                and service == "service-" + account and plugin == "servers-manager"),
            services_for_account=lambda account: ([{
                "id": "service-" + account, "plugin_id": "servers-manager",
                "service_key": "servers-manager.inventory", "status": "active",
                "catalog_status": "active"}] if account in {"account-a", "account-b"} else []),
            authorization_coordinator=host.authorization_coordinator,
            account_is_active=lambda account: account in {"account-a", "account-b"},
            account_revision=lambda account: {"account-a": "account-rev-a",
                "account-b": "account-rev-b"}.get(account),
            service_revision=lambda account, _service, _plugin: "service-rev-" + account)
        registry.initialize_schema()
        registry.synchronize_lifecycle({"servers-manager": True})
        seed_view = registry.for_plugin("servers-manager", manifest,
            identity=host.identity_service, client_context=lambda: ClientContext(
                "account-a", "account-a", True), authorization=RegistryAuthorization(),
            active_plugin=lambda plugin: plugin == "servers-manager",
            account_context_resolver=lambda account: ClientContext(account, account, True)
                if account in {"account-a", "account-b"} else None)
        source = seed_view.register("account-a", "service-account-a", resource_type,
            f"synthetic-{resource_type}-a", {"name": f"Synthetic {resource_type.title()} A", "environment": "development",
                                  "status": "active"})
        self.assertEqual(source.account_id, "account-a")

        class EdgePlugin:
            def register(_self, context):
                for permission in permissions:
                    context.add_permission(permission)
                handler = build_mutation_action_handlers(SimpleNamespace(
                    _store=self.store, _application=object()))[f"{resource_type}.associate_account"]
                def guarded(**kwargs):
                    try:
                        return handler(**kwargs)
                    except Exception as exc:
                        self.edge_handler_errors.append(type(exc).__name__ + ":" + str(exc))
                        raise
                context.register_assistant_action(f"{resource_type}.associate_account", guarded)
            def initialize(_self, _context): pass
            def shutdown(_self, _context): pass

        target_policy = AssistantActionTargetPolicy(
            command_plugin_id="servers-manager", command_service_key="servers-manager.inventory",
            capability="servers-manager:inventory.associate", oauth_scope="mcp:admin",
            target_provider_id="servers-manager", target_resource_type=resource_type,
            target_service_key="servers-manager.inventory",
            relation_type="servers-manager.inventory-account-association.v1",
            confirmation_class="privileged")
        operation = ResourceOperationPolicy(
            "servers-manager:inventory.associate", ("servers-manager:inventory.associate",),
            ("POST",), max_ttl_seconds=300,
            assistant_action_versions={f"servers-manager.{resource_type}.associate_account": "1.0.0"},
            assistant_action_target_slots={f"servers-manager.{resource_type}.associate_account":
                ("source", "destination")},
            assistant_action_policy_revisions={f"servers-manager.{resource_type}.associate_account":
                f"servers-manager-{resource_type}-edge-v1"},
            assistant_action_target_bindings={f"servers-manager.{resource_type}.associate_account":
                target_policy})
        policy = PluginResourceAuthorizationPolicy("servers-manager",
            "servers-manager.inventory", resource_type, {"admin": operation})

        class ProviderIdentity:
            @staticmethod
            def current_identity():
                from flask import session
                return (Identity("admin-1", None, "superadmin", True)
                    if session.get("standalone_session_version") == 7 else None)

        provider = SQLiteResourceAuthorizationProvider(
            Path(host.root) / "resource-auth.sqlite3", policies={"servers-manager": policy},
            identity=ProviderIdentity(),
            account_context_resolver=lambda account: ClientContext(account, account, True)
                if account in {"account-a", "account-b"} else None,
            account_is_active=lambda account: account in {"account-a", "account-b"},
            services_for_account=lambda account: ([{
                "id": "service-" + account, "plugin_id": "servers-manager",
                "service_key": "servers-manager.inventory", "status": "active",
                "catalog_status": "active"}] if account in {"account-a", "account-b"} else []),
            service_is_active=lambda account, service, plugin: (
                account in {"account-a", "account-b"} and service == "service-" + account
                and plugin == "servers-manager"),
            plugin_is_active=lambda plugin: manager.states.get(plugin) == "enabled",
            resource_is_active=lambda **values: values.get("resource_id") == source.id
                and values.get("resource_type") == resource_type
                and values.get("account_id") == "account-a",
            admin_authorize=lambda identity, client, _policy, _operation, _resource: (
                host.local_authorization.authorize_admin_subject(identity.subject_id, 7,
                    type("Request", (), {"permission": "admin:resources:authorize",
                        "client": client})()).allowed),
            admin_authorization_is_live=lambda **_values: False,
            assistant_action_admin_authorization_is_live=lambda **v: (
                v.get("actor_id") == "admin-1" and v.get("session_version") == 7
                and v.get("account_id") in {"account-a", "account-b"}),
            assistant_action_targets_are_live=lambda **v: (
                v["targets"].for_slot("source").resource_id == source.id
                and v["targets"].for_slot("destination").account_id == "account-b"),
            plugin_permission_is_declared=lambda plugin, permission: (
                plugin == "servers-manager" and permission in permissions),
            audit=lambda event, fields: host.audit.emit(event, fields),
            oauth_family_is_active=lambda family, client: (
                host.adapter.oauth_store.family_is_active(family, client)))
        host.adapter.resource_registry = registry
        host.adapter.resource_authorization = provider
        host.adapter.oauth_store.assistant_action_family_revoker = (
            provider.revoke_assistant_action_family_internal)
        core_authorization = host.adapter.authorization
        class ActionAuthorization:
            def authorize(_self, request):
                if request.permission == "servers-manager:inventory.associate":
                    return host.local_authorization.authorize_admin_subject(
                        "admin-1", 7, type("Request", (), {
                            "permission": "admin:resources:authorize",
                            "client": request.client})())
                return core_authorization.authorize(request)
        host.adapter.authorization = ActionAuthorization()
        manager = PluginManager(host.app, CoreServices(
            identity=host.adapter.identity_service, authorization=host.adapter.authorization,
            audit=host.audit, client_context=host.adapter.client_context,
            plugin_ports={"core.account_context": lambda account: ClientContext(
                account, account, True) if account in {"account-a", "account-b"} else None}),
            trusted_plugins={"servers-manager"}, csrf_protector=SessionCSRF())
        self.edge_handler_errors = []
        manager.discover([self.PluginSource(manifest, EdgePlugin,
            approved_assistant_actions=(f"{resource_type}.associate_account",),
            port_keys=("core.account_context",))])
        self.assertEqual(manager.activate(["servers-manager"])["servers-manager"], "enabled")
        host.app.extensions["47flare.plugin_manager"] = manager
        host.adapter.plugin_manager = manager
        host.adapter.authorization.plugin_manager = manager
        host.adapter.configure_action_runtime(host.root, b"w" * 32)
        candidate_broker = host.adapter.action_runtime.broker
        edge_action_id = f"servers-manager.{resource_type}.associate_account"
        edge_action = candidate_broker.actions[edge_action_id]
        self.assertEqual(candidate_broker._confirmation_policy(edge_action),
                         ("privileged", f"servers-manager-{resource_type}-edge-v1"))
        # A manifest cannot lower the host-owned class or remove confirmation.
        from dataclasses import replace
        provider_policy_key = ("servers-manager", "servers-manager.inventory", resource_type)
        original_policy = provider.policies[provider_policy_key]
        original_operation = original_policy.operations["admin"]
        no_target_operation = ResourceOperationPolicy(
            original_operation.permission, original_operation.required_permissions,
            original_operation.methods,
            assistant_action_versions=original_operation.assistant_action_versions)
        self.assertIn(edge_action_id, candidate_broker.actions)
        self.assertIn(edge_action_id, candidate_broker.handlers)
        self.assertEqual(candidate_broker.plugin_states.get("servers-manager"), "enabled")
        self.assertTrue(candidate_broker._is_live(
            candidate_broker.actions[edge_action_id]))
        self.edge_factory_errors = []
        edge_factory = candidate_broker.host_command_factories[
            edge_action_id]
        def guarded_factory(**kwargs):
            try:
                return edge_factory(**kwargs)
            except Exception as exc:
                self.edge_factory_errors.append(type(exc).__name__ + ":" + str(exc))
                raise
        candidate_broker.host_command_factories[
            edge_action_id] = guarded_factory

        verifier = f"synthetic-{resource_type}-edge-verifier-0000000000000000000000"
        client_id, code = host._authorize("http://127.0.0.1/callback",
            host._challenge(verifier), account_ids=["account-a", "account-b"],
            scope="mcp:read mcp:admin")
        tokens = host._token(client_id, code, verifier)
        bearer = {"Authorization": "Bearer " + tokens["access_token"]}
        principal = host.adapter._live_principal(host.adapter.oauth_store.token(
            tokens["access_token"], "access"))
        self.assertIsNotNone(principal)
        self.assertIn("account-a", principal.account_ids)
        account_page = host.client.get("/dashboard/admin/core/mcp-account-context")
        self.assertEqual(account_page.status_code, 200)
        csrf = __import__("re").search(rb'name="csrf" value="([^"]+)"',
            account_page.data).group(1).decode()
        lookup = host.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "lookup": "1", "account_name": "Patricia Example"})
        self.assertEqual(lookup.status_code, 200, lookup.get_data(as_text=True))
        selector_match = __import__("re").search(
            rb'name="selector" value="([0-9a-f]{64})"', lookup.data)
        self.assertIsNotNone(selector_match, lookup.get_data(as_text=True))
        selector = selector_match.group(1).decode()
        selected = host.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "select": "1", "selector": selector,
            "account_name": "Patricia Example"})
        self.assertEqual(selected.status_code, 303)
        provider.policies[provider_policy_key] = PluginResourceAuthorizationPolicy(
            "servers-manager", "servers-manager.inventory", resource_type,
            {**original_policy.operations, "admin": no_target_operation})
        hidden = host.client.get("/oauth/mcp/v1/actions", headers=bearer)
        self.assertEqual(hidden.status_code, 200)
        self.assertNotIn(edge_action_id,
                         {row["id"] for row in hidden.json["actions"]})
        provider.policies[provider_policy_key] = original_policy
        catalog = host.client.get("/oauth/mcp/v1/actions", headers=bearer)
        self.assertEqual(catalog.status_code, 200, catalog.get_json())
        # Manifest declarations cannot lower the host-owned confirmation
        # class or remove confirmation, and a read declaration is incompatible.
        for underdeclared in (
                replace(edge_action, risk="low"),
                replace(edge_action, confirmation_required=False),
                replace(edge_action, effect="read")):
            candidate_broker.actions[edge_action_id] = underdeclared
            hidden = host.client.get("/oauth/mcp/v1/actions", headers=bearer)
            self.assertEqual(hidden.status_code, 200)
            self.assertNotIn(edge_action_id,
                             {row["id"] for row in hidden.json["actions"]})
        candidate_broker.actions[edge_action_id] = edge_action
        self.assertEqual({row["id"] for row in catalog.json["actions"]},
                         {edge_action_id}, repr(catalog.json))
        request = host.client.post(f"/oauth/mcp/v1/actions/{edge_action_id}",
            headers=bearer, json={"resource_id": source.id,
                "parameters": {"resource_ref": source.id},
                "idempotency_key": f"servers_{resource_type}_associate_account_a_b_0001"})
        self.assertEqual(request.status_code, 202, request.get_json())
        operation_id = request.json["operation_id"]
        confirm_path = "/dashboard/assistant-actions/" + operation_id + "/confirm"
        target_page = host.client.get(confirm_path)
        self.assertEqual(target_page.status_code, 200, target_page.get_data(as_text=True))
        self.assertIn(b"privilegiada", target_page.data.lower())
        self.assertIn(b"critical", target_page.data.lower())
        self.assertIn(b"concede", target_page.data.lower())
        self.assertIn(b"acesso", target_page.data.lower())
        from re import search
        target_csrf = search(rb'name="csrf" value="([^"]+)"', target_page.data).group(1).decode()
        bound = host.client.post(confirm_path, data={"csrf": target_csrf,
            "destination_name": "Destination Example"})
        self.assertEqual(bound.status_code, 303)
        confirm_page = host.client.get(confirm_path)
        self.assertEqual(confirm_page.status_code, 200)
        self.assertIn(b"Destination Example", confirm_page.data)
        csrf = search(rb'name="csrf" value="([^"]+)"', confirm_page.data).group(1).decode()
        self.assertEqual(host.client.post(confirm_path, data={"csrf": csrf}).status_code, 303)
        account_view_b = registry.for_plugin("servers-manager", manifest,
            readable_types=(resource_type,), identity=host.identity_service,
            client_context=lambda: ClientContext(
                "account-b", "account-b", True), authorization=RegistryAuthorization(),
            active_plugin=lambda plugin: plugin == "servers-manager",
            account_context_resolver=lambda account: ClientContext(account, account, True)
                if account in {"account-a", "account-b"} else None)
        account_view_a = registry.for_plugin("servers-manager", manifest,
            readable_types=(resource_type,), identity=host.identity_service,
            client_context=lambda: ClientContext(
                "account-a", "account-a", True), authorization=RegistryAuthorization(),
            active_plugin=lambda plugin: plugin == "servers-manager",
            account_context_resolver=lambda account: ClientContext(account, account, True)
                if account in {"account-a", "account-b"} else None)
        # Simulate the Core process losing the acknowledgement after the
        # Registry transaction committed. Retry must resolve its host receipt,
        # never dispatch a second edge mutation.
        host_edge_command = registry.host_account_edge_command
        edge_effects = {"apply": 0}
        def lose_ack_after_commit(handoff, **kwargs):
            command = host_edge_command(handoff, **kwargs)
            class LoseFirstAcknowledgement:
                def apply(_self):
                    result = command.apply()
                    edge_effects["apply"] += 1
                    if edge_effects["apply"] == 1:
                        raise RuntimeError("synthetic_crash_after_registry_commit")
                    return result
                def close(_self):
                    command.close()
            return LoseFirstAcknowledgement()
        registry.host_account_edge_command = lose_ack_after_commit
        interrupted = host.client.post("/oauth/mcp/v1/actions/execute-approved", headers=bearer,
            json={"operation_id": operation_id})
        self.assertEqual(interrupted.status_code, 503, interrupted.get_json())
        account_b_sites_after_commit = account_view_b.discover(resource_type,
            permission="servers-manager:inventory.associate",
            context=ClientContext("account-b", "account-b", True))
        account_a_sites_after_commit = account_view_a.discover(resource_type,
            permission="servers-manager:inventory.associate",
            context=ClientContext("account-a", "account-a", True))
        self.assertEqual([row.id for row in account_b_sites_after_commit], [source.id])
        self.assertEqual([row.id for row in account_a_sites_after_commit], [source.id])
        result = host.client.post("/oauth/mcp/v1/actions/execute-approved", headers=bearer,
            json={"operation_id": operation_id})
        self.assertEqual(result.status_code, 200, {"response": result.get_json(),
            "handler_errors": self.edge_handler_errors,
            "factory_errors": self.edge_factory_errors,
            "audit_events": [(e, fields) for e, fields in host.audit.events
                             if e in {"assistant_action_started", "assistant_action_failed"}]})
        self.assertEqual(result.json["status"], "completed")
        self.assertEqual(result.json["result"]["status"], "completed")
        self.assertTrue(result.json["result"]["replayed"])
        self.assertRegex(result.json["result"]["result_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual(edge_effects["apply"], 1)
        account_b_sites = account_view_b.discover(resource_type,
            permission="servers-manager:inventory.associate",
            context=ClientContext("account-b", "account-b", True))
        self.assertEqual([row.id for row in account_b_sites], [source.id])
        account_a_sites = account_view_a.discover(resource_type,
            permission="servers-manager:inventory.associate",
            context=ClientContext("account-a", "account-a", True))
        self.assertEqual([row.id for row in account_a_sites], [source.id])
        audit_names = [event for event, _fields in host.audit.events]
        self.assertIn("assistant_action_confirmation_requested", audit_names)
        self.assertIn("assistant_action_confirmation_approval_attempt", audit_names)
        self.assertIn("assistant_action_failed", audit_names)
        self.assertIn("assistant_action_receipt_reconciled", audit_names)

        # A host policy revision invalidates pending/approved tickets. Stage a
        # ticket with destination bound under v1, then publish v2 in the test
        # composition and rebuild the runtime so all endpoints use that policy.
        def new_edge_request(key):
            response = host.client.post(
                f"/oauth/mcp/v1/actions/{edge_action_id}",
                headers=bearer, json={"resource_id": source.id,
                    "parameters": {"resource_ref": source.id},
                    "idempotency_key": key})
            self.assertEqual(response.status_code, 202, response.get_json())
            return response.json["operation_id"]

        def bind_destination(operation):
            path = "/dashboard/assistant-actions/" + operation + "/confirm"
            page = host.client.get(path)
            self.assertEqual(page.status_code, 200, page.get_data(as_text=True))
            token = search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
            response = host.client.post(path, data={
                "csrf": token, "destination_name": "Destination Example"})
            self.assertEqual(response.status_code, 303, response.get_data(as_text=True))
            return path

        def publish_policy_revision(revision):
            operation_policy = provider.policies[provider_policy_key].operations["admin"]
            updated_operation = ResourceOperationPolicy(
                operation_policy.permission, operation_policy.required_permissions,
                operation_policy.methods, gateway_methods=operation_policy.gateway_methods,
                max_ttl_seconds=operation_policy.max_ttl_seconds,
                gateway_targets=operation_policy.gateway_targets,
                assistant_action_versions=operation_policy.assistant_action_versions,
                assistant_action_target_slots=operation_policy.assistant_action_target_slots,
                assistant_action_policy_revisions={edge_action_id: revision},
                assistant_action_target_bindings=operation_policy.assistant_action_target_bindings)
            current_policy = provider.policies[provider_policy_key]
            provider.policies[provider_policy_key] = PluginResourceAuthorizationPolicy(
                current_policy.plugin_id, current_policy.service_key,
                current_policy.resource_type,
                {**current_policy.operations, "admin": updated_operation})
            host.adapter.configure_action_runtime(host.root, b"w" * 32)
            return host.adapter.action_runtime.broker

        pending_for_get = new_edge_request(f"servers_{resource_type}_associate_policy_get_0001")
        get_path = bind_destination(pending_for_get)
        revised_broker = publish_policy_revision(f"servers-manager-{resource_type}-edge-v2")
        self.assertEqual(host.client.get(get_path).status_code, 404)
        denied_post = host.client.post(get_path, data={"csrf": csrf})
        self.assertIn(denied_post.status_code, {403, 404})
        self.assertEqual(edge_effects["apply"], 1)

        pending_for_execute = new_edge_request(
            f"servers_{resource_type}_associate_policy_execute_0001")
        execute_path = bind_destination(pending_for_execute)
        page = host.client.get(execute_path)
        self.assertEqual(page.status_code, 200, page.get_data(as_text=True))
        execute_csrf = search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        self.assertEqual(host.client.post(execute_path,
            data={"csrf": execute_csrf}).status_code, 303)
        revised_broker = publish_policy_revision(f"servers-manager-{resource_type}-edge-v3")
        denied_execute = host.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=bearer, json={"operation_id": pending_for_execute})
        self.assertIn(denied_execute.status_code, {403, 404})
        self.assertEqual(edge_effects["apply"], 1)

        token_row = host.adapter.oauth_store.token(tokens["access_token"], "access")
        host.adapter.oauth_store.revoke_family(token_row.family_id)
        revoked = host.client.post("/oauth/mcp/v1/actions/execute-approved", headers=bearer,
            json={"operation_id": operation_id})
        self.assertEqual(revoked.status_code, 401)

    def test_core_broker_dispatches_read_only_account_scoped_action(self):
        discovered = self.broker.discover()
        self.assertIn("servers-manager.inventory.search", {item["id"] for item in discovered})
        summary = self.broker.invoke(
            "servers-manager.inventory.summary", {},
            idempotency_key="synthetic-summary-key-0001")
        self.assertEqual(next(row["count"] for row in summary["counts"]
                              if row["resource_type"] == "server"), 1)
        result = self.broker.invoke(
            "servers-manager.inventory.search", {"query": "synthetic"},
            idempotency_key="synthetic-read-key-0002")
        names = {item["name"] for item in result["items"]}
        self.assertEqual(names, {"Synthetic A only"})
        local_id = result["items"][0]["local_id"]
        detail = self.broker.invoke(
            "servers-manager.resource.get", {"resource_type": "server", "local_id": local_id},
            idempotency_key="synthetic-detail-key-0001")
        self.assertEqual(detail["resource"]["local_id"], local_id)
        relations = self.broker.invoke(
            "servers-manager.resource.relationships",
            {"resource_type": "server", "local_id": local_id},
            idempotency_key="synthetic-relations-key-0001")
        self.assertEqual(relations["resource"]["local_id"], local_id)
        self.selected_account["account_id"] = "acct_b"
        search_b = self.broker.invoke(
            "servers-manager.inventory.search", {"query": "synthetic"},
            idempotency_key="synthetic-read-account-b-0001")
        self.assertEqual({row["name"] for row in search_b["items"]}, {"Synthetic B only"})
        account_b_cannot_find_a = self.broker.invoke(
            "servers-manager.inventory.search", {"query": "Synthetic A only"},
            idempotency_key="synthetic-read-key-0003")
        self.assertEqual(account_b_cannot_find_a["items"], [])
        with self.assertRaises(InventoryActionDenied):
            self.broker.invoke(
                "servers-manager.resource.get",
                {"resource_type": "server", "local_id": local_id},
                idempotency_key="synthetic-cross-tenant-detail-0001")

    def test_candidate_write_schemas_match_core_resource_reference_contract(self):
        from core.assistant_actions import parse_assistant_action
        declarations = mutation_action_declarations()
        self.assertEqual(len(declarations), 27)
        manifest = json.loads((Path(__file__).parents[1] / "servers_manager" /
                               "manifest.json").read_text(encoding="utf-8"))
        resource_types = tuple(item["id"] for item in manifest["resource_registry"]["types"])
        for declaration in declarations:
            parse_assistant_action(declaration, plugin_id="servers-manager",
                plugin_permissions=("servers-manager:inventory.write",
                    "servers-manager:inventory.archive", "servers-manager:inventory.associate"),
                plugin_resource_types=resource_types)
        association_ids = {item["id"] for item in declarations
                           if item["id"].endswith(".associate_account")}
        self.assertEqual(association_ids, {
            "hosting.associate_account", "site.associate_account",
            "database.associate_account"})
        self.assertEqual({item["id"] for item in manifest["assistant_actions"]}, association_ids)


if __name__ == "__main__":
    unittest.main()
