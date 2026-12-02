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
        from core.contracts import (AssistantActionPolicy, AuthorizationDecision,
                                    ClientContext, Identity)
        from core.plugin_registry import manifest_from_mapping

        self.AssistantActionBroker = AssistantActionBroker
        from core.assistant_actions import ActionDenied
        self.ActionDenied = ActionDenied
        self.ClientContext = ClientContext
        self.Identity = Identity
        self.AuthorizationDecision = AuthorizationDecision
        self.AssistantActionPolicy = AssistantActionPolicy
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
        self.confirmation_policies = {
            action_id: self.AssistantActionPolicy("none", "a" * 64)
            for action_id in approved
        }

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
            assistant_action_catalog_enabled=True,
            assistant_action_confirmation_policies=self.confirmation_policies)])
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
            assistant_action_catalog_enabled=True,
            assistant_action_confirmation_policies=self.confirmation_policies)])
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
        """Use a disposable server row through the full Core/MCP write journey."""
        import sqlite3

        core_path = Path(os.environ["ATLAS_ASSISTANT_ACTIONS_CORE"])
        sys.path.insert(0, str(core_path / "tests"))
        from test_core_external_oauth import CoreExternalOAuthTests
        from core.contracts import CoreServices, Identity, ClientContext
        from core.resource_authorization import (
            PluginResourceAuthorizationPolicy, ResourceOperationPolicy,
            SQLiteResourceAuthorizationProvider,
        )
        from core.csrf import SessionCSRF
        from core.plugins import PluginManager
        from servers_manager.assistant_actions import action_declarations

        oauth_host = CoreExternalOAuthTests(
            "test_superadmin_action_preflight_confirmation_and_family_bound_execution")
        oauth_host.setUp()
        self.addCleanup(oauth_host.tearDown)
        # This write journey gets an empty disposable plugin DB so audit flush
        # cannot be blocked by unrelated seed accounts from the read fixture.
        self.store = InventoryStore(str(Path(self.temp.name) / "write-inventory.sqlite3"))
        oauth_host.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        oauth_host.auth_store.admin_version = 7
        oauth_host.local_authorization.allow_admin = True
        oauth_host.account_directory.accounts = [
            {"id": "account-a", "name": "Account A"},
            {"id": "account-b", "name": "Account B"},
        ]
        from core.contracts import AuthorizationDecision
        oauth_host.local_authorization.authorize_admin_subject = (
            lambda subject_id, version, request: AuthorizationDecision(
                oauth_host.local_authorization.allow_admin
                and subject_id == "admin-1" and version == 7
                and request.permission in {"admin:accounts:view",
                    "admin:resources:authorize", "servers-manager:inventory.read",
                    "servers-manager:inventory.write"}
                and (request.client is None
                     or request.client.access_account_id in {"account-a", "account-b"}),
                "synthetic_admin_permission"))
        with oauth_host.client.session_transaction() as browser_session:
            browser_session["standalone_session_version"] = 7
            browser_session["standalone_gateway_binding"] = "synthetic-admin-session"
        oauth_host.store.has_permission = lambda _subject, account_id, permission, _resource=None: (
            account_id in {"account-a", "account-b"} and permission in {
                "servers-manager:inventory.read", "servers-manager:inventory.write"})
        oauth_host.store.resource_service_id_for_key = lambda _account, _service, _plugin: "synthetic-service"
        oauth_host.store.resource_service_is_active = lambda _account, _service_id, _plugin: True

        create_declaration = next(row for row in mutation_action_declarations()
                                  if row["id"] == "server.create")
        db_service_create_declaration = next(
            row for row in mutation_action_declarations()
            if row["id"] == "database_service.create")
        read_declarations = action_declarations()
        declarations = [create_declaration, db_service_create_declaration,
                        *read_declarations]
        permissions = ["servers-manager:inventory.read", "servers-manager:inventory.write"]
        handler_failures = []
        effect_failures = []
        candidate_manifest = self.manifest_from_mapping({
            "name": "servers-manager", "version": "1.5.15",
            "entrypoint": "servers_manager:create_plugin", "api_min": "1.1.0",
            "api_max": "1.1.0", "permissions": permissions,
            "services": ["servers-manager.inventory"],
            "resource_registry": json.loads((Path(__file__).parents[1] /
                "servers_manager" / "manifest.json").read_text(encoding="utf-8")).get(
                    "resource_registry", {}),
            "assistant_actions": declarations,
        })
        class CandidateWritePlugin:
            def register(_self, context):
                from servers_manager.application import InventoryApplication
                from types import SimpleNamespace

                live_action = lambda: getattr(context.services,
                                              "assistant_action_context", None)

                class SyntheticRegistry:
                    def resolve_service_id(self, service_key, *, context=None):
                        if service_key != "servers-manager.inventory" or context is None:
                            return None
                        return "synthetic-service"

                    def register(self, account_id, service_id, resource_type,
                                 resource_id, metadata):
                        if service_id != "synthetic-service" or resource_type not in {
                                "server", "database_service"}:
                            raise AssertionError("unexpected synthetic Registry request")
                        return SimpleNamespace(
                            id=f"registry-{account_id}-{resource_id}", revision=1)

                    def invalidate(self, _resource_id, *, expected_revision):
                        return SimpleNamespace(revision=expected_revision + 1)

                def account_context(account_id):
                    action = live_action()
                    if (action is None or action.client is None
                            or action.client.access_account_id != account_id):
                        return None
                    return action.client

                app = InventoryApplication(store=self.store,
                    resources=SyntheticRegistry(), account_directory=None,
                    account_resolver=account_context, audit_sink=context.services.audit,
                    action_context_provider=live_action,
                    failure_reporter=lambda effect, exc: effect_failures.append(
                        (effect, type(exc).__name__, str(exc))))
                plugin = SimpleNamespace(_store=self.store, _application=app)
                mutation_handlers = build_mutation_action_handlers(plugin)
                handlers = {"server.create": mutation_handlers["server.create"],
                            "database_service.create": mutation_handlers[
                                "database_service.create"]}
                handlers.update(build_read_action_handlers(plugin))
                for permission in permissions:
                    context.add_permission(permission)
                for action_id, handler in handlers.items():
                    def guarded(target_handler=handler, **kwargs):
                        try:
                            return target_handler(**kwargs)
                        except Exception as exc:
                            handler_failures.append((type(exc).__name__, str(exc)))
                            raise
                    context.register_assistant_action(action_id, guarded)
            def initialize(_self, _context): pass
            def shutdown(_self, _context): pass

        core_services = CoreServices(
            identity=oauth_host.adapter.identity_service,
            authorization=oauth_host.adapter.authorization,
            audit=oauth_host.audit,
            client_context=oauth_host.adapter.client_context)
        manager = PluginManager(oauth_host.app, core_services,
            trusted_plugins={"servers-manager"}, csrf_protector=SessionCSRF())
        write_policies = {
            "server.create": self.AssistantActionPolicy("sensitive", "b" * 64),
            "database_service.create": self.AssistantActionPolicy("sensitive", "d" * 64),
            **{action["id"]: self.AssistantActionPolicy("none", "c" * 64)
               for action in read_declarations},
        }
        manager.discover([self.PluginSource(candidate_manifest, CandidateWritePlugin,
            assistant_action_catalog_enabled=True,
            port_keys=("core.account_context",),
            assistant_action_confirmation_policies=write_policies)])
        self.assertEqual(manager.activate(["servers-manager"])["servers-manager"], "enabled")
        self.assertIn("servers-manager.server.create", manager.assistant_actions)
        self.assertIn("servers-manager.server.create", manager.assistant_action_handlers)
        oauth_host.app.extensions["47flare.plugin_manager"] = manager
        oauth_host.adapter.plugin_manager = manager
        oauth_host.adapter.authorization.plugin_manager = manager
        policy = PluginResourceAuthorizationPolicy("servers-manager",
            "servers-manager.inventory", "account", {
                "read": ResourceOperationPolicy("servers-manager:inventory.read",
                    ("servers-manager:inventory.read",), ("GET",),
                    assistant_action_versions={
                        "servers-manager." + action["id"]: action["version"]
                        for action in read_declarations}),
                "create": ResourceOperationPolicy("servers-manager:inventory.write",
                    ("servers-manager:inventory.write",), ("POST",),
                    max_ttl_seconds=300,
                    assistant_action_versions={
                        "servers-manager.server.create": "1.0.0",
                        "servers-manager.database_service.create": "1.0.0"}),
            })

        class ProviderIdentity:
            @staticmethod
            def current_identity():
                from flask import session
                return (Identity("admin-1", None, "superadmin", True)
                        if session.get("standalone_session_version") == 7 else None)

        provider = SQLiteResourceAuthorizationProvider(
            Path(oauth_host.root) / "servers-manager-resource-auth.sqlite3",
            policies={"servers-manager": policy}, identity=ProviderIdentity(),
            account_context_resolver=lambda account: ClientContext(account, account, True),
            account_is_active=lambda account: account in {"account-a", "account-b"},
            services_for_account=lambda account: ([{"id": "synthetic-service",
                "plugin_id": "servers-manager", "service_key": "servers-manager.inventory",
                "status": "active", "catalog_status": "active"}]
                if account in {"account-a", "account-b"} else []),
            service_is_active=lambda account, service, plugin: (
                account in {"account-a", "account-b"} and service == "synthetic-service"
                and plugin == "servers-manager"),
            plugin_is_active=lambda plugin: manager.states.get(plugin) == "enabled",
            resource_is_active=lambda **_values: False,
            admin_authorize=lambda identity, context, _policy, _operation, _resource: (
                oauth_host.local_authorization.authorize_admin_subject(
                    identity.subject_id, 7, type("Request", (), {
                        "permission": "admin:resources:authorize",
                        "client": context})()).allowed),
            admin_authorization_is_live=lambda **_values: False,
            assistant_action_admin_authorization_is_live=lambda **values: (
                values["actor_id"] == "admin-1" and values["session_version"] == 7
                and values["account_id"] in {"account-a", "account-b"}
                and oauth_host.auth_store.get_active_admin("admin-1").get(
                    "session_version") == 7),
            plugin_permission_is_declared=lambda plugin, permission: (
                plugin == "servers-manager" and permission in permissions),
            audit=lambda event, fields: oauth_host.audit.emit(event, fields),
            oauth_family_is_active=lambda family, client: (
                oauth_host.adapter.oauth_store.family_is_active(family, client)))
        oauth_host.adapter.resource_authorization = provider
        oauth_host.adapter.oauth_store.assistant_action_family_revoker = (
            provider.revoke_assistant_action_family_internal)
        oauth_host.adapter.configure_action_runtime(oauth_host.root, b"w" * 32)

        issuer = "https://core.test"
        sys.path.insert(0, str(core_path / "plugins" / "mission_control_mcp" / "src"))
        from mission_control_mcp.server import CoreTokenVerifier, Settings, create_server
        from mission_control_mcp.action_protocol import action_tool_name
        import httpx2
        from mcp import Client
        from mcp.client.auth import AuthorizationCodeResult, OAuthClientProvider
        from mcp.client.streamable_http import streamable_http_client
        from mcp.server.auth.provider import AccessToken
        from mcp.server.transport_security import TransportSecuritySettings
        from mcp.shared.auth import OAuthClientMetadata
        from pydantic import AnyUrl
        from starlette.middleware.wsgi import WSGIMiddleware

        settings = Settings(public_url=issuer, core_url=issuer, issuer_url=issuer,
                            introspection_secret="i" * 40)

        class LiveCoreActions:
            async def list_actions(_self):
                access = get_access_token()
                response = oauth_host.client.get("/oauth/mcp/v1/actions",
                    headers={"Authorization": "Bearer " + access.token})
                if response.status_code != 200:
                    raise AssertionError("Core action catalog was unavailable")
                actions = response.get_json()["actions"]
                if not any(row.get("id") == "servers-manager.server.create"
                           for row in actions):
                    raise AssertionError("Core action catalog omitted server.create: " +
                                         repr([row.get("id") for row in actions]))
                return actions
            async def call_action(_self, action_id, arguments):
                access = get_access_token()
                response = oauth_host.client.post("/oauth/mcp/v1/actions/" + action_id,
                    headers={"Authorization": "Bearer " + access.token}, json=arguments)
                return response.get_json()
            async def execute_approved(_self, operation_id):
                access = get_access_token()
                response = oauth_host.client.post(
                    "/oauth/mcp/v1/actions/execute-approved",
                    headers={"Authorization": "Bearer " + access.token},
                    json={"operation_id": operation_id})
                return response.get_json()

        server = create_server(settings, action_client=LiveCoreActions())
        mcp_app = server.streamable_http_app(transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["core.test"], allowed_origins=[issuer]))
        flask_app = WSGIMiddleware(oauth_host.app)
        async def combined(scope, receive, send):
            if scope["type"] == "http" and scope.get("path") == "/mcp":
                await mcp_app(scope, receive, send)
            else:
                await flask_app(scope, receive, send)

        class MemoryClientStorage:
            def __init__(_self):
                _self.tokens, _self.client_info = None, None
            async def get_tokens(_self): return _self.tokens
            async def set_tokens(_self, value): _self.tokens = value
            async def get_client_info(_self): return _self.client_info
            async def set_client_info(_self, value): _self.client_info = value

        state, storage = {}, MemoryClientStorage()

        async def verify_with_live_core(_verifier, token):
            response = oauth_host.client.post("/oauth/introspect", data={"token": token},
                headers={"Authorization": "Bearer " + "i" * 40})
            data = response.get_json(silent=True) or {}
            if response.status_code != 200 or data.get("active") is not True:
                return None
            return AccessToken(token=token, client_id=data["client_id"],
                scopes=data["scope"].split(), expires_at=data["exp"],
                resource=data["aud"], subject=data["sub"], claims=data)

        def oauth_provider():
            async def redirect_handler(url): state["authorize_url"] = url
            async def callback_handler():
                from urllib.parse import parse_qs, urlsplit
                query = parse_qs(urlsplit(state["authorize_url"]).query)
                params = {key: values[0] for key, values in query.items()}
                page = oauth_host.client.get("/oauth/authorize", query_string=params)
                self.assertEqual(page.status_code, 200)
                import re
                csrf = re.search(rb'name=csrf value="([^"]+)"', page.data).group(1).decode()
                consent = oauth_host.client.post("/oauth/authorize", data=dict(
                    params, csrf=csrf, decision="allow",
                    account_id=["account-a", "account-b"]))
                self.assertEqual(consent.status_code, 302)
                code = parse_qs(urlsplit(consent.headers["Location"]).query)["code"][0]
                return AuthorizationCodeResult(code=code, state=params["state"], iss=issuer)
            return OAuthClientProvider(server_url=settings.resource_uri,
                client_metadata=OAuthClientMetadata(client_name="Servers Manager write candidate",
                    redirect_uris=[AnyUrl("http://127.0.0.1:3434/callback")],
                    scope="mcp:read mcp:write"), storage=storage,
                redirect_handler=redirect_handler, callback_handler=callback_handler)

        create_parameters = {"fields": {
            "name": "Disposable MCP server", "description": "synthetic write test",
            "server_type": "physical", "status": "active",
            "environment": "development", "ownership": "internal"}}
        action_id = "servers-manager.server.create"
        key = "servers_manager_create_confirm_0001"
        from mcp.server.auth.middleware.auth_context import get_access_token
        from unittest.mock import patch
        import re

        def select_active_account(account_id):
            token_row = oauth_host.adapter.oauth_store.token(
                storage.tokens.access_token, "access")
            live_principal = oauth_host.adapter._live_principal(token_row)
            if live_principal is None:
                return False
            return oauth_host.adapter.action_store.select_oauth_account_context(
                family_id=live_principal.family_id,
                client_id=live_principal.client_id,
                actor_id=live_principal.identity.subject_id,
                session_version=live_principal.session_version,
                account_id=account_id,
                expires_at=int(__import__("time").time()) + 600)

        async def run_write_flow():
            async with mcp_app.router.lifespan_context(mcp_app):
                async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=combined),
                    base_url=issuer, auth=oauth_provider(), follow_redirects=False) as http_client:
                    transport = streamable_http_client(settings.resource_uri,
                                                       http_client=http_client)
                    async with Client(transport) as mcp_client:
                        self.assertTrue(select_active_account("account-a"))
                        tools = await mcp_client.list_tools()
                        tool_names = {tool.name for tool in tools.tools}
                        self.assertIn(action_tool_name(action_id), tool_names)
                        self.assertIn(action_tool_name(
                            "servers-manager.database_service.create"), tool_names)
                        for read_action_id in ("inventory.summary", "server.list",
                                               "hosting.list", "site.list", "inventory.search",
                                               "resource.get", "resource.relationships"):
                            self.assertIn(action_tool_name(
                                "servers-manager." + read_action_id), tool_names)
                        pending_result = await mcp_client.call_tool(action_tool_name(action_id), {
                            "parameters": create_parameters, "idempotency_key": key})
                        self.assertFalse(pending_result.is_error)
                        pending = json.loads(pending_result.content[0].text)
                        self.assertEqual(pending["status"], "awaiting_confirmation")
                        operation_id = pending["operation_id"]

                        confirm_path = "/dashboard/assistant-actions/" + operation_id + "/confirm"
                        confirm_page = oauth_host.client.get(confirm_path)
                        self.assertEqual(confirm_page.status_code, 200)
                        self.assertIn(b"Disposable MCP server", confirm_page.data)
                        csrf = re.search(rb'name="csrf" value="([^"]+)"',
                                         confirm_page.data).group(1).decode()
                        approved = oauth_host.client.post(confirm_path, data={"csrf": csrf})
                        self.assertEqual(approved.status_code, 303)

                        completed_result = await mcp_client.call_tool(
                            "assistant_actions_execute_approved", {"operation_id": operation_id})
                        self.assertFalse(completed_result.is_error,
                            (completed_result.content[0].text if completed_result.content else "no result")
                            + " handler=" + repr(handler_failures))
                        completed = json.loads(completed_result.content[0].text)
                        self.assertEqual(completed["status"], "completed")
                        local_id = completed["result"]["resource"]["local_id"]
                        self.assertEqual(completed["result"]["resource"]["name"],
                                         "Disposable MCP server")
                        self.assertEqual(completed["result"]["effects"],
                                         {"audit": "synced", "registry": "synced"},
                                         repr(effect_failures))
                        self.assertEqual(completed["result"]["operation_state"], "completed")
                        self.assertEqual(len([row for row in self.store.list_servers()
                                              if "account-a" in row.get("accounts", ())]), 1)
                        read_result = await mcp_client.call_tool(
                            action_tool_name("servers-manager.inventory.search"), {
                                "parameters": {"query": "Disposable MCP server"},
                                "idempotency_key": "servers_manager_read_after_create_0001"})
                        self.assertFalse(read_result.is_error,
                            (read_result.content[0].text if read_result.content else "no read result")
                            + " handler=" + repr(handler_failures))
                        read_payload = json.loads(read_result.content[0].text)
                        self.assertEqual(read_payload["status"], "completed")
                        self.assertEqual({row["name"] for row in
                                          read_payload["result"]["items"]},
                                         {"Disposable MCP server"})
                        search_item = read_payload["result"]["items"][0]
                        summary_result = await mcp_client.call_tool(
                            action_tool_name("servers-manager.inventory.summary"), {
                                "parameters": {},
                                "idempotency_key": "servers_manager_summary_action_0001"})
                        self.assertFalse(summary_result.is_error,
                            summary_result.content[0].text if summary_result.content else "no summary")
                        summary_payload = json.loads(summary_result.content[0].text)
                        self.assertEqual(summary_payload["status"], "completed")
                        self.assertEqual(next(row["count"] for row in
                            summary_payload["result"]["counts"]
                            if row["resource_type"] == "server"), 1)
                        detail_result = await mcp_client.call_tool(
                            action_tool_name("servers-manager.resource.get"), {
                                "parameters": {"resource_type": "server",
                                               "local_id": search_item["local_id"]},
                                "idempotency_key": "servers_manager_get_action_0001"})
                        self.assertFalse(detail_result.is_error,
                            detail_result.content[0].text if detail_result.content else "no detail")
                        detail_payload = json.loads(detail_result.content[0].text)
                        self.assertEqual(detail_payload["result"]["resource"]["local_id"],
                                         search_item["local_id"])
                        relationships_result = await mcp_client.call_tool(
                            action_tool_name("servers-manager.resource.relationships"), {
                                "parameters": {"resource_type": "server",
                                               "local_id": search_item["local_id"]},
                                "idempotency_key": "servers_manager_relationships_action_0001"})
                        self.assertFalse(relationships_result.is_error,
                            relationships_result.content[0].text if relationships_result.content
                            else "no relationships")
                        relationships_payload = json.loads(relationships_result.content[0].text)
                        self.assertEqual(relationships_payload["status"], "completed")
                        self.assertEqual(relationships_payload["result"]["resource"]["local_id"],
                                         search_item["local_id"])

                        self.assertTrue(select_active_account("account-b"))
                        search_b_result = await mcp_client.call_tool(
                            action_tool_name("servers-manager.inventory.search"), {
                                "parameters": {"query": "Disposable MCP server"},
                                "idempotency_key": "servers_manager_search_account_b_0001"})
                        self.assertFalse(search_b_result.is_error,
                            search_b_result.content[0].text if search_b_result.content
                            else "no account B search")
                        search_b_payload = json.loads(search_b_result.content[0].text)
                        self.assertEqual(search_b_payload["result"]["items"], [])
                        cross_account_detail = await mcp_client.call_tool(
                            action_tool_name("servers-manager.resource.get"), {
                                "parameters": {"resource_type": "server",
                                               "local_id": search_item["local_id"]},
                                "idempotency_key": "servers_manager_cross_account_get_0001"})
                        self.assertTrue(cross_account_detail.is_error)
                        self.assertTrue(select_active_account("account-a"))
                        core_retry = await mcp_client.call_tool(action_tool_name(action_id), {
                            "parameters": create_parameters, "idempotency_key": key})
                        core_retry_data = json.loads(core_retry.content[0].text)
                        self.assertFalse(core_retry.is_error)
                        self.assertEqual(core_retry_data["status"], "completed")
                        self.assertTrue(core_retry_data["replayed"])
                        self.assertRegex(core_retry_data["result_digest"], r"^[0-9a-f]{64}$")
                        self.assertEqual(len([row for row in self.store.list_servers()
                                              if "account-a" in row.get("accounts", ())]), 1)
                        db = sqlite3.connect(self.store.path)
                        try:
                            self.assertEqual(db.execute(
                                "SELECT COUNT(*) FROM assistant_action_receipts").fetchone()[0], 1)
                            self.assertEqual(db.execute(
                                "SELECT COUNT(*) FROM registry_outbox WHERE account_id='account-a' "
                                "AND server_id=?", (local_id,)).fetchone()[0], 0)
                            self.assertEqual(db.execute(
                                "SELECT COUNT(*) FROM registry_refs WHERE account_id='account-a' "
                                "AND server_id=?", (local_id,)).fetchone()[0], 1)
                            self.assertEqual(db.execute(
                                "SELECT COUNT(*) FROM audit_outbox").fetchone()[0], 0)
                        finally:
                            db.close()
                        audit_names = [event for event, _fields in oauth_host.audit.events]
                        for expected in ("servers-manager.resource.created",
                                         "assistant_action_confirmation_requested",
                                         "assistant_action_confirmation_approval_attempt",
                                         "assistant_action_started", "assistant_action_executed"):
                            self.assertIn(expected, audit_names)

                        db_service_parameters = {"fields": {
                            "name": "Disposable database service",
                            "engine": "mariadb", "engine_version": "10.11",
                            "status": "active", "environment": "development",
                            "ownership": "internal"}}
                        db_service_action_id = "servers-manager.database_service.create"
                        db_service_key = "servers_manager_db_service_create_0001"
                        db_service_pending_result = await mcp_client.call_tool(
                            action_tool_name(db_service_action_id), {
                                "parameters": db_service_parameters,
                                "idempotency_key": db_service_key})
                        self.assertFalse(db_service_pending_result.is_error,
                            db_service_pending_result.content[0].text
                            if db_service_pending_result.content else "no pending result")
                        db_service_pending = json.loads(
                            db_service_pending_result.content[0].text)
                        self.assertEqual(db_service_pending["status"], "awaiting_confirmation")
                        db_service_operation = db_service_pending["operation_id"]
                        db_service_confirm_path = (
                            "/dashboard/assistant-actions/" + db_service_operation + "/confirm")
                        db_service_confirm_page = oauth_host.client.get(db_service_confirm_path)
                        self.assertEqual(db_service_confirm_page.status_code, 200)
                        self.assertIn(b"Disposable database service", db_service_confirm_page.data)
                        db_service_csrf = re.search(rb'name="csrf" value="([^"]+)"',
                            db_service_confirm_page.data).group(1).decode()
                        self.assertEqual(oauth_host.client.post(db_service_confirm_path,
                            data={"csrf": db_service_csrf}).status_code, 303)
                        db_service_completed_result = await mcp_client.call_tool(
                            "assistant_actions_execute_approved",
                            {"operation_id": db_service_operation})
                        self.assertFalse(db_service_completed_result.is_error,
                            db_service_completed_result.content[0].text
                            if db_service_completed_result.content else "no db service result")
                        db_service_completed = json.loads(
                            db_service_completed_result.content[0].text)
                        self.assertEqual(db_service_completed["status"], "completed")
                        db_service_resource = db_service_completed["result"]["resource"]
                        self.assertEqual(db_service_resource["resource_type"],
                                         "database_service")
                        self.assertEqual(db_service_resource["name"],
                                         "Disposable database service")
                        self.assertEqual(db_service_completed["result"]["effects"],
                            {"audit": "synced", "registry": "synced"})
                        db_service_row = self.store.get_database_service(
                            db_service_resource["local_id"])
                        self.assertEqual(db_service_row["accounts"], ["account-a"])
                        self.assertEqual(db_service_row["registry_sync"], "synced")
                        db_service_retry = await mcp_client.call_tool(
                            action_tool_name(db_service_action_id), {
                                "parameters": db_service_parameters,
                                "idempotency_key": db_service_key})
                        self.assertFalse(db_service_retry.is_error,
                            db_service_retry.content[0].text
                            if db_service_retry.content else "no retry result")
                        db_service_retry_data = json.loads(
                            db_service_retry.content[0].text)
                        self.assertEqual(db_service_retry_data["status"], "completed")
                        self.assertTrue(db_service_retry_data["replayed"])
                        self.assertEqual(len([row for row in
                            self.store.list_database_services()
                            if row["name"] == "Disposable database service"]), 1)

                        key_expired = "servers_manager_create_expired_0001"
                        result = await mcp_client.call_tool(action_tool_name(action_id), {
                            "parameters": {"fields": {**create_parameters["fields"],
                                "name": "Expired candidate server"}},
                            "idempotency_key": key_expired})
                        expired_pending = json.loads(result.content[0].text)
                        expired_op = expired_pending["operation_id"]
                        db = sqlite3.connect(oauth_host.adapter.action_store.path)
                        try:
                            db.execute("UPDATE assistant_action_invocations SET expires_at=0 WHERE operation_id=?",
                                       (expired_op,))
                            db.commit()
                        finally:
                            db.close()
                        self.assertEqual(oauth_host.client.get(
                            "/dashboard/assistant-actions/" + expired_op + "/confirm").status_code, 404)
                        expired_execute = await mcp_client.call_tool(
                            "assistant_actions_execute_approved", {"operation_id": expired_op})
                        expired_data = json.loads(expired_execute.content[0].text)
                        self.assertEqual(expired_data["status"], "rejected")
                        self.assertEqual(len([row for row in self.store.list_servers()
                                              if "account-a" in row.get("accounts", ())]), 1)

                        key_revoked = "servers_manager_create_revoked_0001"
                        result = await mcp_client.call_tool(action_tool_name(action_id), {
                            "parameters": {"fields": {**create_parameters["fields"],
                                "name": "Revoked candidate server"}},
                            "idempotency_key": key_revoked})
                        revoked_pending = json.loads(result.content[0].text)
                        # Account-scoped list actions cover synthetic hosting
                        # and sites for A/B. They are inserted only after all
                        # write flows so their pending audit rows cannot affect
                        # any later mutation/outbox assertions.
                        server_b = self.store.create({
                            "name": "Synthetic B host", "description": "",
                            "server_type": "physical", "status": "active",
                            "environment": "development", "hostname": "",
                            "ip_address": "", "management_port": "",
                            "management_protocol": "", "operating_system": "",
                            "ssh_fingerprint": "", "ownership": "unspecified",
                        }, "account-b")
                        hosting_a = self.store.create_hosting({
                            "name": "Synthetic hosting A", "hosting_type": "shared",
                            "status": "active", "environment": "development"},
                            "server", local_id, "account-a")
                        hosting_b = self.store.create_hosting({
                            "name": "Synthetic hosting B", "hosting_type": "shared",
                            "status": "active", "environment": "development"},
                            "server", server_b["id"], "account-b")
                        self.store.create_site({"name": "Synthetic site A", "status": "active",
                            "environment": "development"}, hosting_a["id"], "account-a")
                        self.store.create_site({"name": "Synthetic site B", "status": "active",
                            "environment": "development"}, hosting_b["id"], "account-b")
                        for read_action_id, expected_a, expected_b in (
                                ("servers-manager.hosting.list", "Synthetic hosting A", "Synthetic hosting B"),
                                ("servers-manager.site.list", "Synthetic site A", "Synthetic site B")):
                            for account_id, own_name, foreign_name in (
                                    ("account-a", expected_a, expected_b),
                                    ("account-b", expected_b, expected_a)):
                                self.assertTrue(select_active_account(account_id))
                                listing = await mcp_client.call_tool(
                                    action_tool_name(read_action_id), {
                                        "parameters": {}, "idempotency_key":
                                            "servers_manager_" + read_action_id.rsplit(".", 1)[-1]
                                            + "_" + account_id + "_0001"})
                                self.assertFalse(listing.is_error,
                                    listing.content[0].text if listing.content else "no list result")
                                listing_data = json.loads(listing.content[0].text)
                                self.assertEqual({row["name"] for row in
                                    listing_data["result"]["items"]}, {own_name})
                                self.assertNotIn(foreign_name, listing.content[0].text)
                        self.assertTrue(select_active_account("account-a"))
                        server_listing = await mcp_client.call_tool(
                            action_tool_name("servers-manager.server.list"), {
                                "parameters": {}, "idempotency_key":
                                    "servers_manager_server_list_account_a_0001"})
                        self.assertFalse(server_listing.is_error,
                            server_listing.content[0].text if server_listing.content else "no server list")
                        self.assertEqual({row["name"] for row in
                            json.loads(server_listing.content[0].text)["result"]["items"]},
                            {"Disposable MCP server"})
                        self.assertTrue(select_active_account("account-b"))
                        server_listing_b = await mcp_client.call_tool(
                            action_tool_name("servers-manager.server.list"), {
                                "parameters": {}, "idempotency_key":
                                    "servers_manager_server_list_account_b_0001"})
                        self.assertEqual({row["name"] for row in
                            json.loads(server_listing_b.content[0].text)["result"]["items"]},
                            {"Synthetic B host"})
                        return revoked_pending["operation_id"], local_id

        with patch.object(CoreTokenVerifier, "verify_token", new=verify_with_live_core):
            revoked_op, local_id = __import__("asyncio").run(run_write_flow())
        token_row = oauth_host.adapter.oauth_store.token(
            storage.tokens.access_token, "access")
        oauth_host.adapter.oauth_store.revoke_family(token_row.family_id)
        self.assertEqual(oauth_host.client.get(
            "/dashboard/assistant-actions/" + revoked_op + "/confirm").status_code, 404)
        revoked_execute = oauth_host.client.post(
            "/oauth/mcp/v1/actions/execute-approved",
            headers={"Authorization": "Bearer " + storage.tokens.access_token},
            json={"operation_id": revoked_op})
        self.assertEqual(revoked_execute.status_code, 401)
        self.assertEqual(len([row for row in self.store.list_servers()
                              if "account-a" in row.get("accounts", ())]), 1)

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
        self.assertEqual(len(declarations), 32)
        resource_types = tuple(item["id"] for item in
            json.loads((Path(__file__).parents[1] / "servers_manager" /
                        "manifest.json").read_text(encoding="utf-8"))["resource_registry"]["types"])
        for declaration in declarations:
            parse_assistant_action(declaration, plugin_id="servers-manager",
                plugin_permissions=("servers-manager:inventory.write",
                    "servers-manager:inventory.archive", "servers-manager:inventory.associate"),
                plugin_resource_types=resource_types)
        self.assertFalse(json.loads((Path(__file__).parents[1] / "servers_manager" /
                                    "manifest.json").read_text(encoding="utf-8")).get("assistant_actions"))


if __name__ == "__main__":
    unittest.main()
