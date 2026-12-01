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
        sys.path.insert(0, core_path)
        from core.assistant_actions import AssistantActionBroker
        from core.contracts import AuthorizationDecision, ClientContext, Identity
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
            approved_assistant_actions=approved)])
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

    def test_core_oauth_catalog_projects_to_mcp_tool_and_calls_plugin_handler(self):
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
        # These are host fixtures: both synthetic accounts have the same active
        # service/capability, while each plugin row remains account-scoped.
        oauth_host.store.has_permission = lambda _subject, account_id, permission, _resource=None: (
            account_id in {"account-a", "account-b"}
            and permission == "servers-manager:inventory.read")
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
            client_context=oauth_host.adapter.client_context)
        manager = PluginManager(oauth_host.app, core_services,
            trusted_plugins={"servers-manager"}, csrf_protector=SessionCSRF())
        manager.discover([self.PluginSource(self.manifest, CandidatePlugin,
            approved_assistant_actions=self.approved)])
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
        catalog = catalog_response.json["actions"]
        search_action = next(row for row in catalog
                             if row["id"] == "servers-manager.inventory.search")

        # Use the same Core→MCP schema/name projection and reverse lookup that
        # tools/list and tools/call use, then call the actual Core REST route.
        mcp_src = core_path / "plugins" / "mission_control_mcp" / "src"
        sys.path.insert(0, str(mcp_src))
        from mission_control_mcp.action_protocol import action_id_for_tool, action_to_mcp_tool
        tool = action_to_mcp_tool(search_action, locale="en")
        self.assertEqual(tool["annotations"]["readOnlyHint"], True)
        action_id = action_id_for_tool(tool["name"], catalog)
        self.assertEqual(action_id, search_action["id"])
        result_response = oauth_host.client.post(
            "/oauth/mcp/v1/actions/" + action_id, headers=bearer,
            json={"parameters": {"query": "synthetic"},
                  "idempotency_key": "servers_mcp_read_action_0001"})
        self.assertEqual(result_response.status_code, 200, result_response.get_json())
        self.assertEqual(result_response.json["status"], "completed")
        self.assertEqual({row["name"] for row in result_response.json["result"]["items"]},
                         {"Synthetic A only"})

        selected_b = oauth_host.adapter.action_store.select_oauth_account_context(
            family_id=principal.family_id, client_id=principal.client_id,
            actor_id=principal.identity.subject_id,
            session_version=principal.session_version,
            account_id="account-b", expires_at=int(__import__("time").time()) + 600)
        self.assertTrue(selected_b)
        result_b = oauth_host.client.post(
            "/oauth/mcp/v1/actions/" + action_id, headers=bearer,
            json={"parameters": {"query": "synthetic"},
                  "idempotency_key": "servers_mcp_read_action_0002"})
        self.assertEqual(result_b.status_code, 200, result_b.get_json())
        self.assertEqual({row["name"] for row in result_b.json["result"]["items"]},
                         {"Synthetic B only"})
        result_b_for_a = oauth_host.client.post(
            "/oauth/mcp/v1/actions/" + action_id, headers=bearer,
            json={"parameters": {"query": "Synthetic A only"},
                  "idempotency_key": "servers_mcp_read_action_0003"})
        self.assertEqual(result_b_for_a.json["result"]["items"], [])

        # Complete the MCP SDK tools/list -> tools/call journey against this
        # same Core composition and the same synthetic InventoryStore handlers.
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

        issuer = "https://core.test"
        settings = Settings(public_url=issuer, core_url=issuer, issuer_url=issuer,
                            introspection_secret="i" * 40)

        class LiveCoreActions:
            async def list_actions(_self):
                access = get_access_token()
                response = oauth_host.client.get("/oauth/mcp/v1/actions",
                    headers={"Authorization": "Bearer " + access.token})
                if response.status_code != 200:
                    raise AssertionError("Core action catalog was unavailable")
                return response.get_json()["actions"]

            async def call_action(_self, action_id, arguments):
                access = get_access_token()
                response = oauth_host.client.post("/oauth/mcp/v1/actions/" + action_id,
                    headers={"Authorization": "Bearer " + access.token}, json=arguments)
                return response.get_json()

            async def execute_approved(_self, _operation_id):
                raise AssertionError("A read action cannot require confirmation")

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
                _self.tokens = None
                _self.client_info = None
            async def get_tokens(_self): return _self.tokens
            async def set_tokens(_self, value): _self.tokens = value
            async def get_client_info(_self): return _self.client_info
            async def set_client_info(_self, value): _self.client_info = value

        provider_state = {}
        storage = MemoryClientStorage()

        async def verify_with_live_core(_verifier, token):
            response = oauth_host.client.post("/oauth/introspect", data={"token": token},
                headers={"Authorization": "Bearer " + "i" * 40})
            data = response.get_json(silent=True) or {}
            if response.status_code != 200 or data.get("active") is not True:
                return None
            return AccessToken(token=token, client_id=data["client_id"],
                scopes=data["scope"].split(), expires_at=data["exp"],
                resource=data["aud"], subject=data["sub"], claims=data)

        async def run_mcp_client():
            async def redirect_handler(url):
                provider_state["authorize_url"] = url

            async def callback_handler():
                from urllib.parse import parse_qs, urlsplit
                query = parse_qs(urlsplit(provider_state["authorize_url"]).query)
                authorize_params = {key: values[0] for key, values in query.items()}
                consent_page = oauth_host.client.get("/oauth/authorize",
                    query_string=authorize_params)
                self.assertEqual(consent_page.status_code, 200)
                csrf = __import__("re").search(
                    rb'name=csrf value="([^"]+)"', consent_page.data).group(1).decode()
                consent = oauth_host.client.post("/oauth/authorize", data=dict(
                    authorize_params, csrf=csrf, decision="allow",
                    account_id=["account-a"]))
                self.assertEqual(consent.status_code, 302)
                code = parse_qs(urlsplit(consent.headers["Location"]).query)["code"][0]
                return AuthorizationCodeResult(code=code,
                    state=authorize_params["state"], iss=issuer)

            provider = OAuthClientProvider(server_url=settings.resource_uri,
                client_metadata=OAuthClientMetadata(client_name="Servers Manager candidate",
                    redirect_uris=[AnyUrl("http://127.0.0.1:3434/callback")],
                    scope="mcp:read"), storage=storage,
                redirect_handler=redirect_handler, callback_handler=callback_handler)
            async with mcp_app.router.lifespan_context(mcp_app):
                async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=combined),
                    base_url=issuer, auth=provider, follow_redirects=False) as http_client:
                    transport = streamable_http_client(settings.resource_uri,
                                                       http_client=http_client)
                    async with Client(transport) as mcp_client:
                        tools = await mcp_client.list_tools()
                        tool_name = action_tool_name("servers-manager.inventory.search")
                        result = await mcp_client.call_tool(tool_name, {
                            "parameters": {"query": "synthetic"},
                            "idempotency_key": "servers_manager_mcp_call_0001"})
                        return [item.name for item in tools.tools], result

        from mcp.server.auth.middleware.auth_context import get_access_token
        from unittest.mock import patch
        with patch.object(CoreTokenVerifier, "verify_token", new=verify_with_live_core):
            names, mcp_result = __import__("asyncio").run(run_mcp_client())
        self.assertIn(action_tool_name("servers-manager.inventory.search"), names)
        self.assertFalse(mcp_result.is_error)
        self.assertIn("Synthetic A only", mcp_result.content[0].text)

    def test_write_action_confirmation_execution_receipt_replay_and_revocation(self):
        """Use a disposable server row through the full Core/MCP write journey."""
        import sqlite3

        core_path = Path(os.environ["ATLAS_ASSISTANT_ACTIONS_CORE"])
        sys.path.insert(0, str(core_path / "tests"))
        from test_core_external_oauth import CoreExternalOAuthTests
        from core.contracts import CoreServices, Identity
        from core.csrf import SessionCSRF
        from core.plugins import PluginManager
        from servers_manager.assistant_actions import action_declarations

        oauth_host = CoreExternalOAuthTests(
            "test_client_write_confirmation_and_execution_revalidate_live_oauth_context")
        oauth_host.setUp()
        self.addCleanup(oauth_host.tearDown)
        oauth_host.store.has_permission = lambda _subject, account_id, permission, _resource=None: (
            account_id == "account-a" and permission in {
                "servers-manager:inventory.read", "servers-manager:inventory.write"})
        oauth_host.store.resource_service_id_for_key = lambda _account, _service, _plugin: "synthetic-service"
        oauth_host.store.resource_service_is_active = lambda _account, _service_id, _plugin: True

        declarations = [row for row in action_declarations()
            if row["id"] == "inventory.search"]
        create_declaration = next(row for row in mutation_action_declarations()
                                  if row["id"] == "server.create")
        declarations.append(create_declaration)
        permissions = ["servers-manager:inventory.read", "servers-manager:inventory.write"]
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
        candidate_handlers = build_read_action_handlers(SimpleNamespace(_store=self.store))
        create_handler = build_mutation_action_handlers(
            SimpleNamespace(_store=self.store))["server.create"]

        class CandidateWritePlugin:
            def register(_self, context):
                for permission in permissions:
                    context.add_permission(permission)
                context.register_assistant_action("inventory.search",
                    candidate_handlers["inventory.search"])
                context.register_assistant_action("server.create", create_handler)
            def initialize(_self, _context): pass
            def shutdown(_self, _context): pass

        core_services = CoreServices(
            identity=oauth_host.adapter.identity_service,
            authorization=oauth_host.adapter.authorization,
            audit=oauth_host.audit,
            client_context=oauth_host.adapter.client_context)
        manager = PluginManager(oauth_host.app, core_services,
            trusted_plugins={"servers-manager"}, csrf_protector=SessionCSRF())
        manager.discover([self.PluginSource(candidate_manifest, CandidateWritePlugin,
            approved_assistant_actions=("inventory.search", "server.create"))])
        self.assertEqual(manager.activate(["servers-manager"])["servers-manager"], "enabled")
        oauth_host.app.extensions["47flare.plugin_manager"] = manager
        oauth_host.adapter.plugin_manager = manager
        oauth_host.adapter.authorization.plugin_manager = manager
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
                return response.get_json()["actions"]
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
                    params, csrf=csrf, decision="allow", account_id=["account-a"]))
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

        async def run_write_flow():
            async with mcp_app.router.lifespan_context(mcp_app):
                async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=combined),
                    base_url=issuer, auth=oauth_provider(), follow_redirects=False) as http_client:
                    transport = streamable_http_client(settings.resource_uri,
                                                       http_client=http_client)
                    async with Client(transport) as mcp_client:
                        tools = await mcp_client.list_tools()
                        self.assertIn(action_tool_name(action_id),
                                      {tool.name for tool in tools.tools})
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
                        self.assertFalse(completed_result.is_error)
                        completed = json.loads(completed_result.content[0].text)
                        self.assertEqual(completed["status"], "completed")
                        local_id = completed["result"]["resource"]["local_id"]
                        self.assertEqual(completed["result"]["resource"]["name"],
                                         "Disposable MCP server")

                        # The plugin's own transaction receipt returns the exact
                        # prior row if the Core ever retries the handler operation.
                        replay = create_handler(parameters=create_parameters,
                            principal=SimpleNamespace(identity=Identity(
                                "user-1", None, "client", True)),
                            client=self.ClientContext("account-a", "account-a"),
                            resource_id=None, idempotency_key=key)
                        self.assertTrue(replay["replayed"])
                        self.assertEqual(replay["resource"]["local_id"], local_id)
                        self.assertEqual(len([row for row in self.store.list_servers()
                                              if "account-a" in row.get("accounts", ())]), 1)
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
                                "AND server_id=?", (local_id,)).fetchone()[0], 1)
                            self.assertEqual(db.execute(
                                "SELECT COUNT(*) FROM audit_outbox WHERE event='servers_manager_server_created' "
                                "AND fields_json LIKE ?", ("%" + local_id + "%",)).fetchone()[0], 1)
                        finally:
                            db.close()
                        audit_names = [event for event, _fields in oauth_host.audit.events]
                        for expected in ("assistant_action_confirmation_requested",
                                         "assistant_action_confirmation_approval_attempt",
                                         "assistant_action_started", "assistant_action_executed"):
                            self.assertIn(expected, audit_names)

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
