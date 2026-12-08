import asyncio
import os
from urllib.parse import parse_qs, urlsplit
import time
import unittest
from unittest.mock import patch

import httpx2
from mcp import Client
from mcp.client.auth import AuthorizationCodeResult, OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.server.auth.provider import AccessToken
from mcp.shared.auth import OAuthClientMetadata, OAuthToken
from pydantic import AnyUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from mcp.server.transport_security import TransportSecuritySettings

from mission_control_mcp.server import CoreTokenVerifier, Settings, create_server
from mission_control_mcp.action_protocol import action_tool_name


class _ActionClient:
    def __init__(self, actions=(), result=None):
        self.actions = list(actions)
        self.result = result or {"status": "completed", "correlation_id": "a" * 32,
                                 "result": {"synthetic": True}}
        self.calls = []

    async def list_actions(self):
        return self.actions

    async def call_action(self, action_id, arguments):
        self.calls.append((action_id, arguments))
        return self.result

    async def execute_approved(self, operation_id):
        self.calls.append(("approved", operation_id))
        return self.result


class _ActionHTTPResponse:
    status_code = 200

    def __init__(self, value):
        self.value = value

    def json(self):
        return self.value


class _ActionHTTPClient:
    def __init__(self, response, captured):
        self.response = response
        self.captured = captured

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def request(self, method, url, *, json, headers):
        self.captured.update(method=method, url=url, payload=json, headers=headers)
        return self.response


def _synthetic_action(scope="account"):
    action = {
        "id": "disposable-manager.inventory.summary",
        "name": {"pt": "Resumo sintético", "en": "Synthetic summary"},
        "description": {"pt": "Lê um resumo descartável", "en": "Reads a disposable summary"},
        "result": {"pt": "Resumo", "en": "Summary"},
        "version": "1.0.0", "scope": scope,
        "resource_type": "disposable-manager.item" if scope == "resource" else None,
        "risk": "low", "effect": "read", "operation": "read",
        "service": "disposable-manager.inventory", "oauth_scope": "mcp:read",
        "confirmation_required": False,
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "minLength": 1, "maxLength": 40}},
            "required": ["query"]},
    }
    return action


class _Response:
    status_code = 200

    def __init__(self, payload):
        self.payload = payload

    def json(self):
        return self.payload


class _Client:
    def __init__(self, response, captured):
        self.response = response
        self.captured = captured

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def post(self, url, *, data, headers):
        self.captured.update(url=url, data=data, headers=headers)
        return self.response


class _MemoryOAuthStorage:
    def __init__(self):
        self.tokens = None
        self.client_info = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client_info

    async def set_client_info(self, client_info):
        self.client_info = client_info


class MissionControlMCPTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings(
            public_url="https://mcp.example.test",
            core_url="https://core.example.test",
            issuer_url="https://core.example.test",
            introspection_secret="test-secret-" * 4,
        )

    def test_sdk_server_registers_scoped_search_tools(self):
        server = create_server(self.settings, action_client=_ActionClient())
        self.assertEqual(server.version, "0.4.0")
        tools = asyncio.run(server.list_tools())
        self.assertEqual(
            {tool.name for tool in tools},
            {"current_identity", "available_accounts", "available_services",
             "effective_permissions", "authorized_resources", "search_resources",
             "resolve_resource_reference"},
        )
        by_name = {tool.name: tool for tool in tools}
        for name in ("available_services", "effective_permissions", "authorized_resources"):
            self.assertNotIn("account_id", by_name[name].input_schema["properties"])
        self.assertIn("resource_type", by_name["authorized_resources"].input_schema["properties"])
        self.assertIn("permission", by_name["authorized_resources"].input_schema["properties"])

    def test_account_search_tool_is_hidden_without_admin_scope(self):
        from mcp.server.auth.provider import AccessToken
        server = create_server(self.settings, action_client=_ActionClient())
        token = AccessToken(token="synthetic", client_id="client", scopes=["mcp:read"],
            expires_at=int(time.time()) + 600, resource=self.settings.resource_uri,
            subject="subject", claims={})
        with patch("mission_control_mcp.server.get_access_token", return_value=token):
            names = {tool.name for tool in asyncio.run(server.list_tools())}
        self.assertNotIn("search_accounts", names)
        self.assertNotIn("account_entitlements", names)

        token.scopes = ["mcp:read", "mcp:admin"]
        with patch("mission_control_mcp.server.get_access_token", return_value=token):
            names = {tool.name for tool in asyncio.run(server.list_tools())}
        self.assertIn("search_accounts", names)
        self.assertIn("account_entitlements", names)

    def test_scoped_search_tools_forward_only_declared_arguments(self):
        server = create_server(self.settings, action_client=_ActionClient())
        calls = []

        async def fake_call(_core, tool, arguments):
            calls.append((tool, arguments))
            if tool == "account_entitlements":
                return []
            return {"items": [], "next_cursor": None}

        with patch("mission_control_mcp.server.CoreReadClient.call", new=fake_call):
            asyncio.run(server.call_tool("account_entitlements", {}))
            asyncio.run(server.call_tool("search_accounts", {
                "query": "Patricia", "page_size": 10, "cursor": "0"}))
            asyncio.run(server.call_tool("search_resources", {
                "resource_type": "domain", "permission": "domain-watcher:view",
                "query": "example", "page_size": 5, "cursor": "opaque",
                "service_id": "domain-watcher.domains"}))
            asyncio.run(server.call_tool("resolve_resource_reference", {
                "resource_type": "domain", "permission": "domain-watcher:view",
                "reference": "example.test", "service_id": "domain-watcher.domains"}))

        self.assertEqual(calls, [
            ("account_entitlements", {}),
            ("search_accounts", {"query": "Patricia", "page_size": 10, "cursor": "0"}),
            ("search_resources", {"resource_type": "domain",
                "permission": "domain-watcher:view", "query": "example", "page_size": 5,
                "cursor": "opaque", "service_id": "domain-watcher.domains"}),
            ("resolve_resource_reference", {"resource_type": "domain",
                "permission": "domain-watcher:view", "reference": "example.test",
                "service_id": "domain-watcher.domains"}),
        ])

    def test_static_read_tools_never_send_model_selected_account_id(self):
        server = create_server(self.settings, action_client=_ActionClient())
        calls = []

        async def fake_call(_core, tool, arguments):
            calls.append((tool, arguments))
            return []

        with patch("mission_control_mcp.server.CoreReadClient.call", new=fake_call):
            asyncio.run(server.call_tool("available_services", {}))
            asyncio.run(server.call_tool("effective_permissions", {}))
            asyncio.run(server.call_tool("authorized_resources", {
                "resource_type": "database", "permission": "sql-manager:view"}))
            asyncio.run(server.call_tool("account_entitlements", {}))
            asyncio.run(server.call_tool("search_resources", {
                "resource_type": "database", "permission": "sql-manager:view",
                "query": "billing"}))
            asyncio.run(server.call_tool("resolve_resource_reference", {
                "resource_type": "database", "permission": "sql-manager:view",
                "reference": "billing"}))
        self.assertEqual(calls, [
            ("available_services", {}), ("effective_permissions", {}),
            ("authorized_resources", {
                "resource_type": "database", "permission": "sql-manager:view"}),
            ("account_entitlements", {}),
            ("search_resources", {"resource_type": "database",
                "permission": "sql-manager:view", "query": "billing",
                "page_size": 20, "cursor": None, "service_id": None}),
            ("resolve_resource_reference", {"resource_type": "database",
                "permission": "sql-manager:view", "reference": "billing",
                "service_id": None}),
        ])

    def test_dynamic_catalog_call_uses_exact_authorized_action_and_envelope(self):
        action = _synthetic_action()
        action["parameters"]["properties"]["operator_note"] = {
            "type": "string", "minLength": 1, "maxLength": 80, "writeOnly": True}
        action_client = _ActionClient([action], result={
            "status": "completed", "correlation_id": "a" * 32,
            "result": {"created": True}})
        server = create_server(self.settings, action_client=action_client)
        tools = asyncio.run(server.list_tools())
        dynamic = next(tool for tool in tools
                       if tool.name == action_tool_name("disposable-manager.inventory.summary"))
        self.assertNotIn("target_account_id", dynamic.input_schema["properties"])
        self.assertIs(dynamic.input_schema["properties"]["parameters"]["properties"]
                      ["operator_note"]["writeOnly"], True)
        sentinel = "SYNTH_WRITEONLY_MCP_OUT_80ac"
        payload = {"parameters": {"query": "synthetic", "operator_note": sentinel},
                   "idempotency_key": "synthetic-key-0001"}
        result = asyncio.run(server.call_tool(dynamic.name, payload))
        self.assertFalse(result.is_error)
        self.assertNotIn(sentinel, repr(result))
        self.assertEqual(action_client.calls, [
            ("disposable-manager.inventory.summary", payload)])

    def test_completion_tool_is_visible_only_when_catalog_has_confirmable_action(self):
        action = _synthetic_action()
        action.update({"effect": "write", "operation": "create",
                       "oauth_scope": "mcp:write", "confirmation_required": True})
        server = create_server(self.settings, action_client=_ActionClient([action]))
        tools = asyncio.run(server.list_tools())
        self.assertIn("assistant_actions_execute_approved", {tool.name for tool in tools})

    def test_confirmed_action_round_trip_uses_core_operation_handle_only(self):
        action = _synthetic_action()
        action.update({"effect": "write", "operation": "create",
                       "risk": "critical", "oauth_scope": "mcp:admin",
                       "confirmation_required": True})
        operation_id = "b" * 32

        class ConfirmingActionClient(_ActionClient):
            async def call_action(_self, action_id, arguments):
                _self.calls.append((action_id, arguments))
                return {"status": "awaiting_confirmation",
                        "correlation_id": "a" * 32, "operation_id": operation_id}

            async def execute_approved(_self, requested_operation_id):
                _self.calls.append(("approved", requested_operation_id))
                return {"status": "completed", "correlation_id": "c" * 32,
                        "result": {"synthetic": True}}

        action_client = ConfirmingActionClient([action])
        server = create_server(self.settings, action_client=action_client)
        tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
        action_name = action_tool_name(action["id"])
        self.assertIn(action_name, tools)
        self.assertIn("assistant_actions_execute_approved", tools)
        self.assertNotIn("account_id", tools[action_name].input_schema["properties"])
        self.assertNotIn("target_account_id", tools[action_name].input_schema["properties"])
        self.assertEqual(
            tools["assistant_actions_execute_approved"].input_schema["properties"],
            {"operation_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"}},
        )

        requested = asyncio.run(server.call_tool(action_name, {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "synthetic-confirmation-01",
        }))
        self.assertFalse(requested.is_error)
        self.assertEqual(requested.structured_content["status"], "awaiting_confirmation")
        self.assertEqual(requested.structured_content["operation_id"], operation_id)
        self.assertEqual(requested.structured_content["confirmation_path"],
            f"/dashboard/assistant-actions/{operation_id}/confirm")

        completed = asyncio.run(server.call_tool("assistant_actions_execute_approved",
                                                  {"operation_id": operation_id}))
        self.assertFalse(completed.is_error)
        self.assertEqual(completed.structured_content["status"], "completed")
        self.assertEqual(action_client.calls, [
            (action["id"], {"parameters": {"query": "synthetic"},
                             "idempotency_key": "synthetic-confirmation-01"}),
            ("approved", operation_id),
        ])

    def test_action_removed_from_live_catalog_cannot_be_called(self):
        from mcp.server.mcpserver.exceptions import ToolError

        action = _synthetic_action()
        action_client = _ActionClient([action])
        server = create_server(self.settings, action_client=action_client)
        tool_name = action_tool_name(action["id"])
        self.assertIn(tool_name, {tool.name for tool in asyncio.run(server.list_tools())})

        action_client.actions.clear()
        with self.assertRaisesRegex(ToolError, "Unknown tool"):
            asyncio.run(server.call_tool(tool_name, {
                "parameters": {"query": "synthetic"},
                "idempotency_key": "synthetic-catalog-revoked-01",
            }))
        self.assertEqual(action_client.calls, [])

    def test_verifier_introspects_every_token_and_checks_issuer_audience_scope(self):
        payload = {
            "active": True,
            "iss": self.settings.issuer_url,
            "aud": self.settings.resource_uri,
            "client_id": "registered-client",
            "sub": "subject-1",
            "scope": "mcp:read",
            "exp": int(time.time()) + 120,
        }
        captured = {}
        verifier = CoreTokenVerifier(self.settings)
        with patch("mission_control_mcp.server.httpx2.AsyncClient",
                   side_effect=lambda **kwargs: _Client(_Response(payload), captured)):
            token = asyncio.run(verifier.verify_token("opaque-access-token"))
        self.assertIsNotNone(token)
        self.assertEqual(token.resource, self.settings.resource_uri)
        self.assertEqual(captured["url"], self.settings.introspection_endpoint)
        self.assertEqual(captured["data"], {"token": "opaque-access-token"})
        self.assertEqual(captured["headers"]["Authorization"],
                         "Bearer " + self.settings.introspection_secret)

        for field, value in (("iss", "https://attacker.example"),
                             ("aud", "https://other.example/mcp"),
                             ("scope", "profile"),
                             ("active", False)):
            denied = dict(payload, **{field: value})
            with patch("mission_control_mcp.server.httpx2.AsyncClient",
                       side_effect=lambda **kwargs: _Client(_Response(denied), {})):
                self.assertIsNone(asyncio.run(verifier.verify_token("opaque-access-token")))

    def test_verifier_rejects_malformed_or_expired_tokens(self):
        verifier = CoreTokenVerifier(self.settings)
        self.assertIsNone(asyncio.run(verifier.verify_token("bad\ntoken")))
        payload = {
            "active": True, "iss": self.settings.issuer_url,
            "aud": self.settings.resource_uri, "client_id": "client",
            "sub": "subject", "scope": "mcp:read", "exp": int(time.time()) - 1,
        }
        with patch("mission_control_mcp.server.httpx2.AsyncClient",
                   side_effect=lambda **kwargs: _Client(_Response(payload), {})):
            self.assertIsNone(asyncio.run(verifier.verify_token("expired-token")))

    def test_environment_requires_https_origins_and_validates_allowed_origins(self):
        values = {"MCP_PUBLIC_URL": "https://mcp.example.test",
            "MCP_CORE_URL": "https://core.example.test",
            "MCP_OAUTH_ISSUER": "https://core.example.test",
            "MCP_INTROSPECTION_SECRET": "s" * 40,
            "MCP_ALLOWED_ORIGINS": "https://client.example.test"}
        with patch.dict(os.environ, values, clear=True):
            settings = Settings.from_environment()
        self.assertEqual(settings.allowed_origins, ("https://client.example.test",))
        with patch.dict(os.environ, dict(values, MCP_PUBLIC_URL=
                "https://mcp.example.test/nested"), clear=True):
            with self.assertRaisesRegex(ValueError, "MCP_PUBLIC_URL_must_be_https_origin"):
                Settings.from_environment()
        with patch.dict(os.environ, dict(values, MCP_ALLOWED_ORIGINS=
                "http://client.example.test"), clear=True):
            with self.assertRaisesRegex(ValueError, "MCP_ALLOWED_ORIGINS_must_be_https_origins"):
                Settings.from_environment()

    def test_core_action_client_uses_current_bearer_and_normalized_core_envelopes(self):
        from mission_control_mcp.server import CoreActionClient

        captured = {}
        client = CoreActionClient(self.settings)
        access = AccessToken(token="synthetic-bearer", client_id="client",
            scopes=["mcp:read", "mcp:write"], expires_at=int(time.time()) + 600,
            resource=self.settings.resource_uri, subject="subject", claims={})
        payload = {"status": "ok", "correlation_id": "c" * 32, "actions": []}
        with patch("mission_control_mcp.server.get_access_token", return_value=access), \
             patch("mission_control_mcp.server.httpx2.AsyncClient",
                   side_effect=lambda **kwargs: _ActionHTTPClient(
                       _ActionHTTPResponse(payload), captured)):
            result = asyncio.run(client.list_actions())
        self.assertEqual(result, [])
        self.assertEqual(captured["method"], "GET")
        self.assertEqual(captured["url"], self.settings.core_action_endpoint)
        self.assertEqual(captured["headers"]["Authorization"], "Bearer synthetic-bearer")
        self.assertEqual(captured["payload"], None)

    def test_independent_mcp_python_oauth_client_discovers_registers_and_retries(self):
        """Exercise the published MCP SDK OAuth client flow over its standard HTTP hooks."""
        issuer = self.settings.issuer_url
        state = {}
        client_storage = _MemoryOAuthStorage()

        async def protected_resource(_request: Request):
            return JSONResponse({"resource": self.settings.resource_uri,
                "authorization_servers": [issuer], "scopes_supported": ["mcp:read"],
                "bearer_methods_supported": ["header"]})

        async def authorization_metadata(_request: Request):
            return JSONResponse({"issuer": issuer,
                "authorization_endpoint": issuer + "/oauth/authorize",
                "token_endpoint": issuer + "/oauth/token",
                "registration_endpoint": issuer + "/oauth/register",
                "revocation_endpoint": issuer + "/oauth/revoke",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["none"],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["mcp:read"],
                "client_id_metadata_document_supported": False})

        async def register(request: Request):
            state["registration"] = await request.json()
            return JSONResponse({"client_id": "independent-sdk-client",
                "client_name": state["registration"].get("client_name"),
                "redirect_uris": state["registration"]["redirect_uris"],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"]}, status_code=201)

        async def token(request: Request):
            form = await request.form()
            state["token_form"] = dict(form)
            return JSONResponse({"access_token": "sdk-access-token",
                "refresh_token": "sdk-refresh-token", "token_type": "Bearer",
                "expires_in": 600, "scope": "mcp:read"})

        action_client = _ActionClient([_synthetic_action()],
            result={"status": "completed", "correlation_id": "b" * 32,
                    "result": {"synthetic": True}})
        mcp_server = create_server(self.settings, action_client=action_client)
        mcp_app = mcp_server.streamable_http_app(transport_security=
            TransportSecuritySettings(enable_dns_rebinding_protection=True,
                allowed_hosts=["mcp.example.test", "mcp.example.test:*"],
                allowed_origins=["https://mcp.example.test"]))
        app = Starlette(routes=[
            Route("/.well-known/oauth-protected-resource/mcp", protected_resource),
            Route("/.well-known/oauth-protected-resource", protected_resource),
            Route("/.well-known/oauth-authorization-server", authorization_metadata),
            Route("/oauth/register", register, methods=["POST"]),
            Route("/oauth/token", token, methods=["POST"]),
            Mount("/", app=mcp_app),
        ])

        async def run_client():
            async def redirect_handler(url: str):
                state["authorize_url"] = url

            async def callback_handler():
                query = parse_qs(urlsplit(state["authorize_url"]).query)
                return AuthorizationCodeResult(code="synthetic-code",
                    state=query["state"][0], iss=issuer)

            provider = OAuthClientProvider(
                server_url=self.settings.resource_uri,
                client_metadata=OAuthClientMetadata(client_name="Independent MCP SDK",
                    redirect_uris=[AnyUrl("http://127.0.0.1:3333/callback")],
                    scope="mcp:read"), storage=client_storage,
                redirect_handler=redirect_handler, callback_handler=callback_handler)
            async with mcp_app.router.lifespan_context(mcp_app):
                async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app),
                        base_url=self.settings.public_url, auth=provider,
                        follow_redirects=False) as http_client:
                    transport = streamable_http_client(self.settings.resource_uri,
                                                       http_client=http_client)
                    async with Client(transport) as client:
                        tools = await client.list_tools()
                        result = await client.call_tool("current_identity", {})
                        action_result = await client.call_tool(
                            action_tool_name("disposable-manager.inventory.summary"), {
                                "parameters": {"query": "synthetic"},
                                "idempotency_key": "synthetic-key-0001"})
                        return [tool.name for tool in tools.tools], result, action_result

        access_token = AccessToken(token="sdk-access-token", client_id="independent-sdk-client",
            scopes=["mcp:read"], expires_at=int(time.time()) + 600,
            resource=self.settings.resource_uri, subject="subject-1", claims={"iss": issuer})
        from unittest.mock import AsyncMock
        with patch("mission_control_mcp.server.CoreTokenVerifier.verify_token",
                   new=AsyncMock(return_value=access_token)), \
             patch("mission_control_mcp.server.CoreReadClient.call",
                   new=AsyncMock(return_value={"role": "client",
                                              "account_selected": True})):
            tool_names, result, action_result = asyncio.run(run_client())
        self.assertEqual(tool_names, ["current_identity", "available_accounts",
            "available_services", "effective_permissions", "authorized_resources",
            "search_resources", "resolve_resource_reference",
            action_tool_name("disposable-manager.inventory.summary")])
        self.assertFalse(result.is_error)
        self.assertNotIn("subject_id", result.content[0].text)
        self.assertNotIn("account_ids", result.content[0].text)
        self.assertFalse(action_result.is_error)
        self.assertIn('"synthetic":true', action_result.content[0].text)
        self.assertEqual(action_client.calls[0][0], "disposable-manager.inventory.summary")
        self.assertEqual(client_storage.client_info.client_id, "independent-sdk-client")
        self.assertEqual(client_storage.tokens.access_token, "sdk-access-token")
        self.assertEqual(state["registration"].get("token_endpoint_auth_method", "none"), "none")
        self.assertEqual(state["token_form"]["grant_type"], "authorization_code")
        self.assertEqual(len(state["token_form"]["code_verifier"]), 128)


if __name__ == "__main__":
    unittest.main()
