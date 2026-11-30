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

    def test_sdk_server_registers_exactly_five_read_tools(self):
        server = create_server(self.settings)
        tools = asyncio.run(server.list_tools())
        self.assertEqual(
            {tool.name for tool in tools},
            {"current_identity", "available_accounts", "available_services",
             "effective_permissions", "authorized_resources"},
        )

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

        mcp_server = create_server(self.settings)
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
                        return [tool.name for tool in tools.tools], result

        access_token = AccessToken(token="sdk-access-token", client_id="independent-sdk-client",
            scopes=["mcp:read"], expires_at=int(time.time()) + 600,
            resource=self.settings.resource_uri, subject="subject-1", claims={"iss": issuer})
        from unittest.mock import AsyncMock
        with patch("mission_control_mcp.server.CoreTokenVerifier.verify_token",
                   new=AsyncMock(return_value=access_token)), \
             patch("mission_control_mcp.server.CoreReadClient.call",
                   new=AsyncMock(return_value={"subject_id": "subject-1", "role": "client",
                                              "account_ids": ["account-a"]})):
            tool_names, result = asyncio.run(run_client())
        self.assertEqual(tool_names, ["current_identity", "available_accounts",
            "available_services", "effective_permissions", "authorized_resources"])
        self.assertFalse(result.is_error)
        self.assertEqual(client_storage.client_info.client_id, "independent-sdk-client")
        self.assertEqual(client_storage.tokens.access_token, "sdk-access-token")
        self.assertEqual(state["registration"].get("token_endpoint_auth_method", "none"), "none")
        self.assertEqual(state["token_form"]["grant_type"], "authorization_code")
        self.assertEqual(len(state["token_form"]["code_verifier"]), 128)


if __name__ == "__main__":
    unittest.main()
