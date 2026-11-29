import asyncio
import time
import unittest
from unittest.mock import patch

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


if __name__ == "__main__":
    unittest.main()
