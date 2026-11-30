import unittest
from urllib.error import HTTPError
from unittest.mock import patch

from mission_control_mcp.healthcheck import probe
from mission_control_mcp.server import Settings


class HealthcheckTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings(
            public_url="https://mc.47flare.com",
            core_url="https://core.47flare.com",
            issuer_url="https://mc.47flare.com",
            introspection_secret="test-secret-" * 4,
            host="192.168.1.100",
            port=18771,
        )

    def test_requires_oauth_resource_metadata_challenge(self):
        error = HTTPError(
            "http://192.168.1.100:18771/mcp", 401, "unauthorized",
            {"WWW-Authenticate": 'Bearer resource_metadata="https://mc.47flare.com/.well-known/oauth-protected-resource/mcp"'},
            None,
        )
        with patch("mission_control_mcp.healthcheck.urlopen", side_effect=error) as opened:
            self.assertTrue(probe(self.settings))
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, "http://192.168.1.100:18771/mcp")
        self.assertEqual(request.get_header("Host"), "mc.47flare.com")
        self.assertEqual(request.get_header("Origin"), "https://mc.47flare.com")

    def test_rejects_generic_unauthorized_response(self):
        error = HTTPError("http://internal/mcp", 401, "unauthorized", {"WWW-Authenticate": "Bearer"}, None)
        with patch("mission_control_mcp.healthcheck.urlopen", side_effect=error):
            self.assertFalse(probe(self.settings))


if __name__ == "__main__":
    unittest.main()
