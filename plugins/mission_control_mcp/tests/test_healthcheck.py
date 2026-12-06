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

    def test_systemd_start_timeout_covers_the_worst_case_probe_with_margin(self):
        from pathlib import Path
        import re

        healthcheck = Path(__file__).resolve().parents[1] / "src" / "mission_control_mcp" / "healthcheck.py"
        source = healthcheck.read_text(encoding="utf-8")
        timeout_match = re.search(r"urlopen\(request, timeout=([\d.]+)\)", source)
        attempts_match = re.search(r"probe\(settings, attempts=(\d+), delay=([\d.]+)\)", source)
        self.assertIsNotNone(timeout_match)
        self.assertIsNotNone(attempts_match)
        probe_seconds = (int(attempts_match.group(1)) * float(timeout_match.group(1))
                         + (int(attempts_match.group(1)) - 1) * float(attempts_match.group(2)))
        service = (Path(__file__).resolve().parents[3] / "deploy" / "mcp" /
                   "47flare-mission-control-mcp.service").read_text(encoding="utf-8")
        match = re.search(r"^TimeoutStartSec=(\d+)s$", service, re.MULTILINE)
        self.assertIsNotNone(match)
        timeout = float(match.group(1))
        self.assertEqual(probe_seconds, 69.5)
        self.assertGreaterEqual(timeout, probe_seconds + 15.0)
        self.assertIn("ExecStartPost=", service)

    def test_mcp_starts_after_and_is_bound_to_firewall(self):
        from pathlib import Path

        service = (Path(__file__).resolve().parents[3] / "deploy" / "mcp" /
                   "47flare-mission-control-mcp.service").read_text(encoding="utf-8")
        self.assertIn("47flare-core-standalone-firewall.service", service.split("[Service]", 1)[0])
        self.assertIn("After=network-online.target 47flare-core-standalone-firewall.service 47flare-core-standalone.service", service)
        self.assertIn("Requires=47flare-core-standalone-firewall.service", service)
        self.assertIn("BindsTo=47flare-core-standalone-firewall.service", service)
        self.assertIn("PartOf=47flare-core-standalone-firewall.service", service)


if __name__ == "__main__":
    unittest.main()
