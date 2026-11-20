from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from core.application_gateway_proxy import create_proxy_app


class ApplicationGatewayProxyRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.files = {}
        for name in ("outbound-cert.pem", "outbound-key.pem", "host-ca.pem",
                     "secret.key", "server.pem", "server.key", "edge-ca.pem"):
            path = self.root / name
            path.write_text("synthetic test material", encoding="utf-8")
            self.files[name] = path
        self.config = {
            "format": 1,
            "gateway_id": "gateway-runtime-test",
            "host_authorize_url": "https://10.50.0.100:18771/application-gateway/v1",
            "target_upstreams": {"plugin.target": "http://127.0.0.1:18774"},
            "target_origins": {"plugin.target": "https://core.example.test"},
            "target_launch_origins": {"plugin.target": ["https://core.example.test"]},
            "target_base_paths": {"plugin.target": "/application-gateway/example"},
            "certificate": str(self.files["outbound-cert.pem"]),
            "private_key": str(self.files["outbound-key.pem"]),
            "host_ca": str(self.files["host-ca.pem"]),
            "session_secret_file": str(self.files["secret.key"]),
            "session_database": str(self.root / "gateway.sqlite3"),
            "request_timeout": 10,
            "bind": "10.50.0.100",
            "port": 18773,
            "server_certificate": str(self.files["server.pem"]),
            "server_private_key": str(self.files["server.key"]),
            "client_ca": str(self.files["edge-ca.pem"]),
            "authorized_client_sha256": ["a" * 64],
        }
        self.files["secret.key"].write_text("s" * 32, encoding="utf-8")

    def test_private_config_builds_fixed_path_proxy(self):
        path = self.root / "config.json"
        path.write_text(json.dumps(self.config), encoding="utf-8")
        app = create_proxy_app(path)
        self.assertIn("/application-gateway/example/health",
                      {rule.rule for rule in app.url_map.iter_rules()})
        self.assertEqual(app.config["SESSION_COOKIE_SECURE"], True)
        self.assertEqual(app.config["SESSION_COOKIE_PATH"],
                         "/application-gateway/example/")

    def test_public_or_loopback_listener_is_rejected(self):
        self.config["bind"] = "0.0.0.0"
        path = self.root / "config.json"
        path.write_text(json.dumps(self.config), encoding="utf-8")
        with self.assertRaises(RuntimeError):
            create_proxy_app(path)

    def test_optional_private_upstream_ca_is_validated_and_passed_to_runtime(self):
        ca = self.root / "upstream-ca.pem"
        ca.write_text("synthetic CA", encoding="utf-8")
        self.config["target_upstream_ca"] = {"plugin.target": str(ca)}
        path = self.root / "config.json"
        path.write_text(json.dumps(self.config), encoding="utf-8")
        app = create_proxy_app(path)
        self.assertEqual(app.extensions["47flare.application_gateway.target_upstream_ca"],
                         {"plugin.target": str(ca)})

    def test_upstream_ca_cannot_name_unknown_target(self):
        ca = self.root / "upstream-ca.pem"
        ca.write_text("synthetic CA", encoding="utf-8")
        self.config["target_upstream_ca"] = {"unknown": str(ca)}
        path = self.root / "config.json"
        path.write_text(json.dumps(self.config), encoding="utf-8")
        with self.assertRaises(RuntimeError):
            create_proxy_app(path)


if __name__ == "__main__":
    unittest.main()
