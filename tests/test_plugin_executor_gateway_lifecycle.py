from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import time
import sys
from contextlib import redirect_stdout
from io import StringIO
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

try:
    import fcntl  # noqa: F401
except ModuleNotFoundError:
    sys.modules.setdefault("fcntl", ModuleType("fcntl"))


MODULE = Path(__file__).parents[1] / "dev" / "standalone_plugin_deploy.py"
SPEC = importlib.util.spec_from_file_location("standalone_plugin_deploy_test", MODULE)
EXECUTOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXECUTOR)


class PluginExecutorGatewayLifecycleTests(unittest.TestCase):
    def test_private_host_probe_requires_expected_authenticated_response(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "proxy.json"
            config.write_text(json.dumps({"certificate": "/cert.pem",
                                          "private_key": "/key.pem",
                                          "host_ca": "/ca.pem"}), encoding="utf-8")
            context = Mock()
            error = EXECUTOR.urllib.error.HTTPError(
                EXECUTOR.GATEWAY_HOST_PRIVATE_HEALTH, 400,
                "expected invalid probe body", {}, None)
            with patch.object(EXECUTOR, "GATEWAY_PROXY_CONFIG", config), \
                    patch.object(EXECUTOR.ssl, "create_default_context", return_value=context), \
                    patch.object(EXECUTOR.urllib.request, "urlopen", side_effect=error) as open_url:
                self.assertTrue(EXECUTOR.gateway_host_healthy())
            context.load_cert_chain.assert_called_once_with(
                certfile="/cert.pem", keyfile="/key.pem")
            self.assertEqual(open_url.call_args.args[0].full_url,
                             EXECUTOR.GATEWAY_HOST_PRIVATE_HEALTH)

    def test_private_host_probe_fails_closed_on_certificate_or_transport_error(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "proxy.json"
            config.write_text(json.dumps({"certificate": "/cert.pem",
                                          "private_key": "/key.pem",
                                          "host_ca": "/ca.pem"}), encoding="utf-8")
            with patch.object(EXECUTOR, "GATEWAY_PROXY_CONFIG", config), \
                    patch.object(EXECUTOR.ssl, "create_default_context",
                                 side_effect=EXECUTOR.ssl.SSLError("probe failure")):
                self.assertFalse(EXECUTOR.gateway_host_healthy())

    def test_official_health_only_command_reports_host_probe_separately(self):
        output = StringIO()
        with patch.object(sys, "argv", ["standalone_plugin_deploy.py", "--health-only"]), \
                patch.object(EXECUTOR.os, "geteuid", return_value=0, create=True), \
                patch.object(Path, "is_dir", return_value=True), \
                patch.object(EXECUTOR, "gateway_host_healthy", return_value=True), \
                redirect_stdout(output):
            self.assertEqual(EXECUTOR.main(), 0)
        self.assertEqual(output.getvalue().strip(),
                         "GATEWAY_HOST_MTLS_HEALTH 400_EXPECTED")

    def test_executor_stops_and_restarts_gateway_host_with_runtime(self):
        self.assertEqual(EXECUTOR.SERVICES, (
            "47flare-core-standalone.service",
            "47flare-core-plugin-worker.service",
            "47flare-application-gateway-host.service",
        ))
        self.assertIn("47flare-application-gateway-proxy.service",
                      EXECUTOR.REQUIRED_HEALTH_SERVICES)

    def test_preflight_health_checks_core_and_gateway_endpoints(self):
        response = Mock(status=200)
        db = Mock()
        db.__enter__ = Mock(return_value=db)
        db.__exit__ = Mock(return_value=False)
        db.execute.return_value.fetchone.return_value = ("ok", time.time())
        with patch.object(EXECUTOR.subprocess, "run", return_value=Mock(returncode=0)) as run, \
                patch.object(EXECUTOR.urllib.request, "urlopen", return_value=response) as open_url, \
                patch.object(EXECUTOR, "gateway_host_healthy", return_value=True) as host_health, \
                patch.object(EXECUTOR.sqlite3, "connect", return_value=db):
            response.__enter__ = Mock(return_value=response)
            response.__exit__ = Mock(return_value=False)
            self.assertTrue(EXECUTOR.healthy())
        self.assertEqual([c.args[0][3] for c in run.call_args_list],
                         list(EXECUTOR.REQUIRED_HEALTH_SERVICES))
        self.assertEqual([c.args[0] for c in open_url.call_args_list],
                         [EXECUTOR.HEALTH, EXECUTOR.GATEWAY_HEALTH])
        host_health.assert_called_once()

    def test_preflight_fails_if_public_gateway_health_fails(self):
        good = Mock(status=200)
        bad = Mock(status=503)
        good.__enter__ = Mock(return_value=good)
        good.__exit__ = Mock(return_value=False)
        bad.__enter__ = Mock(return_value=bad)
        bad.__exit__ = Mock(return_value=False)
        db = Mock()
        db.__enter__ = Mock(return_value=db)
        db.__exit__ = Mock(return_value=False)
        db.execute.return_value.fetchone.return_value = ("ok", time.time())
        with patch.object(EXECUTOR.subprocess, "run", return_value=Mock(returncode=0)), \
                patch.object(EXECUTOR.sqlite3, "connect", return_value=db), \
                patch.object(EXECUTOR.urllib.request, "urlopen", side_effect=[good, bad]):
            self.assertFalse(EXECUTOR.healthy())

    def test_preflight_fails_if_private_gateway_host_is_not_operational(self):
        db = Mock()
        db.__enter__ = Mock(return_value=db)
        db.__exit__ = Mock(return_value=False)
        db.execute.return_value.fetchone.return_value = ("ok", time.time())
        with patch.object(EXECUTOR.subprocess, "run", return_value=Mock(returncode=0)), \
                patch.object(EXECUTOR.sqlite3, "connect", return_value=db), \
                patch.object(EXECUTOR, "gateway_host_healthy", return_value=False), \
                patch.object(EXECUTOR.urllib.request, "urlopen") as open_url:
            self.assertFalse(EXECUTOR.healthy())
        open_url.assert_not_called()

    def test_preflight_fails_closed_on_stale_worker_heartbeat(self):
        db = Mock()
        db.__enter__ = Mock(return_value=db)
        db.__exit__ = Mock(return_value=False)
        db.execute.return_value.fetchone.return_value = ("ok", time.time() - 301)
        with patch.object(EXECUTOR.subprocess, "run", return_value=Mock(returncode=0)), \
                patch.object(EXECUTOR.sqlite3, "connect", return_value=db), \
                patch.object(EXECUTOR.urllib.request, "urlopen") as open_url:
            self.assertFalse(EXECUTOR.healthy())
        open_url.assert_not_called()


if __name__ == "__main__":
    unittest.main()
