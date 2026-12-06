from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
import time
from contextlib import nullcontext
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

try:
    import fcntl  # noqa: F401
except ModuleNotFoundError:
    sys.modules.setdefault("fcntl", ModuleType("fcntl"))


MODULE = Path(__file__).parents[1] / "dev" / "core_release_promote.py"
SPEC = importlib.util.spec_from_file_location("core_release_promote_test", MODULE)
PROMOTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROMOTER)


class CoreReleaseServiceLifecycleTests(unittest.TestCase):
    def test_stop_order_stops_gateway_before_core(self):
        calls = []
        with patch.object(PROMOTER, "_run", side_effect=lambda *args: calls.append(args) or ""):
            PROMOTER._stop_services()
        self.assertEqual(calls, [
            ("systemctl", "stop", "47flare-application-gateway-host.service"),
            ("systemctl", "stop", "47flare-core-plugin-worker.service"),
            ("systemctl", "stop", "47flare-core-standalone.service"),
        ])

    def test_start_order_starts_core_then_worker_then_gateway(self):
        calls = []
        with patch.object(PROMOTER, "_run", side_effect=lambda *args: calls.append(args) or ""):
            PROMOTER._start_services()
        self.assertEqual(calls, [
            ("systemctl", "start", "47flare-core-standalone.service"),
            ("systemctl", "start", "47flare-core-plugin-worker.service"),
            ("systemctl", "start", "47flare-application-gateway-host.service"),
        ])

    def test_health_gate_requires_gateway_host_and_public_gateway_health(self):
        statuses = []
        urls = []
        db = Mock()
        db.__enter__ = Mock(return_value=db)
        db.__exit__ = Mock(return_value=False)
        db.execute.return_value.fetchone.return_value = ("ok", time.time())
        with patch.object(PROMOTER, "_run", side_effect=lambda *args: statuses.append(args) or "active"), \
                patch.object(PROMOTER, "_healthy", side_effect=lambda url: urls.append(url) or True), \
                patch.object(PROMOTER.sqlite3, "connect", return_value=db), \
                patch.object(PROMOTER.time, "sleep"):
            self.assertTrue(PROMOTER._promotion_healthy(time.time() - 1))
        self.assertEqual([item[2] for item in statuses],
                         list(PROMOTER.REQUIRED_HEALTH_SERVICES))
        self.assertIn("47flare-application-gateway-host.service", [item[2] for item in statuses])
        self.assertEqual(urls, [PROMOTER.CORE_HEALTH, PROMOTER.GATEWAY_HEALTH])

    def test_health_gate_rejects_inactive_gateway_host(self):
        statuses = {service: "active" for service in PROMOTER.SERVICES}
        statuses["47flare-application-gateway-host.service"] = "inactive"
        with patch.object(PROMOTER, "_run", side_effect=lambda *args: statuses[args[2]]), \
                patch.object(PROMOTER, "_healthy", return_value=True):
            self.assertFalse(PROMOTER._services_active())

    def test_health_gate_rejects_inactive_gateway_proxy_without_managing_it(self):
        statuses = {service: "active" for service in PROMOTER.REQUIRED_HEALTH_SERVICES}
        statuses["47flare-application-gateway-proxy.service"] = "inactive"
        with patch.object(PROMOTER, "_run", side_effect=lambda *args: statuses[args[2]]):
            self.assertFalse(PROMOTER._services_active())
        self.assertNotIn("47flare-application-gateway-proxy.service", PROMOTER.SERVICES)

    def test_proxy_is_required_but_not_in_promotion_stop_start_set(self):
        self.assertIn("47flare-application-gateway-proxy.service",
                      PROMOTER.REQUIRED_HEALTH_SERVICES)
        self.assertNotIn("47flare-application-gateway-proxy.service", PROMOTER.SERVICES)

    def test_rollback_recovers_even_when_gateway_host_is_down(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            releases = root / "releases"
            releases.mkdir()
            failed = releases / "atlas-failed-test"
            target = releases / "atlas-previous-test"
            failed.mkdir()
            target.mkdir()
            instance = root / "instance"
            instance.mkdir()
            venv = root / "venv"
            venv.mkdir()
            current = root / "current"
            active_target = [failed]
            calls = []

            def switch(target_path):
                active_target[0] = target_path

            original_is_symlink = Path.is_symlink
            original_resolve = Path.resolve

            def fake_is_symlink(path):
                return True if path == current else original_is_symlink(path)

            def fake_resolve(path, *args, **kwargs):
                return active_target[0] if path == current else original_resolve(path, *args, **kwargs)

            with patch.object(PROMOTER, "ROOT", root), \
                    patch.object(PROMOTER, "INSTANCE", instance), \
                    patch.object(PROMOTER, "RELEASES", releases), \
                    patch.object(PROMOTER, "VENV", venv), \
                    patch.object(PROMOTER.os, "geteuid", return_value=0, create=True), \
                    patch.object(PROMOTER, "_file_lock", return_value=nullcontext()), \
                    patch.object(PROMOTER, "_plugin_snapshot", return_value={"synthetic": True}), \
                    patch.object(PROMOTER, "_same_plugin_set", return_value=True), \
                    patch.object(PROMOTER, "_promotion_healthy", return_value=True), \
                    patch.object(PROMOTER, "_audit", return_value=True), \
                    patch.object(PROMOTER, "_set_current", side_effect=switch), \
                    patch.object(PROMOTER.Path, "is_symlink", fake_is_symlink), \
                    patch.object(PROMOTER.Path, "resolve", fake_resolve), \
                    patch.object(PROMOTER, "_run", side_effect=lambda *args: calls.append(args) or ""):
                result = PROMOTER.rollback("atlas-failed-test", "atlas-previous-test")

            self.assertEqual(result["status"], "rolled_back")
            self.assertEqual(active_target[0], target)
            stopped = [call for call in calls if call[1] == "stop"]
            started = [call for call in calls if call[1] == "start"]
            self.assertEqual([call[2] for call in stopped], list(reversed(PROMOTER.SERVICES)))
            self.assertEqual([call[2] for call in started], list(PROMOTER.SERVICES))


if __name__ == "__main__":
    unittest.main()
