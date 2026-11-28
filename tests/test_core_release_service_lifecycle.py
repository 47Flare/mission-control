import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


MODULE_PATH = Path(__file__).parents[1] / "dev" / "core_release_promote.py"
SPEC = importlib.util.spec_from_file_location("core_release_promote_lifecycle", MODULE_PATH)
PROMOTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROMOTER)


class CoreReleaseServiceLifecycleTests(unittest.TestCase):
    def test_host_and_proxy_are_required_for_preflight_and_health(self):
        self.assertIn("47flare-application-gateway-host.service", PROMOTER.SERVICES)
        self.assertIn("47flare-application-gateway-proxy.service",
                      PROMOTER.REQUIRED_HEALTH_SERVICES)
        states = {name: "active" for name in PROMOTER.REQUIRED_HEALTH_SERVICES}
        with patch.object(PROMOTER, "_run", side_effect=lambda *args: states[args[-1]]):
            self.assertTrue(PROMOTER._services_active())
            states["47flare-application-gateway-host.service"] = "inactive"
            self.assertFalse(PROMOTER._services_active())

    def test_stop_and_start_order_respects_core_dependency(self):
        calls = []
        with patch.object(PROMOTER, "_run", side_effect=lambda *args: calls.append(args)):
            PROMOTER._stop_services()
            stop_calls = calls[:]
            calls.clear()
            PROMOTER._start_services()
        self.assertEqual([call[-1] for call in stop_calls], list(reversed(PROMOTER.SERVICES)))
        self.assertEqual([call[-1] for call in calls], list(PROMOTER.SERVICES))
        self.assertEqual(PROMOTER.SERVICES[0], "47flare-core-standalone.service")
        self.assertEqual(PROMOTER.SERVICES[-1], "47flare-application-gateway-host.service")

    def test_recovery_restarts_host_after_a_failed_promotion_or_rollback(self):
        calls = []

        def fake_run(command, *args, **kwargs):
            calls.append((command, *args))
            return type("Completed", (), {"returncode": 0})()

        with patch.object(PROMOTER.subprocess, "run", side_effect=fake_run), \
                patch.object(PROMOTER, "_promotion_healthy", return_value=True) as health:
            self.assertTrue(PROMOTER._recover_services(123.0))
        stopped = [call[0][2] for call in calls[:len(PROMOTER.SERVICES)]]
        started = [call[0][2] for call in calls[len(PROMOTER.SERVICES):]]
        self.assertEqual(stopped, list(reversed(PROMOTER.SERVICES)))
        self.assertEqual(started, list(PROMOTER.SERVICES))
        health.assert_called_once_with(123.0)

    def test_health_gate_rejects_inactive_gateway_host(self):
        with patch.object(PROMOTER, "_services_active", return_value=False), \
                patch.object(PROMOTER.time, "sleep"), \
                patch.object(PROMOTER, "_healthy") as http_health:
            self.assertFalse(PROMOTER._promotion_healthy(123.0))
        http_health.assert_not_called()


if __name__ == "__main__":
    unittest.main()
