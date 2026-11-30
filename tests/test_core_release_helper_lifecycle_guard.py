from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from types import ModuleType
import unittest

try:
    import fcntl  # noqa: F401
except ModuleNotFoundError:
    sys.modules.setdefault("fcntl", ModuleType("fcntl"))


MODULE = Path(__file__).parents[1] / "dev" / "core_release_promote.py"
SPEC = importlib.util.spec_from_file_location("core_release_promote_helper_guard", MODULE)
PROMOTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROMOTER)


class CoreReleaseHelperLifecycleGuardTests(unittest.TestCase):
    def test_current_promoter_declares_host_lifecycle_and_health(self):
        PROMOTER._validate_helper_source(MODULE.read_bytes())

    def test_stale_promoter_without_gateway_lifecycle_is_rejected(self):
        stale = b"""
SERVICES = ("47flare-core-standalone.service", "47flare-core-plugin-worker.service")
REQUIRED_HEALTH_SERVICES = SERVICES + ("47flare-application-gateway-proxy.service",)
"""
        with self.assertRaises(PROMOTER.DeployError) as raised:
            PROMOTER._validate_helper_source(stale)
        self.assertEqual(str(raised.exception), "helper_capabilities_invalid")

    def test_candidate_must_keep_the_installer_guard_version(self):
        current = MODULE.read_bytes()
        candidate = current.replace(
            b"PROMOTER_INSTALL_GUARD_VERSION = 3",
            b"PROMOTER_INSTALL_GUARD_VERSION = 2",
        )
        with self.assertRaises(PROMOTER.DeployError) as raised:
            PROMOTER._validate_helper_source(candidate, current_body=current)
        self.assertEqual(str(raised.exception), "helper_install_guard_downgrade")

    def test_candidate_cannot_drop_installed_gateway_capability(self):
        current = MODULE.read_bytes()
        candidate = current.replace(
            b'PROMOTER_CAPABILITIES = (\n'
            b'    "gateway-host-lifecycle-v1",\n'
            b'    "gateway-host-mtls-health-v1",\n'
            b'    "worker-composition-recovery-v1",\n'
            b')',
            b'PROMOTER_CAPABILITIES = ("plugin-composition-stability-v1",)',
        )
        with self.assertRaises(PROMOTER.DeployError) as raised:
            PROMOTER._validate_helper_source(candidate, current_body=current)
        self.assertEqual(str(raised.exception), "helper_gateway_lifecycle_required")

    def test_candidate_must_check_gateway_host_and_proxy_units(self):
        current = MODULE.read_bytes()
        candidate = current.replace(
            b'    "47flare-application-gateway-host.service",\n'
            b'    "47flare-application-gateway-proxy.service",\n',
            b'    "47flare-application-gateway-proxy.service",\n',
            1,
        )
        with self.assertRaises(PROMOTER.DeployError) as raised:
            PROMOTER._validate_helper_source(candidate)
        self.assertEqual(str(raised.exception), "helper_gateway_lifecycle_health_invalid")

    def test_candidate_must_run_private_host_health_during_promotion(self):
        current = MODULE.read_bytes()
        candidate = current.replace(
            b"_services_active() and _gateway_host_healthy()",
            b"_services_active() and True",
            1,
        )
        with self.assertRaises(PROMOTER.DeployError) as raised:
            PROMOTER._validate_helper_source(candidate)
        self.assertEqual(str(raised.exception), "helper_gateway_host_probe_required")


if __name__ == "__main__":
    unittest.main()
