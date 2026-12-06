"""Linux contracts for the fixed, separately composed service processes."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from deploy.host_lifecycle import runtime
from deploy.host_lifecycle.service import LifecycleError


class RuntimeConfigurationTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0,
                         "root-owned config contract is exercised by Linux CI")
    def test_private_json_requires_exact_fields_and_rejects_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.json"
            path.write_text('{"format":1,"format":1}', encoding="ascii")
            os.chmod(path, 0o600)
            with self.assertRaisesRegex(LifecycleError, "host_runtime_config_invalid"):
                runtime._read_private_json(path, {"format"})

    def test_peer_fingerprints_are_unique_fixed_sha256_values(self):
        good = "a" * 64
        self.assertEqual(runtime._peer_fingerprints([good]), (good,))
        for value in ([], [good, good], ["../" + "a" * 61], [None]):
            with self.subTest(value=value), self.assertRaisesRegex(
                    LifecycleError, "host_runtime_peer_config_invalid"):
                runtime._peer_fingerprints(value)

    def test_runtime_mode_is_a_closed_selector(self):
        with self.assertRaises(SystemExit):
            runtime.main(["serve", "arbitrary-command"])

    def test_gateway_must_run_unprivileged_and_host_listener_requires_root(self):
        class FakeServer:
            called = False
            def serve_forever(self):
                self.called = True

        server = FakeServer()
        with mock.patch.object(runtime.os, "name", "posix"), \
             mock.patch.object(runtime.os, "geteuid", return_value=1000, create=True), \
             mock.patch.object(runtime, "compose_gateway", return_value=server):
            self.assertEqual(runtime.serve("gateway"), 0)
        self.assertTrue(server.called)
        with mock.patch.object(runtime.os, "name", "posix"), \
             mock.patch.object(runtime.os, "geteuid", return_value=0, create=True):
            with self.assertRaisesRegex(LifecycleError, "gateway_runtime_must_be_unprivileged"):
                runtime.serve("gateway")
        with mock.patch.object(runtime.os, "name", "posix"), \
             mock.patch.object(runtime.os, "geteuid", return_value=1000, create=True):
            with self.assertRaisesRegex(LifecycleError, "host_runtime_root_required"):
                runtime.serve("host")


class SystemdCompositionTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1] / "systemd"
    CORE_UNIT = Path(__file__).resolve().parents[2] / "standalone" / "47flare-core-standalone.service"

    def read(self, name):
        return (self.ROOT / name).read_text(encoding="utf-8")

    def test_gateway_and_host_are_separate_mtls_processes(self):
        gateway = self.read("47flare-host-lifecycle-gateway.service")
        host = self.read("47flare-host-lifecycle.service")
        self.assertIn("User=flarecore", gateway)
        self.assertIn("runtime serve gateway", gateway)
        self.assertIn("User=root", host)
        self.assertIn("runtime serve host", host)
        self.assertIn("ProtectSystem=strict", gateway)
        self.assertIn("ProtectSystem=strict", host)
        self.assertIn("/opt/47flare-core-standalone/private-backups/mcp-host", host)
        self.assertIn("47flare-host-lifecycle-core-control.service", gateway)
        self.assertIn("47flare-host-lifecycle-core-control.service", host)

    def test_core_unit_is_unprivileged_and_owns_only_its_instance_and_global_lock(self):
        core = self.CORE_UNIT.read_text(encoding="utf-8")
        self.assertIn("User=flarecore", core)
        self.assertIn("Group=flarecore", core)
        self.assertIn("core.standalone serve", core)
        self.assertIn("ProtectSystem=strict", core)
        self.assertIn("ReadWritePaths=/opt/47flare-core-standalone/instance /run/lock", core)
        self.assertNotIn("User=root", core)

    def test_target_starts_services_and_persistent_outbox_retry(self):
        target = self.read("47flare-host-lifecycle.target")
        timer = self.read("47flare-host-lifecycle-audit-retry.timer")
        self.assertIn("47flare-host-lifecycle-core-control.service", target)
        self.assertIn("47flare-host-lifecycle-gateway.service", target)
        self.assertIn("47flare-host-lifecycle.service", target)
        self.assertIn("47flare-host-lifecycle-audit-retry.timer", target)
        self.assertIn("After=systemd-tmpfiles-setup.service", target)
        self.assertIn("OnUnitActiveSec=30s", timer)
        self.assertIn("Persistent=true", timer)

    def test_lock_tmpfiles_contract_is_stable_and_never_uses_replacement_type(self):
        from deploy.host_lifecycle.bootstrap_contract import (
            BOOTSTRAP_TARGET_MODES, BOOTSTRAP_TARGET_OWNERS, BOOTSTRAP_TARGETS,
        )
        self.assertEqual(set(BOOTSTRAP_TARGETS), set(BOOTSTRAP_TARGET_MODES))
        self.assertEqual(set(BOOTSTRAP_TARGETS), set(BOOTSTRAP_TARGET_OWNERS))
        self.assertEqual(BOOTSTRAP_TARGETS["global_deployment_lock_tmpfiles"],
                         "/etc/tmpfiles.d/47flare-host-lifecycle.conf")
        self.assertEqual(BOOTSTRAP_TARGET_MODES["global_deployment_lock_tmpfiles"], 0o644)
        from deploy.host_lifecycle.bootstrap_contract import GLOBAL_LOCK_TMPFILES_LINE
        self.assertEqual(GLOBAL_LOCK_TMPFILES_LINE,
            b"f /run/lock/47flare-plugin-deploy.lock 0640 root flarecore - -\n")
        self.assertIn("After=systemd-tmpfiles-setup.service", self.read(
            "47flare-host-lifecycle.target"))


if __name__ == "__main__":
    unittest.main()
