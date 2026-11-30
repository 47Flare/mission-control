from __future__ import annotations

import importlib.util
import hashlib
import json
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
    def test_worker_recovery_preflight_requires_only_the_known_guard_failure(self):
        snapshot = {"plugins": (
            ("accounting-manager", "0.1.2", False, False),
            ("domain-watcher", "0.2.6", True, True)),
            "composition": "composition-a"}
        journal = (
            "plugin_composition_mismatch plugin=accounting-manager state=failed "
            "diagnostic=initialization_failed\n"
            "RuntimeError: worker_composition_not_applied\n")
        invocation = "0123456789abcdef0123456789abcdef"
        rows = [{"plugin": "accounting-manager", "version": "0.1.2",
                 "desired": False, "applied": False,
                 "composition_prefix": "composition-a"},
                {"plugin": "domain-watcher", "version": "0.2.6",
                 "desired": True, "applied": True,
                 "composition_prefix": "composition-a"}]
        def run(*args):
            if args[:2] == ("systemctl", "is-active"):
                return "active"
            if args[:5] == ("systemctl", "show", PROMOTER.SERVICES[1], "-p", "ActiveState"):
                return "failed"
            if args[:5] == ("systemctl", "show", PROMOTER.SERVICES[1], "-p", "Result"):
                return "exit-code"
            if args[:5] == ("systemctl", "show", PROMOTER.SERVICES[1], "-p", "InvocationID"):
                return invocation
            if args[:1] == ("journalctl",) and args[-1] == f"_SYSTEMD_INVOCATION_ID={invocation}":
                return journal
            raise AssertionError(args)
        with patch.object(PROMOTER, "_run", side_effect=run), \
                patch.object(PROMOTER, "_healthy", return_value=True), \
                patch.object(PROMOTER, "_gateway_host_healthy", return_value=True), \
                patch.object(PROMOTER, "_plugin_snapshot", return_value=snapshot):
            self.assertEqual(PROMOTER._worker_recovery_preflight(), snapshot)

    def test_worker_recovery_preflight_rejects_stale_journal_from_other_invocation(self):
        invocation = "0123456789abcdef0123456789abcdef"
        def run(*args):
            if args[:2] == ("systemctl", "is-active"):
                return "active"
            if args[:5] == ("systemctl", "show", PROMOTER.SERVICES[1], "-p", "ActiveState"):
                return "failed"
            if args[:5] == ("systemctl", "show", PROMOTER.SERVICES[1], "-p", "Result"):
                return "exit-code"
            if args[:5] == ("systemctl", "show", PROMOTER.SERVICES[1], "-p", "InvocationID"):
                return invocation
            if args[:1] == ("journalctl",):
                self.assertEqual(args[-1], f"_SYSTEMD_INVOCATION_ID={invocation}")
                # The old failure exists only under a different invocation ID,
                # so the filtered journal for the current run must be empty.
                return ""
            raise AssertionError(args)
        with patch.object(PROMOTER, "_run", side_effect=run), \
                patch.object(PROMOTER, "_healthy", return_value=True), \
                patch.object(PROMOTER, "_gateway_host_healthy", return_value=True):
            with self.assertRaisesRegex(PROMOTER.DeployError,
                                        "worker_recovery_cause_unverified"):
                PROMOTER._worker_recovery_preflight()

    def test_worker_recovery_preflight_rejects_missing_invocation_id(self):
        with patch.object(PROMOTER, "_run", side_effect=lambda *args: (
                "active" if args[:2] == ("systemctl", "is-active")
                else "failed" if args[:5] == ("systemctl", "show", PROMOTER.SERVICES[1], "-p", "ActiveState")
                else "exit-code" if args[:5] == ("systemctl", "show", PROMOTER.SERVICES[1], "-p", "Result")
                else "")), \
                patch.object(PROMOTER, "_healthy", return_value=True), \
                patch.object(PROMOTER, "_gateway_host_healthy", return_value=True):
            with self.assertRaisesRegex(PROMOTER.DeployError,
                                        "worker_recovery_invocation_unverified"):
                PROMOTER._worker_recovery_preflight()

    def test_worker_recovery_preflight_rejects_other_worker_failures(self):
        with patch.object(PROMOTER, "_run", side_effect=lambda *args: (
                "active" if args[:2] == ("systemctl", "is-active")
                else "failed" if args[:5] == ("systemctl", "show", PROMOTER.SERVICES[1], "-p", "ActiveState")
                else "exit-code" if args[:5] == ("systemctl", "show", PROMOTER.SERVICES[1], "-p", "Result")
                else "0123456789abcdef0123456789abcdef" if args[:5] == ("systemctl", "show", PROMOTER.SERVICES[1], "-p", "InvocationID")
                else "RuntimeError: worker_import_error")), \
                patch.object(PROMOTER, "_healthy", return_value=True), \
                patch.object(PROMOTER, "_gateway_host_healthy", return_value=True):
            with self.assertRaisesRegex(PROMOTER.DeployError,
                                        "worker_recovery_cause_unverified"):
                PROMOTER._worker_recovery_preflight()

    def test_worker_recovery_scope_accepts_only_worker_guard_file(self):
        overlay = {"core/plugin_worker.py": b"safe"}
        manifest = {"source_commit": PROMOTER.WORKER_RECOVERY_SOURCE_COMMIT}
        with patch.object(PROMOTER, "WORKER_RECOVERY_PLUGIN_SHA256",
                          hashlib.sha256(b"safe").hexdigest()):
            PROMOTER._validate_worker_recovery_source(manifest, overlay)
            with self.assertRaisesRegex(PROMOTER.DeployError,
                                        "worker_recovery_source_digest_invalid"):
                PROMOTER._validate_worker_recovery_source(manifest, {
                    "core/plugin_worker.py": b"different"})
        with self.assertRaisesRegex(PROMOTER.DeployError,
                                    "worker_recovery_source_commit_invalid"):
            PROMOTER._validate_worker_recovery_source(
                {"source_commit": "0" * 40}, overlay)
        with self.assertRaisesRegex(PROMOTER.DeployError,
                                    "worker_recovery_overlay_scope_invalid"):
            PROMOTER._validate_worker_recovery_source(manifest, {
                "core/plugin_worker.py": b"safe", "core/external_oauth.py": b"other"})

    def test_private_host_probe_accepts_expected_mtls_authenticated_400(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "proxy.json"
            config.write_text(json.dumps({"certificate": "/cert.pem",
                                          "private_key": "/key.pem",
                                          "host_ca": "/ca.pem"}), encoding="utf-8")
            context = Mock()
            error = PROMOTER.HTTPError(PROMOTER.GATEWAY_HOST_PRIVATE_HEALTH,
                                       400, "expected invalid probe body", {}, None)
            with patch.object(PROMOTER, "GATEWAY_PROXY_CONFIG", config), \
                    patch.object(PROMOTER.ssl, "create_default_context", return_value=context), \
                    patch.object(PROMOTER, "urlopen", side_effect=error) as open_url:
                self.assertTrue(PROMOTER._gateway_host_healthy())
            context.load_cert_chain.assert_called_once_with(
                certfile="/cert.pem", keyfile="/key.pem")
            self.assertEqual(open_url.call_args.kwargs["context"], context)
            self.assertEqual(open_url.call_args.kwargs["timeout"], 5)
            self.assertEqual(open_url.call_args.args[0].data, b"{}")

    def test_private_host_probe_rejects_non_expected_status(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "proxy.json"
            config.write_text(json.dumps({"certificate": "/cert.pem",
                                          "private_key": "/key.pem",
                                          "host_ca": "/ca.pem"}), encoding="utf-8")
            context = Mock()
            error = PROMOTER.HTTPError(PROMOTER.GATEWAY_HOST_PRIVATE_HEALTH,
                                       401, "client cert rejected", {}, None)
            with patch.object(PROMOTER, "GATEWAY_PROXY_CONFIG", config), \
                    patch.object(PROMOTER.ssl, "create_default_context", return_value=context), \
                    patch.object(PROMOTER, "urlopen", side_effect=error):
                self.assertFalse(PROMOTER._gateway_host_healthy())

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
                patch.object(PROMOTER, "_gateway_host_healthy", return_value=True) as host_health, \
                patch.object(PROMOTER.sqlite3, "connect", return_value=db), \
                patch.object(PROMOTER.time, "sleep"):
            self.assertTrue(PROMOTER._promotion_healthy(time.time() - 1))
        self.assertEqual([item[2] for item in statuses],
                         list(PROMOTER.REQUIRED_HEALTH_SERVICES))
        self.assertIn("47flare-application-gateway-host.service", [item[2] for item in statuses])
        self.assertEqual(urls, [PROMOTER.CORE_HEALTH, PROMOTER.GATEWAY_HEALTH])
        host_health.assert_called()

    def test_health_gate_rejects_host_api_failure_even_if_proxy_health_passes(self):
        with patch.object(PROMOTER, "_run", return_value="active"), \
                patch.object(PROMOTER, "_gateway_host_healthy", return_value=False), \
                patch.object(PROMOTER, "_healthy", return_value=True), \
                patch.object(PROMOTER.time, "sleep"):
            self.assertFalse(PROMOTER._promotion_healthy(time.time() - 1))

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
