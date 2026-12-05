import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from deploy.host_lifecycle.bootstrap_contract import (
    BOOTSTRAP_TARGETS, BootstrapManifest, BootstrapTrustStore,
)
from deploy.host_lifecycle.bootstrap_executor import FixedBootstrapFilesystem, HostBootstrapExecutor
from deploy.host_lifecycle.service import LifecycleError


class _Lock:
    class _Guard:
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            return False
    def exclusive(self):
        return self._Guard()


class _Approval:
    def verify(self, approval_reference, manifest, request_id):
        return approval_reference == "admin-approval-20261205" and request_id == "d" * 32


class _Trust:
    def verify(self, key_id, signature, message):
        return key_id == "bootstrap-1" and signature == b"s" * 64 and message


class _Artifacts:
    def __init__(self, values):
        self.values = values
    def read(self, manifest_id, target_id):
        if manifest_id != "host-bootstrap-v1-2026-12":
            raise LifecycleError("host_bootstrap_artifact_not_approved")
        return self.values[target_id]


class _Filesystem:
    def __init__(self, current=None, fail_write=None, fail_restore=None):
        from pathlib import Path
        self.backup_root = Path("/tmp/bootstrap-test-backups")
        self.current = dict(current or {})
        self.fail_write = fail_write
        self.fail_restore = fail_restore
        self.backups = {}
        self.snapshots_by_request = {}
        self.states = []
        self.state = {}
    @staticmethod
    def owner_ids(_target_id):
        return (0, 0)
    def read(self, target_id):
        return self.current.get(target_id)
    def prepare_backup(self, request_id):
        snapshots = {}
        for target in BOOTSTRAP_TARGETS:
            value = self.current.get(target)
            if value is None:
                snapshots[target] = {"present": False}
            else:
                payload, mode, uid, gid = value
                self.backups[(request_id, target)] = payload
                snapshots[target] = {"present": True, "mode": mode, "uid": uid, "gid": gid,
                                     "sha256": hashlib.sha256(payload).hexdigest()}
        self.states.append("prepared")
        self.snapshots_by_request[request_id] = snapshots
        return request_id, snapshots
    def write_target(self, target_id, payload):
        if self.fail_write == target_id:
            raise LifecycleError("injected_write_failure")
        from deploy.host_lifecycle.bootstrap_contract import BOOTSTRAP_TARGET_MODES
        self.current[target_id] = (payload, BOOTSTRAP_TARGET_MODES[target_id], 0, 0)
    def restore(self, backup_id, target_id, snapshot):
        from pathlib import Path
        if self.fail_restore == target_id:
            raise LifecycleError("injected_restore_failure")
        if not snapshot["present"]:
            self.current.pop(target_id, None)
            return
        payload = self.backups[(Path(backup_id).name, target_id)]
        self.current[target_id] = (payload, snapshot["mode"], snapshot["uid"], snapshot["gid"])
    def _write_state(self, _backup_id, state):
        self.states.append(state["status"])
        self.state = state
    def read_state(self, _backup_dir):
        return self.state


class BootstrapExecutorTests(unittest.TestCase):
    def setUp(self):
        self.artifacts = {key: ("candidate-" + key).encode() for key in BOOTSTRAP_TARGETS}
        self.current = {}
        self.manifest = BootstrapManifest(
            manifest_id="host-bootstrap-v1-2026-12", source_commit="a" * 40,
            target_sha256={key: hashlib.sha256(self.artifacts[key]).hexdigest()
                           for key in BOOTSTRAP_TARGETS},
            predecessor_sha256={key: () for key in BOOTSTRAP_TARGETS},
            signing_key_id="bootstrap-1", signature=b"s" * 64)
        self.fs = _Filesystem(self.current)
        self.commands = []
        self.fail_command = None
        def command(argv):
            self.commands.append(argv)
            if self.fail_command == tuple(argv):
                self.fail_command = None
                raise LifecycleError("injected_systemd_failure")
        self.executor = HostBootstrapExecutor(
            trust=_Trust(), approval=_Approval(), artifacts=_Artifacts(self.artifacts),
            filesystem=self.fs, lock=_Lock(), command=command)

    def _install(self):
        with mock.patch("deploy.host_lifecycle.bootstrap_executor.os.name", "posix"), \
             mock.patch("deploy.host_lifecycle.bootstrap_executor.os.geteuid", return_value=0, create=True):
            return self.executor.install(approval_reference="admin-approval-20261205", manifest=self.manifest,
                                         request_id="d" * 32)

    def test_installs_only_fixed_targets_and_records_archive_claim_as_unattested(self):
        result = self._install()
        self.assertEqual(result.status, "succeeded")
        self.assertEqual(set(self.fs.current), set(BOOTSTRAP_TARGETS))
        self.assertEqual(self.fs.state["status"], "succeeded")
        self.assertFalse(self.fs.state["archive_hash_attested"])
        from deploy.host_lifecycle.bootstrap_executor import _REQUIRED_ACTIVE_UNITS
        self.assertEqual(self.commands[:3], [
            ["/usr/bin/systemctl", "daemon-reload"],
            ["/usr/bin/systemctl", "restart", "47flare-core-standalone.service"],
            ["/usr/bin/systemctl", "enable", "47flare-host-lifecycle.target"],
        ])
        self.assertEqual(self.commands[3:], [
            ["/usr/bin/systemctl", "restart", "47flare-host-lifecycle.target"],
            ["/usr/bin/systemctl", "is-active", "--quiet", "47flare-host-lifecycle.target"],
            *[["/usr/bin/systemctl", "is-active", "--quiet", unit]
              for unit in _REQUIRED_ACTIVE_UNITS[1:]],
        ])

    def test_failed_install_restores_all_prior_files_and_keeps_backup(self):
        self.fs.fail_write = "systemd_unit"
        with self.assertRaisesRegex(LifecycleError, "host_bootstrap_failed_rolled_back"):
            self._install()
        self.assertEqual(self.fs.current, {})
        self.assertTrue(all(not row["present"] for row in
                            self.fs.snapshots_by_request["d" * 32].values()))
        self.assertIn("rolled_back", self.fs.states)

    def test_failure_after_service_start_request_stops_candidate_and_restores_files(self):
        self.fail_command = ("/usr/bin/systemctl", "restart", "47flare-host-lifecycle.target")
        with self.assertRaisesRegex(LifecycleError, "host_bootstrap_failed_rolled_back"):
            self._install()
        self.assertEqual(self.fs.current, {})
        self.assertIn(["/usr/bin/systemctl", "stop", "47flare-host-lifecycle.target"], self.commands)
        self.assertIn(["/usr/bin/systemctl", "disable", "47flare-host-lifecycle.target"], self.commands)
        self.assertIn(["/usr/bin/systemctl", "daemon-reload"], self.commands[2:])

    def test_failed_recovery_is_explicit_and_preserves_backup(self):
        self.fs.fail_write = "systemd_unit"
        self.fs.fail_restore = "gateway_public_keys"
        with self.assertRaisesRegex(LifecycleError, "host_bootstrap_recovery_required"):
            self._install()
        self.assertIn("recovery_required", self.fs.states)
        self.assertEqual(set(self.fs.snapshots_by_request["d" * 32]), set(BOOTSTRAP_TARGETS))

    def test_rejects_bad_approval_before_any_write(self):
        with self.assertRaisesRegex(LifecycleError, "host_bootstrap_approval_denied"):
            with mock.patch("deploy.host_lifecycle.bootstrap_executor.os.name", "posix"), \
                 mock.patch("deploy.host_lifecycle.bootstrap_executor.os.geteuid", return_value=0, create=True):
                self.executor.install(approval_reference="other-approval-reference", manifest=self.manifest,
                                      request_id="d" * 32)
        self.assertEqual(self.fs.current, {})
        self.assertFalse(self.fs.backups)

    def test_rejects_unapproved_predecessor_before_backup(self):
        self.fs.current["lifecycle_agent"] = (b"foreign", 0o600, 0, 0)
        with self.assertRaisesRegex(LifecycleError, "host_bootstrap_predecessor_mismatch"):
            self._install()
        self.assertFalse(self.fs.backups)

    def test_rejects_missing_manifest_signature(self):
        manifest = BootstrapManifest(
            manifest_id=self.manifest.manifest_id, source_commit=self.manifest.source_commit,
            target_sha256=self.manifest.target_sha256,
            predecessor_sha256=self.manifest.predecessor_sha256)
        with self.assertRaisesRegex(LifecycleError, "host_bootstrap_signature_invalid"):
            with mock.patch("deploy.host_lifecycle.bootstrap_executor.os.name", "posix"), \
                 mock.patch("deploy.host_lifecycle.bootstrap_executor.os.geteuid", return_value=0, create=True):
                self.executor.install(approval_reference="admin-approval-20261205", manifest=manifest,
                                      request_id="d" * 32)
        self.assertFalse(self.fs.backups)

    def test_partial_transaction_is_recoverable_and_idempotent(self):
        self.fs.fail_write = "systemd_unit"
        self.fs.fail_restore = "gateway_public_keys"
        with self.assertRaisesRegex(LifecycleError, "host_bootstrap_recovery_required"):
            self._install()
        self.fs.fail_restore = None
        with mock.patch("deploy.host_lifecycle.bootstrap_executor.os.name", "posix"), \
             mock.patch("deploy.host_lifecycle.bootstrap_executor.os.geteuid", return_value=0, create=True):
            first = self.executor.recover("d" * 32)
            second = self.executor.recover("d" * 32)
        self.assertEqual((first.status, second.status), ("recovered", "recovered"))
        for key in BOOTSTRAP_TARGETS:
            self.assertNotIn(key, self.fs.current)

    def test_recovery_refuses_to_overwrite_unrelated_post_failure_bytes(self):
        self.fs.fail_write = "systemd_unit"
        self.fs.fail_restore = "gateway_public_keys"
        with self.assertRaisesRegex(LifecycleError, "host_bootstrap_recovery_required"):
            self._install()
        self.assertIn("recovery_required", self.fs.states)
        candidate = self.fs.current["lifecycle_agent"]
        self.fs.current["lifecycle_agent"] = (b"administrator-change", *candidate[1:])
        self.fs.fail_restore = None
        with mock.patch("deploy.host_lifecycle.bootstrap_executor.os.name", "posix"), \
             mock.patch("deploy.host_lifecycle.bootstrap_executor.os.geteuid",
                        return_value=0, create=True):
            with self.assertRaisesRegex(LifecycleError,
                                        "host_bootstrap_recovery_required"):
                self.executor.recover("d" * 32)
        self.assertEqual(self.fs.current["lifecycle_agent"][0], b"administrator-change")
        self.assertEqual(self.fs.state["status"], "recovery_required")


class BootstrapFilesystemPosixTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0,
                         "requires Linux/POSIX root ownership checks")
    def test_atomic_target_write_and_replace_failure_preserve_previous_bytes(self):
        with tempfile.TemporaryDirectory(dir="/root") as temp_root:
            target = Path(temp_root) / "lifecycle-agent"
            target.write_bytes(b"previous")
            os.chmod(target, 0o600)
            fs = FixedBootstrapFilesystem()
            fs.targets = {"lifecycle_agent": target}
            fs._atomic_write(target, b"candidate", 0o755, 0, 0)
            self.assertEqual(fs.read("lifecycle_agent"), (b"candidate", 0o755, 0, 0))
            with mock.patch("deploy.host_lifecycle.bootstrap_executor.os.replace",
                            side_effect=OSError("injected")):
                with self.assertRaisesRegex(LifecycleError, "host_bootstrap_atomic_replace_failed"):
                    fs._atomic_write(target, b"failed", 0o755, 0, 0)
            self.assertEqual(target.read_bytes(), b"candidate")
            self.assertEqual(list(Path(temp_root).glob(".lifecycle-agent.bootstrap-*")), [])

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0,
                         "requires Linux/POSIX root ownership checks")
    def test_mcp_bundle_read_uses_its_larger_fixed_artifact_bound(self):
        with tempfile.TemporaryDirectory(dir="/root") as temp_root:
            target = Path(temp_root) / "mcp-bundle.tar.gz"
            target.write_bytes(b"x" * (8 * 1024 * 1024 + 1))
            os.chmod(target, 0o600)
            fs = FixedBootstrapFilesystem()
            fs.targets = {"mcp_bundle": target}
            with mock.patch.object(fs, "_require_safe_parent"):
                observed = fs.read("mcp_bundle")
            self.assertEqual(len(observed[0]), 8 * 1024 * 1024 + 1)


class BootstrapFilesystemTransactionLinuxTests(unittest.TestCase):
    """Exercise the full bootstrap transaction on real files in a disposable Linux root."""

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0,
                         "requires Linux/POSIX root for ownership and mode assertions")
    def test_restart_and_restore_fault_is_recovered_idempotently(self):
        class FailOneRestore(FixedBootstrapFilesystem):
            fail_once = True

            def restore(self, directory, target_id, snapshot):
                if self.fail_once:
                    self.fail_once = False
                    raise LifecycleError("injected_restore_failure")
                return super().restore(directory, target_id, snapshot)

        with tempfile.TemporaryDirectory(dir="/root") as temp_root:
            root = Path(temp_root)
            filesystem = FailOneRestore()
            filesystem.targets = {
                target: root / (target + ".target") for target in BOOTSTRAP_TARGETS
            }
            filesystem.backup_root = root / "backups"
            filesystem.backup_root.mkdir(mode=0o700)
            os.chown(filesystem.backup_root, 0, 0)
            artifacts = {key: ("candidate-" + key).encode() for key in BOOTSTRAP_TARGETS}
            manifest = BootstrapManifest(
                manifest_id="host-bootstrap-v1-2026-12", source_commit="a" * 40,
                target_sha256={key: hashlib.sha256(value).hexdigest()
                               for key, value in artifacts.items()},
                predecessor_sha256={key: () for key in BOOTSTRAP_TARGETS},
                signing_key_id="bootstrap-1", signature=b"s" * 64)
            class Commands:
                fail_restart = True
                def __init__(self):
                    self.calls = []
                def __call__(self, argv):
                    self.calls.append(argv)
                    if argv == ["/usr/bin/systemctl", "restart",
                                "47flare-host-lifecycle.target"] and self.fail_restart:
                        self.fail_restart = False
                        raise LifecycleError("injected_restart_failure")

            commands = Commands()
            executor = HostBootstrapExecutor(
                trust=_Trust(), approval=_Approval(), artifacts=_Artifacts(artifacts),
                filesystem=filesystem, lock=_Lock(), command=commands)
            request_id = "d" * 32
            with mock.patch("deploy.host_lifecycle.bootstrap_executor.os.name", "posix"), \
                 mock.patch("deploy.host_lifecycle.bootstrap_executor.os.geteuid",
                            return_value=0, create=True):
                with self.assertRaisesRegex(LifecycleError,
                                            "host_bootstrap_recovery_required"):
                    executor.install(approval_reference="admin-approval-20261205",
                                     manifest=manifest, request_id=request_id)
            backup = filesystem.backup_root / request_id
            state = filesystem.read_state(backup)
            self.assertEqual(state["status"], "recovery_required")
            self.assertTrue(state["service_start_requested"])
            self.assertEqual(set(state["touched"]), set(BOOTSTRAP_TARGETS))
            for target in BOOTSTRAP_TARGETS:
                if state["targets"][target]["present"]:
                    self.assertTrue((backup / (target + ".bak")).exists())
                self.assertEqual(filesystem.targets[target].read_bytes(), artifacts[target])
            self.assertTrue(any(call[1:3] == ["restart", "47flare-host-lifecycle.target"]
                                for call in commands.calls))

            with mock.patch("deploy.host_lifecycle.bootstrap_executor.os.name", "posix"), \
                 mock.patch("deploy.host_lifecycle.bootstrap_executor.os.geteuid",
                            return_value=0, create=True):
                first = executor.recover(request_id)
                second = executor.recover(request_id)
            self.assertEqual((first.status, second.status), ("recovered", "recovered"))
            self.assertEqual(filesystem.read_state(backup)["status"], "recovered")
            self.assertTrue(all(not path.exists() for path in filesystem.targets.values()))
            self.assertIn(["/usr/bin/systemctl", "stop",
                           "47flare-host-lifecycle.target"], commands.calls)
            self.assertGreaterEqual(commands.calls.count(["/usr/bin/systemctl", "daemon-reload"]), 2)
            self.assertTrue(backup.is_dir())


class BootstrapSignatureTests(unittest.TestCase):
    def test_manifest_signature_is_verified_and_key_id_is_bound(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        values = {key: "a" * 64 for key in BOOTSTRAP_TARGETS}
        manifest = BootstrapManifest(
            manifest_id="host-bootstrap-v1-2026-12", source_commit="b" * 40,
            target_sha256=values, predecessor_sha256={key: () for key in BOOTSTRAP_TARGETS},
            signing_key_id="bootstrap-1")
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw)
        signature = private_key.sign(manifest.signed_bytes())
        trust = BootstrapTrustStore({"bootstrap-1": public_key},
                                    {"admin-1": b"a" * 32})
        self.assertTrue(trust.verify("bootstrap-1", signature, manifest.signed_bytes()))
        self.assertFalse(trust.verify("other-key", signature, manifest.signed_bytes()))
        self.assertFalse(trust.verify("bootstrap-1", signature, manifest.signed_bytes() + b"x"))


if __name__ == "__main__":
    unittest.main()
