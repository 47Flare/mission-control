"""Fault-injection coverage for transactional MCP install recovery."""
import contextlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from deploy.mcp import host_runtime
from deploy.mcp.host_runtime import OperationError


@unittest.skipUnless(os.name == "posix", "recovery filesystem semantics require POSIX")
class InstallRecoveryTransactionTests(unittest.TestCase):
    backup_id = "mcp-host-20261205T120000Z-1234abcd"
    candidate_name = "mcp-7654321"

    def test_state_backup_uses_preprovisioned_directories_without_chmod(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            parent = root / "private-backups"
            backups = parent / "mcp-host"
            backups.mkdir(parents=True)
            parent.chmod(0o700)
            backups.chmod(0o700)
            unit = root / "etc/47flare-mission-control-mcp.service"
            unit.parent.mkdir()
            unit.write_bytes(b"[Service]\nUser=flarecore\nExecStart=/current\n")
            unit.chmod(0o644)
            current = root / "mcp/current"
            releases = root / "mcp/releases"
            releases.mkdir(parents=True)
            old_release = releases / "mcp-1234567"
            old_release.mkdir()
            current.symlink_to(old_release, target_is_directory=True)
            with patch.object(host_runtime, "BACKUPS", backups), \
                    patch.object(host_runtime, "CORE_ENV", root / "core.env"), \
                    patch.object(host_runtime, "MCP_ENV", root / "mcp.env"), \
                    patch.object(host_runtime, "CORE_DROPIN", root / "core.conf"), \
                    patch.object(host_runtime, "MCP_UNIT", unit), \
                    patch.object(host_runtime, "MCP_ROOT", current.parent), \
                    patch.object(host_runtime, "RELEASES", releases), \
                    patch("deploy.mcp.host_runtime.os.chmod",
                          side_effect=AssertionError("backup must not chmod parents")):
                for target, expected in (
                        (Path("releases") / old_release.name,
                         str(Path("releases") / old_release.name)),
                        (old_release, str(old_release))):
                    current.unlink()
                    current.symlink_to(target, target_is_directory=True)
                    backup_id = host_runtime._state_backup((True, True))
                    backup = backups / backup_id
                    manifest = json.loads(
                        (backup / "manifest.json").read_text(encoding="utf-8"))
                    self.assertTrue((backup / "mcp_unit.bak").is_file())
                    self.assertEqual(manifest["current_target"], expected)
                    self.assertEqual(manifest["files"]["mcp_unit"]["sha256"],
                                     host_runtime._sha(unit.read_bytes()))
                    self.assertEqual(backup.stat().st_mode & 0o777, 0o700)

    def test_state_backup_rejects_untrusted_preprovisioned_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            parent = root / "private-backups"
            backups = parent / "mcp-host"
            backups.mkdir(parents=True)
            parent.chmod(0o700)
            backups.chmod(0o755)
            with patch.object(host_runtime, "BACKUPS", backups):
                with self.assertRaisesRegex(OperationError, "mcp_backup_directory_invalid"):
                    host_runtime._state_backup()
            self.assertEqual(list(backups.iterdir()), [])

    def fixture(self, root: Path):
        mcp_root = root / "mcp"
        releases = mcp_root / "releases"
        staging = root / "staging"
        backups = root / "backups"
        mcp_root.mkdir()
        releases.mkdir()
        staging.mkdir()
        transaction_staging = staging / ".mcp-install-abcdefgh"
        transaction_staging.mkdir(mode=0o700)
        backup_dir = backups / self.backup_id
        backup_dir.mkdir(parents=True)
        old_release = releases / "mcp-1234567"
        candidate = releases / self.candidate_name
        old_release.mkdir()
        candidate.mkdir()
        current = mcp_root / "current"
        current.symlink_to(candidate, target_is_directory=True)
        unit = root / "etc/47flare-mission-control-mcp.service"
        unit.parent.mkdir()
        old_unit = b"[Service]\nUser=flarecore\nExecStart=/old\n"
        unit.write_bytes(b"[Service]\nUser=flarecore\nExecStart=/candidate\n")
        unit.chmod(0o644)
        backup_file = backup_dir / "mcp_unit.bak"
        backup_file.write_bytes(old_unit)
        backup_file.chmod(0o600)
        previous = str(old_release)
        saved = {
            "path": str(unit), "exists": True,
            "sha256": host_runtime._sha(old_unit), "mode": 0o644,
            "uid": unit.stat().st_uid, "gid": unit.stat().st_gid,
        }
        manifest = {
            "format": 1, "backup_id": self.backup_id,
            "current_target": previous, "mcp_unit_state": {"active": True, "enabled": True},
            "files": {
                "core_env": {"path": str(root / "core.env"), "exists": False},
                "mcp_env": {"path": str(root / "mcp.env"), "exists": False},
                "core_dropin": {"path": str(root / "core.conf"), "exists": False},
                "mcp_unit": saved,
            },
        }
        journal = {
            "format": 1, "backup_id": self.backup_id, "release": self.candidate_name,
            "previous_target": previous, "previous_active": True, "previous_enabled": True,
            "staging_path": str(transaction_staging), "phase": "activate", "status": "in_progress",
            "original_failure": "mcp_service_inactive", "recovery_failure": None,
        }
        return mcp_root, releases, staging, backups, unit, old_release, candidate, old_unit, manifest, journal

    def run_recovery(self, root: Path, *, fail_code: str | None = None):
        (mcp_root, releases, staging, backups, unit, old_release, candidate,
         old_unit, manifest, journal) = self.fixture(root)
        backup_dir = backups / self.backup_id
        (backup_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (backup_dir / "install-recovery.json").write_text(json.dumps(journal), encoding="utf-8")
        (backup_dir / "install-recovery.json").chmod(0o600)
        marker = mcp_root / host_runtime.RECOVERY_MARKER
        marker.write_text(self.backup_id + "\n", encoding="ascii")
        marker.chmod(0o600)

        values = (mcp_root, releases, staging, backups, unit, old_release,
                  candidate, old_unit, manifest, journal)
        return self.patch_recovery(values, fail_code=fail_code), values

    def patch_recovery(self, values, *, fail_code: str | None = None):
        (mcp_root, releases, staging, backups, unit, old_release,
         candidate, old_unit, manifest, journal) = values

        def restore(_backup_id):
            if fail_code == "mcp_recovery_unit_restore_failed":
                raise OperationError(fail_code)
            unit.write_bytes(old_unit)
            unit.chmod(0o644)

        def run(*args, failure_code="mcp_host_operation_failed"):
            if fail_code == failure_code:
                raise OperationError(failure_code)

        stack = contextlib.ExitStack()
        stack.enter_context(patch.object(host_runtime, "MCP_ROOT", mcp_root))
        stack.enter_context(patch.object(host_runtime, "RELEASES", releases))
        stack.enter_context(patch.object(host_runtime, "STAGING", staging))
        stack.enter_context(patch.object(host_runtime, "BACKUPS", backups))
        stack.enter_context(patch.object(host_runtime, "MCP_UNIT", unit))
        stack.enter_context(patch("deploy.mcp.host_runtime._validate_backup", return_value=manifest))
        stack.enter_context(patch("deploy.mcp.host_runtime._restore_config_unit_only", side_effect=restore))
        stack.enter_context(patch("deploy.mcp.host_runtime._verify_effective_systemd_unit"))
        stack.enter_context(patch("deploy.mcp.host_runtime._verify_service_state"))
        stack.enter_context(patch("deploy.mcp.host_runtime._run", side_effect=run))
        return stack

    def test_recovery_restores_current_unit_and_service_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stack, values = self.run_recovery(root)
            with stack:
                result = host_runtime._recover_install_transaction(self.backup_id, self.candidate_name)
                self.assertEqual(result["status"], "recovered")
                self.assertEqual(result["original_failure"], "mcp_service_inactive")
                again = host_runtime._recover_install_transaction(self.backup_id, self.candidate_name)
                self.assertEqual(again["status"], "recovered")
            mcp_root, _, _, backups, unit, old_release, candidate, old_unit, manifest, _ = values
            self.assertEqual(Path(os.readlink(mcp_root / "current")), old_release)
            self.assertEqual(unit.read_bytes(), old_unit)
            self.assertEqual(unit.stat().st_mode & 0o777, 0o644)
            self.assertEqual(unit.stat().st_uid, manifest["files"]["mcp_unit"]["uid"])
            self.assertEqual(unit.stat().st_gid, manifest["files"]["mcp_unit"]["gid"])
            self.assertFalse(candidate.exists())
            self.assertTrue((backups / self.backup_id / "manifest.json").exists())
            self.assertFalse((mcp_root / host_runtime.RECOVERY_MARKER).exists())
            self.assertFalse((values[2] / ".mcp-install-abcdefgh").exists())

    def test_unit_restore_and_daemon_reload_failures_are_explicit_and_retryable(self):
        for fail_code in ("mcp_recovery_service_stop_failed", "mcp_recovery_unit_restore_failed",
                          "mcp_recovery_daemon_reload_failed", "mcp_recovery_restart_failed"):
            with self.subTest(fail_code=fail_code), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                stack, values = self.run_recovery(root, fail_code=fail_code)
                with stack:
                    with self.assertRaisesRegex(OperationError, "mcp_recovery_required"):
                        host_runtime._recover_install_transaction(self.backup_id, self.candidate_name)
                mcp_root, _, _, backups, _, old_release, candidate, *_ = values
                saved = json.loads((backups / self.backup_id / "install-recovery.json").read_text())
                self.assertEqual(saved["status"], "recovery_required")
                self.assertEqual(saved["original_failure"], "mcp_service_inactive")
                self.assertEqual(saved["recovery_failure"], fail_code)
                self.assertTrue((backups / self.backup_id / "manifest.json").exists())
                self.assertTrue(old_release.exists())
                self.assertTrue(candidate.exists())
                self.assertTrue((mcp_root / host_runtime.RECOVERY_MARKER).exists())
                self.assertTrue((values[2] / ".mcp-install-abcdefgh").exists())
                # Retry without injected failure; the same journal and backup finish recovery.
                stack2 = self.patch_recovery(values)
                with stack2:
                    result = host_runtime._recover_install_transaction(self.backup_id, self.candidate_name)
                self.assertEqual(result["status"], "recovered")
                self.assertFalse((values[2] / ".mcp-install-abcdefgh").exists())

    def test_symlink_swap_failure_preserves_previous_release_and_pending_link(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stack, values = self.run_recovery(root)
            mcp_root, releases, *_ = values
            original_replace = os.replace

            def failing_replace(source, target):
                if Path(source).name == ".current-rollback":
                    raise OSError("fault injected")
                return original_replace(source, target)

            with stack, patch("deploy.mcp.host_runtime.os.replace", side_effect=failing_replace):
                with self.assertRaisesRegex(OperationError, "mcp_recovery_required"):
                    host_runtime._recover_install_transaction(self.backup_id, self.candidate_name)
            self.assertTrue((releases / "mcp-1234567").exists())
            self.assertTrue((mcp_root / ".current-rollback").is_symlink())
            self.assertEqual(Path(os.readlink(mcp_root / "current")).name, self.candidate_name)

    def test_failed_rollback_link_cleanup_keeps_recovery_record_and_retries(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stack, values = self.run_recovery(root)
            mcp_root, *_ = values
            old_release = mcp_root / "releases/mcp-1234567"
            # Simulate interruption after atomic replacement, leaving a duplicate
            # rollback symlink that cleanup must preserve until the retry.
            pending = mcp_root / ".current-rollback"
            pending.symlink_to(old_release, target_is_directory=True)
            original_unlink = Path.unlink
            original_replace = os.replace

            def replace_then_leave_duplicate(source, target):
                result = original_replace(source, target)
                if Path(source).name == ".current-rollback":
                    pending.symlink_to(old_release, target_is_directory=True)
                return result

            def failing_unlink(path, *args, **kwargs):
                if path.name == ".current-rollback":
                    raise OSError("fault injected")
                return original_unlink(path, *args, **kwargs)

            with stack, patch("deploy.mcp.host_runtime.os.replace", side_effect=replace_then_leave_duplicate), \
                    patch.object(Path, "unlink", failing_unlink):
                with self.assertRaisesRegex(OperationError, "mcp_recovery_required"):
                    host_runtime._recover_install_transaction(self.backup_id, self.candidate_name)
            self.assertEqual(Path(os.readlink(mcp_root / "current")), old_release)
            self.assertTrue(pending.is_symlink())
            saved = json.loads((values[3] / self.backup_id / "install-recovery.json").read_text())
            self.assertEqual(saved["status"], "recovery_required")
            retry = self.patch_recovery(values)
            with retry:
                result = host_runtime._recover_install_transaction(self.backup_id, self.candidate_name)
            self.assertEqual(result["status"], "recovered")
            self.assertFalse(pending.exists())
            self.assertFalse((values[2] / ".mcp-install-abcdefgh").exists())

    def test_interruption_during_rollback_leaves_recovery_required_and_resumes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stack, values = self.run_recovery(root)
            run = stack.enter_context(patch("deploy.mcp.host_runtime._run",
                                            side_effect=KeyboardInterrupt()))
            with stack:
                with self.assertRaisesRegex(OperationError, "mcp_recovery_required"):
                    host_runtime._recover_install_transaction(self.backup_id, self.candidate_name)
            state = json.loads((values[3] / self.backup_id / "install-recovery.json").read_text())
            self.assertEqual(state["status"], "recovery_required")
            self.assertTrue((values[0] / host_runtime.RECOVERY_MARKER).exists())
            retry = self.patch_recovery(values)
            with retry:
                result = host_runtime._recover_install_transaction(self.backup_id, self.candidate_name)
            self.assertEqual(result["status"], "recovered")
            self.assertFalse((values[2] / ".mcp-install-abcdefgh").exists())

    def test_explicit_rollback_delegates_to_shared_locked_recovery(self):
        with patch("deploy.mcp.host_runtime._require_root"), \
                patch("deploy.mcp.host_runtime._lock", return_value=contextlib.nullcontext()), \
                patch("deploy.mcp.host_runtime._recover_install_transaction",
                      return_value={"status": "recovered"}) as recover:
            host_runtime.rollback_install(self.backup_id, self.candidate_name)
        recover.assert_called_once_with(self.backup_id, self.candidate_name)

    def test_recovery_refuses_unrelated_current_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mcp_root = root / "mcp"
            releases = mcp_root / "releases"
            releases.mkdir(parents=True)
            unexpected = releases / "mcp-9999999"
            unexpected.mkdir()
            current = mcp_root / "current"
            current.symlink_to(unexpected, target_is_directory=True)
            with patch.object(host_runtime, "RELEASES", releases):
                with self.assertRaisesRegex(OperationError, "mcp_recovery_current_unexpected"):
                    host_runtime._validate_recovery_current_state(
                        current, self.candidate_name, str(releases / "mcp-1234567"))


class PreviousTargetParsingTests(unittest.TestCase):
    def test_release_id_accepts_absolute_and_mcp_root_relative_targets(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "mcp"
            releases = root / "releases"
            with patch.object(host_runtime, "MCP_ROOT", root), \
                    patch.object(host_runtime, "RELEASES", releases):
                self.assertEqual(host_runtime._release_id_from_previous_target(
                    str(releases / "mcp-bde35ee")), "mcp-bde35ee")
                self.assertEqual(host_runtime._release_id_from_previous_target(
                    "releases/mcp-bde35ee"), "mcp-bde35ee")
                self.assertIsNone(host_runtime._release_id_from_previous_target(
                    "../releases/mcp-bde35ee"))
                self.assertIsNone(host_runtime._release_id_from_previous_target(
                    "releases/../../other/mcp-bde35ee"))


@unittest.skipUnless(os.name == "posix", "staging cleanup ownership requires POSIX")
class TransactionStagingCleanupTests(unittest.TestCase):
    def test_journal_bound_staging_cleanup_is_idempotent(self):
        with tempfile.TemporaryDirectory() as temp:
            staging = Path(temp) / "staging"
            staging.mkdir(mode=0o700)
            work = staging / ".mcp-install-abcdefgh"
            work.mkdir(mode=0o700)
            (work / "wheelhouse").mkdir(mode=0o700)
            journal = {"staging_path": str(work)}
            with patch.object(host_runtime, "STAGING", staging):
                host_runtime._cleanup_transaction_staging(journal)
                host_runtime._cleanup_transaction_staging(journal)
            self.assertFalse(work.exists())
            self.assertIsNone(journal["staging_path"])

    def test_staging_cleanup_rejects_untrusted_paths_and_symlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            staging = root / "staging"
            staging.mkdir(mode=0o700)
            outside = root / ".mcp-install-abcdefgh"
            outside.mkdir(mode=0o700)
            symlink = staging / ".mcp-install-abcdefgh"
            symlink.symlink_to(outside, target_is_directory=True)
            with patch.object(host_runtime, "STAGING", staging):
                with self.assertRaisesRegex(OperationError, "mcp_recovery_staging_path_invalid"):
                    host_runtime._cleanup_transaction_staging({"staging_path": str(outside)})
                with self.assertRaisesRegex(OperationError, "mcp_recovery_staging_directory_invalid"):
                    host_runtime._cleanup_transaction_staging({"staging_path": str(symlink)})
            self.assertTrue(outside.is_dir())


if __name__ == "__main__":
    unittest.main()
