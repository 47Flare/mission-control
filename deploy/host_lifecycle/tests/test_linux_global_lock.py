"""Root/POSIX proof for the shared deployment flock; run under sudo on Linux."""
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deploy.host_lifecycle.service import FlockDeploymentLock, LifecycleError
from core.deployment_lock import DeploymentLockError, deployment_lock
from deploy.host_lifecycle.admin_cli import _provision_global_lock
from dev import core_release_promote
from deploy.mcp import caddy_routes, host_runtime


@unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0,
                     "requires Linux/POSIX root to verify the production lock contract")
class LinuxGlobalLockTests(unittest.TestCase):
    def test_admin_provision_creates_or_migrates_one_root_flarecore_inode(self):
        import grp
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "47flare-plugin-deploy.lock"
            _provision_global_lock(path)
            first = path.stat(follow_symlinks=False)
            self.assertEqual((first.st_uid, first.st_gid, first.st_mode & 0o777),
                             (0, grp.getgrnam("flarecore").gr_gid, 0o640))
            with deployment_lock("shared", path=path, timeout=0):
                pass
            inode = first.st_ino
            _provision_global_lock(path)
            self.assertEqual(path.stat(follow_symlinks=False).st_ino, inode)
            self.assertEqual(path.stat(follow_symlinks=False).st_mode & 0o777, 0o640)

            legacy = Path(temp) / "legacy.lock"
            fd = os.open(legacy, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            os.chown(legacy, 0, 0)
            legacy_inode = legacy.stat(follow_symlinks=False).st_ino
            _provision_global_lock(legacy)
            migrated = legacy.stat(follow_symlinks=False)
            self.assertEqual((migrated.st_ino, migrated.st_uid, migrated.st_gid,
                              migrated.st_mode & 0o777),
                             (legacy_inode, 0, grp.getgrnam("flarecore").gr_gid, 0o640))

    def test_admin_lock_provision_failure_is_retryable_without_orphaning_bad_inode(self):
        import grp
        from deploy.host_lifecycle import admin_cli
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            created = parent / "new.lock"
            with patch.object(admin_cli.os, "fchown", side_effect=OSError("injected")):
                with self.assertRaisesRegex(LifecycleError,
                                            "host_bootstrap_global_lock_provision_failed"):
                    _provision_global_lock(created)
            self.assertFalse(created.exists())
            _provision_global_lock(created)
            self.assertEqual(created.stat().st_gid, grp.getgrnam("flarecore").gr_gid)

            legacy = parent / "legacy.lock"
            fd = os.open(legacy, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            os.chown(legacy, 0, 0)
            inode = legacy.stat(follow_symlinks=False).st_ino
            real_fchmod = os.fchmod
            calls = 0

            def fail_migration_once(fd, mode):
                nonlocal calls
                if calls == 0:
                    calls += 1
                    raise OSError("injected migration failure")
                return real_fchmod(fd, mode)

            with patch.object(admin_cli.os, "fchmod", side_effect=fail_migration_once):
                with self.assertRaisesRegex(LifecycleError,
                                            "host_bootstrap_global_lock_provision_failed"):
                    _provision_global_lock(legacy)
            restored = legacy.stat(follow_symlinks=False)
            self.assertEqual((restored.st_ino, restored.st_uid, restored.st_gid,
                              stat.S_IMODE(restored.st_mode)),
                             (inode, 0, 0, 0o600))
            _provision_global_lock(legacy)
            self.assertEqual(legacy.stat().st_gid, grp.getgrnam("flarecore").gr_gid)

    def test_existing_shared_inode_serializes_dispatchers_and_rejects_symlink(self):
        import grp
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "47flare-plugin-deploy.lock"
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            os.chown(path, 0, grp.getgrnam("flarecore").gr_gid)
            path.chmod(0o640)
            lock = FlockDeploymentLock(path, timeout=0)
            with lock.exclusive():
                with self.assertRaisesRegex(LifecycleError, "host_operation_busy"):
                    with FlockDeploymentLock(path, timeout=0).exclusive():
                        self.fail("second process-equivalent lock acquisition must block")
            with lock.exclusive():
                pass
            with deployment_lock("shared", path=path, timeout=0):
                with deployment_lock("shared", path=path, timeout=0):
                    with self.assertRaisesRegex(DeploymentLockError, "deployment_lock_busy"):
                        with deployment_lock("exclusive", path=path, timeout=0):
                            self.fail("exclusive must conflict with shared Core holders")
            with patch.object(core_release_promote, "DEPLOY_LOCK", path):
                with self.assertRaisesRegex(core_release_promote.DeployError,
                                            "deployment_lock_creation_forbidden"):
                    with core_release_promote._file_lock(path, create=True):
                        self.fail("release promoter must not create the global lock")
                with deployment_lock("shared", path=path, timeout=0):
                    with self.assertRaisesRegex(core_release_promote.DeployError, "deployment_busy"):
                        with core_release_promote._file_lock(path, create=False):
                            self.fail("release promoter must share the same global inode")
            with lock.exclusive():
                pass

            link = Path(temp) / "linked.lock"
            link.symlink_to(path)
            with self.assertRaisesRegex(LifecycleError, "host_lock_unavailable|host_lock_invalid"):
                with FlockDeploymentLock(link).exclusive():
                    self.fail("symlink lock path must be rejected")
            parent_link = Path(temp) / "linked-parent"
            parent_link.symlink_to(Path(temp), target_is_directory=True)
            with self.assertRaisesRegex(DeploymentLockError,
                                        "deployment_lock_parent_invalid"):
                with deployment_lock("shared", path=parent_link / "lock", timeout=0):
                    self.fail("symlink parent must be rejected")

    def test_caddy_and_mcp_mutations_conflict_with_core_shared_inode(self):
        import grp
        from contextlib import contextmanager
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "47flare-plugin-deploy.lock"
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o640)
            os.close(fd)
            os.chown(path, 0, grp.getgrnam("flarecore").gr_gid)
            path.chmod(0o640)

            @contextmanager
            def at_test_path(mode, *, timeout=0):
                with deployment_lock(mode, path=path, timeout=timeout):
                    yield

            with deployment_lock("shared", path=path, timeout=0):
                with patch.object(host_runtime, "LOCK", path):
                    with self.assertRaisesRegex(host_runtime.OperationError, "mcp_operation_busy"):
                        with host_runtime._lock():
                            self.fail("MCP mutation entered under Core shared deployment lock")
                with patch("core.deployment_lock.deployment_lock", at_test_path):
                    with self.assertRaisesRegex(caddy_routes.RouteUpdateError,
                                                "caddy_update_busy"):
                        with caddy_routes.operation_lock():
                            self.fail("Caddy mutation entered under Core shared deployment lock")


if __name__ == "__main__":
    unittest.main()
