"""Root/POSIX proof for the shared deployment flock; run under sudo on Linux."""
import os
import tempfile
import unittest
from pathlib import Path

from deploy.host_lifecycle.service import FlockDeploymentLock, LifecycleError


@unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0,
                     "requires Linux/POSIX root to verify the production lock contract")
class LinuxGlobalLockTests(unittest.TestCase):
    def test_existing_shared_inode_serializes_dispatchers_and_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "47flare-plugin-deploy.lock"
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            os.chown(path, 0, 0)
            path.chmod(0o600)
            lock = FlockDeploymentLock(path, timeout=0)
            with lock.exclusive():
                with self.assertRaisesRegex(LifecycleError, "host_operation_busy"):
                    with FlockDeploymentLock(path, timeout=0).exclusive():
                        self.fail("second process-equivalent lock acquisition must block")
            with lock.exclusive():
                pass

            link = Path(temp) / "linked.lock"
            link.symlink_to(path)
            with self.assertRaisesRegex(LifecycleError, "host_lock_unavailable|host_lock_invalid"):
                with FlockDeploymentLock(link).exclusive():
                    self.fail("symlink lock path must be rejected")


if __name__ == "__main__":
    unittest.main()
