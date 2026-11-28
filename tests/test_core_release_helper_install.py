import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


MODULE_PATH = Path(__file__).parents[1] / "dev" / "core_release_promote.py"
SPEC = importlib.util.spec_from_file_location("core_release_promote_helper", MODULE_PATH)
PROMOTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROMOTER)


class CoreReleaseHelperInstallTests(unittest.TestCase):
    def test_install_backs_up_exact_current_helper_even_when_legacy_backup_exists(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            backups = root / "private-backups"
            backups.mkdir()
            destination = root / "sbin" / "47flare-core-release-promote.py"
            destination.parent.mkdir()
            destination.write_bytes(b"currently-installed-helper")
            (backups / "core-release-helper-previous.py").write_bytes(b"older-helper")
            source = root / "new-helper.py"
            source.write_bytes(b"candidate-helper")
            expected = hashlib.sha256(source.read_bytes()).hexdigest()

            with patch.object(PROMOTER, "PRIVATE_BACKUPS", backups), \
                    patch.object(PROMOTER, "HELPER_DESTINATION", destination), \
                    patch.object(PROMOTER.os, "geteuid", return_value=0, create=True), \
                    patch.object(PROMOTER.os, "chown", create=True), \
                    patch.object(PROMOTER.os, "O_NOFOLLOW", 0, create=True), \
                    patch.object(PROMOTER.os, "chmod"):
                result = PROMOTER.install_self(source, expected)

            self.assertEqual(result["status"], "helper_installed")
            self.assertEqual(destination.read_bytes(), b"candidate-helper")
            self.assertEqual((backups / "core-release-helper-previous.py").read_bytes(),
                             b"older-helper")
            previous_sha = hashlib.sha256(b"currently-installed-helper").hexdigest()
            preserved = list(backups.glob(f"core-release-helper-previous-*-{previous_sha[:12]}.py"))
            self.assertEqual(len(preserved), 1)
            self.assertEqual(preserved[0].read_bytes(), b"currently-installed-helper")


if __name__ == "__main__":
    unittest.main()
