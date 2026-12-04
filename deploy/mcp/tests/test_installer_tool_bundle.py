from __future__ import annotations

import hashlib
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import patch
import unittest

from deploy.mcp import build_bundle


def make_pip_wheel(path: Path) -> bytes:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "pip-25.3.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: pip\nVersion: 25.3\n\n",
        )
        archive.writestr("pip/__init__.py", "__version__ = '25.3'\n")
    return path.read_bytes()


class InstallerToolBundleTests(unittest.TestCase):
    def test_installer_tool_is_optional_and_separate_from_runtime_lock(self):
        self.assertEqual(build_bundle._installer_files(None, None), {})
        self.assertIn("0.2.0", build_bundle.LOCK.read_text(encoding="utf-8"))

    def test_separate_pip_tool_lock_and_wheel_are_packaged(self):
        with tempfile.TemporaryDirectory(dir=build_bundle.LOCK.parent) as temp:
            root = Path(temp)
            lock = root / "requirements-linux-cp311-installer.lock"
            lock.write_text(
                "pip==25.3 --hash=sha256:" + "a" * 64 + "\n", encoding="utf-8")
            wheelhouse = root / "installer-wheelhouse"
            wheelhouse.mkdir()
            wheel = wheelhouse / "pip-25.3-py3-none-any.whl"
            payload = make_pip_wheel(wheel)
            digest = hashlib.sha256(payload).hexdigest()
            lock.write_text(
                "pip==25.3 --hash=sha256:" + digest + "\n", encoding="utf-8")
            with patch.object(build_bundle, "PINNED_INSTALLER_SHA256", digest):
                result = build_bundle._installer_files(wheelhouse, lock)
            self.assertEqual(set(result), {
                "installer-requirements.lock",
                "installer-wheelhouse/pip-25.3-py3-none-any.whl",
            })
            self.assertEqual(result["installer-wheelhouse/pip-25.3-py3-none-any.whl"], payload)
            self.assertIn("--hash=sha256:" + digest, result["installer-requirements.lock"].decode())

    def test_installer_bundle_requires_pair_and_exact_pip_pin(self):
        with tempfile.TemporaryDirectory(dir=build_bundle.LOCK.parent) as temp:
            root = Path(temp)
            lock = root / "requirements-linux-cp311-installer.lock"
            lock.write_text(
                "pip==25.3 --hash=sha256:" + "a" * 64 + "\n", encoding="utf-8")
            wheelhouse = root / "installer-wheelhouse"
            wheelhouse.mkdir()
            with self.assertRaisesRegex(build_bundle.BundleError, "required"):
                build_bundle._installer_files(wheelhouse, None)
            with self.assertRaisesRegex(build_bundle.BundleError, "lock_pin_mismatch"):
                build_bundle._installer_files(wheelhouse, lock)

    def test_installer_wheel_rejects_duplicate_members_and_wrong_identity(self):
        with tempfile.TemporaryDirectory(dir=build_bundle.LOCK.parent) as temp:
            root = Path(temp)
            lock = root / "requirements-linux-cp311-installer.lock"
            wheelhouse = root / "installer-wheelhouse"
            wheelhouse.mkdir()
            wheel = wheelhouse / "pip-25.3-py3-none-any.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr("pip-25.3.dist-info/METADATA", "Name: not-pip\nVersion: 25.3\n")
                archive.writestr("pip/__init__.py", "")
            payload = wheel.read_bytes()
            digest = hashlib.sha256(payload).hexdigest()
            lock.write_text("pip==25.3 --hash=sha256:" + digest + "\n", encoding="utf-8")
            with patch.object(build_bundle, "PINNED_INSTALLER_SHA256", digest):
                with self.assertRaisesRegex(build_bundle.BundleError, "identity_mismatch"):
                    build_bundle._installer_files(wheelhouse, lock)

    def test_installer_wheel_requires_canonical_filename(self):
        with tempfile.TemporaryDirectory(dir=build_bundle.LOCK.parent) as temp:
            root = Path(temp)
            lock = root / "requirements-linux-cp311-installer.lock"
            wheelhouse = root / "installer-wheelhouse"
            wheelhouse.mkdir()
            wheel = wheelhouse / "other-name.whl"
            payload = make_pip_wheel(wheel)
            digest = hashlib.sha256(payload).hexdigest()
            lock.write_text("pip==25.3 --hash=sha256:" + digest + "\n", encoding="utf-8")
            with patch.object(build_bundle, "PINNED_INSTALLER_SHA256", digest):
                with self.assertRaisesRegex(build_bundle.BundleError, "installer_wheel_invalid"):
                    build_bundle._installer_files(wheelhouse, lock)


if __name__ == "__main__":
    unittest.main()
