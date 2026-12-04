from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from deploy.mcp import build_bundle


class BuildBundleLockSelectionTests(unittest.TestCase):
    def test_default_keeps_the_existing_read_only_lock(self):
        self.assertEqual(build_bundle._lock_bytes(None),
                         build_bundle.LOCK.read_bytes())

    def test_candidate_lock_can_be_selected_without_replacing_default(self):
        with tempfile.TemporaryDirectory(dir=build_bundle.LOCK.parent) as directory:
            path = Path(directory) / "requirements-linux-cp311-actions.lock"
            payload = ("47flare-mission-control-mcp==0.3.0 "
                       "--hash=sha256:" + "a" * 64 + "\n").encode()
            path.write_bytes(payload)
            self.assertEqual(build_bundle._lock_bytes(path), payload)
            self.assertNotEqual(path, build_bundle.LOCK)
            self.assertIn("0.2.0", build_bundle.LOCK.read_text(encoding="utf-8"))

    def test_action_lock_pins_the_linux_built_mcp_wheel(self):
        candidate = build_bundle.LOCK.parent / "requirements-linux-cp311-actions.lock"
        payload = build_bundle._lock_bytes(candidate).decode("utf-8")
        self.assertIn(
            "47flare-mission-control-mcp==0.3.0 "
            "--hash=sha256:8a87ace43c9bc156322e817680208fce15fec49f86500a03267846268bc56a8d",
            payload)
        self.assertNotIn("d04d740b874ea73660f395da897b5229877d799b116aba50db01c74661cc82e5",
                         payload)
        self.assertIn("0.2.0", build_bundle.LOCK.read_text(encoding="utf-8"))

    def test_lock_path_outside_deploy_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "requirements-linux-cp311-actions.lock"
            path.write_text("synthetic", encoding="utf-8")
            with self.assertRaises(build_bundle.BundleError):
                build_bundle._lock_bytes(path)


if __name__ == "__main__":
    unittest.main()
