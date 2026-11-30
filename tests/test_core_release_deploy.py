from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch


MODULE_PATH = Path(__file__).parents[1] / "dev" / "core_release_promote.py"
SPEC = importlib.util.spec_from_file_location("core_release_promote", MODULE_PATH)
PROMOTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROMOTER)


class CoreReleasePackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        subprocess.run(("git", "init", "-q", str(self.repo)), check=True)
        subprocess.run(("git", "-C", str(self.repo), "config", "user.name", "Test"), check=True)
        subprocess.run(("git", "-C", str(self.repo), "config", "user.email", "test@example.test"), check=True)
        (self.repo / "templates").mkdir()
        (self.repo / "templates" / "screen.html").write_text("<main>old</main>\n", encoding="utf-8")
        (self.repo / "tests").mkdir()
        (self.repo / "tests" / "test_screen.py").write_text("assert False\n", encoding="utf-8")
        subprocess.run(("git", "-C", str(self.repo), "add", "."), check=True)
        subprocess.run(("git", "-C", str(self.repo), "commit", "-qm", "base"), check=True)
        (self.repo / "templates" / "screen.html").write_text("<main>new</main>\n", encoding="utf-8")
        (self.repo / "tests" / "test_screen.py").write_text("assert True\n", encoding="utf-8")
        subprocess.run(("git", "-C", str(self.repo), "add", "."), check=True)
        subprocess.run(("git", "-C", str(self.repo), "commit", "-qm", "overlay"), check=True)
        self.commit = subprocess.check_output(
            ("git", "-C", str(self.repo), "rev-parse", "HEAD"), text=True).strip()
        self.branch = "feature/core-release-test"
        self.release = "atlas-core-test-1234567"
        self.archive = self.root / "overlay.tar.gz"

    def tearDown(self):
        self.temp.cleanup()

    def test_package_contains_only_selected_commit_files_with_hashes(self):
        result = PROMOTER.package_overlay(
            self.repo, self.commit, self.branch, self.release,
            ["templates/screen.html", "tests/test_screen.py"], self.archive)
        self.assertEqual(result["release"], self.release)
        expected_sha = hashlib.sha256(b"<main>new</main>\n").hexdigest()
        self.assertEqual(result["files"]["templates/screen.html"], expected_sha)
        manifest, files = PROMOTER._read_archive(
            self.archive, hashlib.sha256(self.archive.read_bytes()).hexdigest(), self.release)
        self.assertEqual(set(files), {"templates/screen.html", "tests/test_screen.py"})
        self.assertEqual(manifest["source_commit"], self.commit)

    def test_rejects_path_traversal(self):
        with self.assertRaises(PROMOTER.DeployError):
            PROMOTER._safe_relative("templates/../../instance/plugins.json")
        with self.assertRaises(PROMOTER.DeployError):
            PROMOTER._safe_relative("C:/absolute/path")

    def test_rejects_archive_symlink(self):
        archive_path = self.root / "symlink.tar.gz"
        manifest = {"format": 1, "release": self.release, "source_branch": self.branch,
                    "source_commit": self.commit, "files": {"templates/a.html": "0" * 64}}
        with tarfile.open(archive_path, "w:gz") as archive:
            encoded = json.dumps(manifest).encode()
            member = tarfile.TarInfo("overlay.json")
            member.size = len(encoded)
            archive.addfile(member, io.BytesIO(encoded))
            link = tarfile.TarInfo("app/templates/a.html")
            link.type = tarfile.SYMTYPE
            link.linkname = "../../etc/passwd"
            archive.addfile(link)
        digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        with self.assertRaises(PROMOTER.DeployError):
            PROMOTER._read_archive(archive_path, digest, self.release)

    def test_rejects_archive_digest_mismatch(self):
        PROMOTER.package_overlay(self.repo, self.commit, self.branch, self.release,
                                 ["templates/screen.html"], self.archive)
        with self.assertRaises(PROMOTER.DeployError):
            PROMOTER._read_archive(self.archive, "0" * 64, self.release)


class CoreReleaseCompositionTests(unittest.TestCase):
    def _snapshot(self, composition="runtime-a"):
        return {"plugins": tuple((f"plugin-{n}", "1.0.0", True, True)
                                  for n in range(8)),
                "composition": composition}

    def test_fresh_runtime_composition_id_does_not_look_like_plugin_change(self):
        before = self._snapshot("before-restart")
        after = self._snapshot("after-restart")
        self.assertNotEqual(before["composition"], after["composition"])
        self.assertTrue(PROMOTER._same_plugin_set(before, after))

    def test_plugin_version_or_applied_state_change_is_detected(self):
        before = self._snapshot()
        changed = self._snapshot()
        changed["plugins"] = changed["plugins"][:-1] + (("plugin-7", "2.0.0", True, True),)
        self.assertFalse(PROMOTER._same_plugin_set(before, changed))

    def test_snapshot_rejects_mixed_runtime_compositions(self):
        rows = [{"plugin": f"plugin-{n}", "version": "1.0.0",
                 "desired": True, "applied": True,
                 "composition_prefix": "composition-a" if n < 7 else "composition-b"}
                for n in range(8)]
        with patch.object(PROMOTER, "_run", return_value=json.dumps(rows)):
            with self.assertRaises(PROMOTER.DeployError) as raised:
                PROMOTER._plugin_snapshot()
        self.assertEqual(str(raised.exception), "plugin_composition_not_ready")

    def test_snapshot_accepts_consistent_disabled_optional_plugin(self):
        rows = [{"plugin": "accounting-manager", "version": "0.1.2",
                 "desired": False, "applied": False,
                 "composition_prefix": "composition-a"}]
        rows.extend({"plugin": f"plugin-{n}", "version": "1.0.0",
                     "desired": True, "applied": True,
                     "composition_prefix": "composition-a"}
                    for n in range(8))
        with patch.object(PROMOTER, "_run", return_value=json.dumps(rows)):
            snapshot = PROMOTER._plugin_snapshot()
        self.assertEqual(len(snapshot["plugins"]), 9)
        self.assertEqual(snapshot["plugins"][0],
                         ("accounting-manager", "0.1.2", False, False))

    def test_snapshot_rejects_desired_applied_mismatch_and_duplicate_plugin(self):
        rows = [{"plugin": "plugin-a", "version": "1.0.0",
                 "desired": True, "applied": False,
                 "composition_prefix": "composition-a"}]
        with patch.object(PROMOTER, "_run", return_value=json.dumps(rows)):
            with self.assertRaisesRegex(PROMOTER.DeployError, "plugin_composition_not_ready"):
                PROMOTER._plugin_snapshot()

        rows = [{"plugin": "plugin-a", "version": "1.0.0",
                 "desired": True, "applied": True,
                 "composition_prefix": "composition-a"}] * 2
        with patch.object(PROMOTER, "_run", return_value=json.dumps(rows)):
            with self.assertRaisesRegex(PROMOTER.DeployError, "plugin_composition_not_ready"):
                PROMOTER._plugin_snapshot()


if __name__ == "__main__":
    unittest.main()
