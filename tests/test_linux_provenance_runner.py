from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile
import hashlib
import json


MODULE = Path(__file__).parents[1] / "dev" / "run_linux_provenance.py"
SPEC = importlib.util.spec_from_file_location("linux_provenance_runner_test", MODULE)
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class LinuxProvenanceRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "checkout"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "user.name", "Runner Test"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "user.email", "runner@example.invalid"], cwd=self.repo, check=True)
        (self.repo / "pyproject.toml").write_text("[build-system]\n", encoding="utf-8")
        (self.repo / "source.py").write_text("VALUE = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "pyproject.toml", "source.py"], cwd=self.repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "test source"], cwd=self.repo, check=True)
        self.commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo,
                                     capture_output=True, text=True, check=True).stdout.strip()

    def test_verify_checkout_returns_exact_clean_commit(self):
        self.assertEqual(RUNNER.verify_checkout(self.repo, self.commit), self.commit)

    def test_verify_checkout_rejects_dirty_tree(self):
        (self.repo / "source.py").write_text("VALUE = 2\n", encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "linux_provenance_checkout_not_self_contained"):
            RUNNER.verify_checkout(self.repo, self.commit)

    def test_verify_checkout_rejects_lfs_pointer(self):
        (self.repo / "source.py").write_text(
            "version https://git-lfs.github.com/spec/v1\noid sha256:" + "a" * 64 + "\nsize 4\n",
            encoding="utf-8")
        subprocess.run(["git", "add", "source.py"], cwd=self.repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "pointer"], cwd=self.repo, check=True)
        pointer_commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo,
                                        capture_output=True, text=True, check=True).stdout.strip()
        with self.assertRaisesRegex(SystemExit, "linux_provenance_lfs_pointer_rejected"):
            RUNNER.verify_checkout(self.repo, pointer_commit)

    def test_wheel_payload_digest_ignores_record_and_zip_container_metadata(self):
        members = {
            "example/__init__.py": b"VALUE = 1\\n",
            "example-1.0.dist-info/METADATA": b"Name: example\\nVersion: 1.0\\n",
            "example-1.0.dist-info/RECORD": b"RECORD is self-referential\\n",
        }
        paths = [self.root / "one.whl", self.root / "two.whl"]
        for index, path in enumerate(paths):
            with zipfile.ZipFile(path, "w") as archive:
                for name, body in members.items():
                    info = zipfile.ZipInfo(name, date_time=(2024 + index, 1, 1, 0, 0, 0))
                    archive.writestr(info, body)
        self.assertNotEqual(RUNNER.sha256(paths[0]), RUNNER.sha256(paths[1]))
        expected_rows = sorted((name, hashlib.sha256(body).hexdigest())
                               for name, body in members.items()
                               if not name.endswith(".dist-info/RECORD"))
        expected = hashlib.sha256(json.dumps(
            expected_rows, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
        self.assertEqual(RUNNER.wheel_payload_sha256(paths[0]), expected)
        self.assertEqual(RUNNER.wheel_payload_sha256(paths[1]), expected)

    def test_wheel_payload_digest_rejects_duplicate_members(self):
        path = self.root / "duplicate.whl"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("example/__init__.py", b"one")
            archive.writestr("example/__init__.py", b"two")
            archive.writestr("example-1.0.dist-info/RECORD", b"")
        with self.assertRaisesRegex(SystemExit, "linux_provenance_wheel_duplicate_members"):
            RUNNER.wheel_payload_sha256(path)

    def test_domain_watcher_project_is_explicit_subdirectory(self):
        manifest = json.loads((Path(__file__).parents[1] / "dev" /
                               "linux_provenance_targets.json").read_text(encoding="utf-8"))
        domain = next(target for target in manifest["targets"]
                      if target["name"] == "domain-watcher")
        self.assertEqual(domain["project_dir"], "domain_watcher")

    def test_build_system_requires_are_satisfied_by_exact_locked_tools(self):
        with tempfile.TemporaryDirectory() as temp:
            project = Path(temp)
            (project / "pyproject.toml").write_text(
                '[build-system]\nrequires = ["setuptools>=68", "wheel"]\n',
                encoding="utf-8")
            RUNNER.verify_build_environment(
                project, {"pip": "25.3", "setuptools": "84.2.1", "wheel": "0.48.0"},
                {"pip": "25.3", "setuptools": "84.2.1", "wheel": "0.48.0"})

    def test_build_system_rejects_unlocked_requirement_or_wrong_tool_version(self):
        with tempfile.TemporaryDirectory() as temp:
            project = Path(temp)
            pyproject = project / "pyproject.toml"
            pyproject.write_text(
                '[build-system]\nrequires = ["setuptools>=68", "wheel", "build-helper"]\n',
                encoding="utf-8")
            locked = {"pip": "25.3", "setuptools": "84.2.1", "wheel": "0.48.0"}
            installed = dict(locked)
            with self.assertRaisesRegex(SystemExit, "linux_provenance_build_requirement_unpinned"):
                RUNNER.verify_build_environment(project, locked, installed)
            pyproject.write_text(
                '[build-system]\nrequires = ["setuptools>=68", "wheel"]\n',
                encoding="utf-8")
            installed["wheel"] = "0.47.0"
            with self.assertRaisesRegex(SystemExit, "linux_provenance_build_tool_version_mismatch"):
                RUNNER.verify_build_environment(project, locked, installed)


if __name__ == "__main__":
    unittest.main()
