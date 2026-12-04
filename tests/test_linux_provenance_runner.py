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

    def test_payload_verification_normalizes_only_metadata_and_matches_source(self):
        package_file = "example/__init__.py"
        package_body = b"VALUE = 1\n"
        metadata_file = "example-1.0.dist-info/METADATA"
        metadata_body = b"Name: example\r\nVersion: 1.0\r\n"
        members = {
            package_file: package_body,
            metadata_file: metadata_body,
            "example-1.0.dist-info/WHEEL": b"Wheel-Version: 1.0\n",
            "example-1.0.dist-info/RECORD": b"",
        }
        source = self.root / "source-checkout"
        (source / "example").mkdir(parents=True)
        (source / package_file).write_bytes(package_body)
        wheel = self.root / "source-matched.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            for name, body in members.items():
                archive.writestr(name, body)
        expected = {
            package_file: hashlib.sha256(package_body).hexdigest(),
            metadata_file: hashlib.sha256(metadata_body.replace(b"\r\n", b"\n")).hexdigest(),
            "example-1.0.dist-info/WHEEL": hashlib.sha256(members[
                "example-1.0.dist-info/WHEEL"]).hexdigest(),
        }
        expected_digest = hashlib.sha256(json.dumps(
            sorted(expected.items()), separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")).hexdigest()
        self.assertEqual(RUNNER.verify_wheel_payload(
            wheel, source, {package_file: package_file}, expected, expected_digest),
            expected_digest)
        (source / package_file).write_bytes(b"VALUE = 2\n")
        with self.assertRaisesRegex(SystemExit, "linux_provenance_source_member_mismatch"):
            RUNNER.verify_wheel_payload(
                wheel, source, {package_file: package_file}, expected, expected_digest)

    def test_bootstrap_archive_mismatch_is_limited_to_plugin_wheels(self):
        self.assertTrue(RUNNER.wheel_sha_mismatch_allowed(
            "servers-manager", bootstrap_payload_only=True))
        self.assertTrue(RUNNER.wheel_sha_mismatch_allowed(
            "sql-manager", bootstrap_payload_only=True))
        self.assertTrue(RUNNER.wheel_sha_mismatch_allowed(
            "domain-watcher", bootstrap_payload_only=True))
        self.assertFalse(RUNNER.wheel_sha_mismatch_allowed(
            "mission-control-mcp", bootstrap_payload_only=True))
        self.assertFalse(RUNNER.wheel_sha_mismatch_allowed(
            "servers-manager", bootstrap_payload_only=False))

    def test_domain_watcher_project_is_explicit_subdirectory(self):
        manifest = json.loads((Path(__file__).parents[1] / "dev" /
                               "linux_provenance_targets.json").read_text(encoding="utf-8"))
        domain = next(target for target in manifest["targets"]
                      if target["name"] == "domain-watcher")
        self.assertEqual(domain["project_dir"], "domain_watcher")

    def test_pinned_payload_maps_cover_source_files_and_workflow_hashes(self):
        root = Path(__file__).parents[1]
        manifest_path = root / "dev" / "linux_provenance_targets.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        workflow = (root / ".github" / "workflows" /
                    "patricia-linux-provenance.yml").read_text(encoding="utf-8")
        for target in manifest["targets"]:
            payload = target["payload_members"]
            package_members = {name for name in payload
                               if ".dist-info/" not in name and ".data/" not in name}
            self.assertEqual(set(target["source_members"]), package_members)
            self.assertEqual(len(target["payload_sha256"]), 64)
            self.assertTrue(all(len(value) == 64 for value in payload.values()))
        manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        lock_sha = hashlib.sha256((root / "dev" /
                                   "linux-build-requirements.lock").read_bytes()).hexdigest()
        self.assertIn(manifest_sha, workflow)
        self.assertIn(lock_sha, workflow)
        self.assertEqual(next(t for t in manifest["targets"]
                              if t["name"] == "mission-control-mcp")["wheel_sha256"],
                         "8a87ace43c9bc156322e817680208fce15fec49f86500a03267846268bc56a8d")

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
