from __future__ import annotations

import base64
import csv
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import stat
from types import ModuleType, SimpleNamespace
import tempfile
import unittest
from unittest import mock

try:
    import fcntl  # noqa: F401
except ModuleNotFoundError:
    sys.modules.setdefault("fcntl", ModuleType("fcntl"))


MODULE = Path(__file__).parents[1] / "dev" / "standalone_plugin_deploy.py"
SPEC = importlib.util.spec_from_file_location("standalone_plugin_deploy_provenance_test", MODULE)
EXECUTOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXECUTOR)


class FakeDistribution:
    def __init__(self, root: Path, version: str, name: str,
                 entries: list[str]):
        self.root = root
        self._path = root / "47flare_test_plugin-1.0.0.dist-info"
        self.version = version
        self.metadata = {"Name": name}
        self.files = entries

    def locate_file(self, path):
        value = str(path)
        return self.root if value == "" else self.root.joinpath(*value.split("/"))

    def read_text(self, name):
        path = self.root / "47flare_test_plugin-1.0.0.dist-info" / name
        return path.read_text(encoding="utf-8") if path.exists() else None


class InstalledPluginArtifactProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.install_count = 0
        self.package_files = {
            "example_plugin/__init__.py": b"PLUGIN_MARKER = 'source'\n",
            "example_plugin/manifest.json": b'{"name":"example-plugin","version":"1.0.0"}\n',
            "47flare_test_plugin-1.0.0.dist-info/METADATA": (
                b"Metadata-Version: 2.1\nName: 47flare-test-plugin\nVersion: 1.0.0\n"),
            "47flare_test_plugin-1.0.0.dist-info/WHEEL": (
                b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"),
            "47flare_test_plugin-1.0.0.dist-info/entry_points.txt": (
                b"[47flare.core.plugins]\ntest-plugin = example_plugin:create_plugin\n"),
        }
        self.expected_wheel_sha = "a" * 64
        self.expectation = {
            "plugin": "test-plugin",
            "distribution": "47flare-test-plugin",
            "version": "1.0.0",
            "source_commit": "b" * 40,
            "wheel_sha256": self.expected_wheel_sha,
            "payload_sha256": EXECUTOR._payload_digest([
                (name, hashlib.sha256(content).hexdigest())
                for name, content in self.package_files.items()
            ]),
            "scan_roots": ["47flare_test_plugin-1.0.0.dist-info", "example_plugin"],
            "members_sha256": EXECUTOR._member_names_digest(list(self.package_files)),
            "console_scripts": {},
        }
        self.distribution = self._write_distribution(
            self.package_files, self.expected_wheel_sha)

    def _write_distribution(self, files: dict[str, bytes], wheel_sha: str | None,
                            *, extra: dict[str, bytes] | None = None):
        self.install_count += 1
        root = self.root / f"install-{self.install_count}"
        root.mkdir()
        all_files = dict(files)
        if extra:
            all_files.update(extra)
        dist_info = "47flare_test_plugin-1.0.0.dist-info"
        if wheel_sha is not None:
            direct_url = {
                "url": "file:///private/staging/candidate.whl",
                "archive_info": {
                    "hash": "sha256=" + wheel_sha,
                    "hashes": {"sha256": wheel_sha},
                },
            }
            all_files[f"{dist_info}/direct_url.json"] = json.dumps(
                direct_url, separators=(",", ":")).encode("utf-8")
        all_files[f"{dist_info}/INSTALLER"] = b"pip\n"
        all_files[f"{dist_info}/REQUESTED"] = b""
        for name, content in all_files.items():
            path = root.joinpath(*name.split("/"))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        rows = []
        for name, content in all_files.items():
            encoded = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).decode().rstrip("=")
            rows.append((name, "sha256=" + encoded, str(len(content))))
        record_path = f"{dist_info}/RECORD"
        rows.append((record_path, "", ""))
        buffer = io.StringIO(newline="")
        csv.writer(buffer, lineterminator="\n").writerows(rows)
        (root / dist_info / "RECORD").write_text(buffer.getvalue(), encoding="utf-8")
        return FakeDistribution(root, "1.0.0", "47flare-test-plugin",
                                [*all_files, record_path])

    @unittest.skipUnless(os.name == "posix", "POSIX console-script mode check")
    def test_console_script_requires_execute_bit(self):
        venv = self.root / "venv"
        base = venv / "lib" / "python3.12" / "site-packages"
        scripts = venv / "bin"
        scripts.mkdir(parents=True)
        base.mkdir(parents=True)
        wrapper = scripts / "domain-watcher-worker"
        wrapper.write_text("#!/usr/bin/python3\n", encoding="utf-8")
        wrapper.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "installed_console_script_not_executable"):
            EXECUTOR._expected_console_script_records(
                base, venv, {"domain-watcher-worker": "domain_watcher.worker:main"})
        wrapper.chmod(0o755)
        records = EXECUTOR._expected_console_script_records(
            base, venv, {"domain-watcher-worker": "domain_watcher.worker:main"})
        # RECORD paths are relative to site-packages, so POSIX venv console
        # scripts appear as ../../../bin/<name>, not as a top-level bin path.
        self.assertIn(os.path.relpath(wrapper, base).replace(os.sep, "/"), records)

    @unittest.skipUnless(os.name == "posix", "POSIX console-script symlink check")
    def test_console_script_symlink_is_rejected(self):
        venv = self.root / "venv"
        base = venv / "lib" / "python3.12" / "site-packages"
        scripts = venv / "bin"
        scripts.mkdir(parents=True)
        base.mkdir(parents=True)
        target = scripts / "real-worker"
        target.write_text("#!/usr/bin/python3\n", encoding="utf-8")
        target.chmod(0o755)
        (scripts / "domain-watcher-worker").symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, "installed_console_script_path_invalid"):
            EXECUTOR._expected_console_script_records(
                base, venv, {"domain-watcher-worker": "domain_watcher.worker:main"})

    def test_exact_recorded_wheel_and_installed_payload_match(self):
        result = EXECUTOR.verify_installed_distribution_payload(
            self.distribution, self.expectation, allowed_root=self.distribution.root, require_secure_ownership=False)
        self.assertEqual(result["status"], "payload_match_recorded_wheel_hash")
        self.assertEqual(result["verification_scope"], "pinned_package_and_dist_info_roots")
        self.assertEqual(result["generated_console_script_verification"],
                         "presence_and_record_hash_only")
        self.assertTrue(result["payload_matches"])
        self.assertTrue(result["wheel_hash_matches"])
        self.assertEqual(result["recorded_wheel_sha256"], self.expected_wheel_sha)
        self.assertEqual(result["record_files_verified"], 8)
        self.assertNotIn("url", json.dumps(result))
        self.assertNotIn("candidate.whl", json.dumps(result))

    def test_same_payload_from_different_wheel_is_reported_as_payload_only(self):
        other_hash = "c" * 64
        distribution = self._write_distribution(self.package_files, other_hash)
        result = EXECUTOR.verify_installed_distribution_payload(
            distribution, self.expectation, allowed_root=distribution.root, require_secure_ownership=False)
        self.assertEqual(result["status"], "payload_match_different_wheel")
        self.assertTrue(result["payload_matches"])
        self.assertFalse(result["wheel_hash_matches"])

    def test_absent_archive_hash_does_not_claim_exact_wheel_provenance(self):
        distribution = self._write_distribution(self.package_files, None)
        result = EXECUTOR.verify_installed_distribution_payload(
            distribution, self.expectation, allowed_root=distribution.root, require_secure_ownership=False)
        self.assertEqual(result["status"], "payload_match_wheel_hash_unavailable")
        self.assertIsNone(result["recorded_wheel_sha256"])
        self.assertIsNone(result["wheel_hash_matches"])

    def test_installed_payload_tamper_with_updated_record_is_detected(self):
        changed = dict(self.package_files)
        changed["example_plugin/__init__.py"] = b"PLUGIN_MARKER = 'changed'\n"
        distribution = self._write_distribution(changed, self.expected_wheel_sha)
        result = EXECUTOR.verify_installed_distribution_payload(
            distribution, self.expectation, allowed_root=distribution.root, require_secure_ownership=False)
        self.assertEqual(result["status"], "payload_mismatch")
        self.assertFalse(result["payload_matches"])
        self.assertTrue(result["wheel_hash_matches"])

    def test_record_hash_mismatch_fails_closed(self):
        target = self.distribution.root / "example_plugin" / "__init__.py"
        target.write_bytes(b"PLUGIN_MARKER = 'changed'\n")
        with self.assertRaisesRegex(RuntimeError, "installed_record_hash_mismatch"):
            EXECUTOR.verify_installed_distribution_payload(
                self.distribution, self.expectation, allowed_root=self.distribution.root, require_secure_ownership=False)

    def test_unrecorded_importable_file_is_rejected(self):
        extra = self.distribution.root / "example_plugin" / "injected.py"
        extra.write_text("imported = True\n", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "installed_package_tree_mismatch"):
            EXECUTOR.verify_installed_distribution_payload(
                self.distribution, self.expectation,
                allowed_root=self.distribution.root,
                require_secure_ownership=False)

    def test_unrecorded_package_directory_is_rejected(self):
        extra = self.distribution.root / "example_plugin" / "injected_namespace"
        extra.mkdir()
        with self.assertRaisesRegex(RuntimeError, "installed_package_tree_mismatch"):
            EXECUTOR.verify_installed_distribution_payload(
                self.distribution, self.expectation,
                allowed_root=self.distribution.root,
                require_secure_ownership=False)

    def test_record_path_traversal_is_rejected(self):
        record_path = self.distribution.root / "47flare_test_plugin-1.0.0.dist-info" / "RECORD"
        with record_path.open("a", encoding="utf-8", newline="") as stream:
            csv.writer(stream, lineterminator="\n").writerow(("../outside.txt", "", ""))
        with self.assertRaisesRegex(RuntimeError, "installed_record_path_invalid"):
            EXECUTOR.verify_installed_distribution_payload(
                self.distribution, self.expectation, allowed_root=self.distribution.root, require_secure_ownership=False)

    def test_record_size_limit_fails_closed(self):
        with mock.patch.object(EXECUTOR, "MAX_INSTALLED_RECORD_BYTES", 1):
            with self.assertRaisesRegex(RuntimeError, "installed_record_invalid"):
                EXECUTOR.verify_installed_distribution_payload(
                    self.distribution, self.expectation,
                    allowed_root=self.distribution.root,
                    require_secure_ownership=False)

    def test_file_size_limit_fails_closed(self):
        with mock.patch.object(EXECUTOR, "MAX_INSTALLED_FILE_BYTES", 1):
            with self.assertRaisesRegex(RuntimeError, "installed_payload_size_limit_exceeded"):
                EXECUTOR.verify_installed_distribution_payload(
                    self.distribution, self.expectation,
                    allowed_root=self.distribution.root,
                    require_secure_ownership=False)

    def test_service_writable_payload_path_is_rejected(self):
        target = self.distribution.root / "47flare_test_plugin-1.0.0.dist-info" / "METADATA"
        allowed_root = self.distribution.root.resolve()

        def fake_lstat(path):
            if path == allowed_root:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
            if path == target:
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o664, st_uid=0)
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)

        with mock.patch.object(Path, "lstat", fake_lstat):
            with self.assertRaisesRegex(RuntimeError, "installed_path_permissions_invalid"):
                EXECUTOR._assert_installed_path_is_root_owned(
                    target, allowed_root=allowed_root, trusted_root=allowed_root)

    def test_writable_ancestor_above_venv_is_rejected(self):
        target = self.distribution.root / "47flare_test_plugin-1.0.0.dist-info" / "METADATA"
        venv_root = self.distribution.root.resolve()
        trusted_root = venv_root.parent

        def fake_lstat(path):
            if path == target:
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0)
            if path == trusted_root:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=0)
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)

        with mock.patch.object(Path, "lstat", fake_lstat):
            with self.assertRaisesRegex(RuntimeError, "installed_path_permissions_invalid"):
                EXECUTOR._assert_installed_path_is_root_owned(
                    target, allowed_root=venv_root, trusted_root=trusted_root)

    def test_distribution_identity_mismatch_is_rejected(self):
        metadata_path = self.distribution.root / "47flare_test_plugin-1.0.0.dist-info" / "METADATA"
        metadata_path.write_bytes(
            b"Metadata-Version: 2.1\nName: 47flare-test-plugin\nVersion: 9.9.9\n")
        with self.assertRaisesRegex(RuntimeError, "installed_distribution_identity_mismatch"):
            EXECUTOR.verify_installed_distribution_payload(
                self.distribution, self.expectation, allowed_root=self.distribution.root, require_secure_ownership=False)

    def test_host_allowlist_contains_only_the_three_reviewed_plugins(self):
        self.assertEqual(set(EXECUTOR.PATRICIA_ASSOCIATION_ARTIFACTS), {
            "servers-manager", "sql-manager", "domain-watcher"})

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid")
                         and os.geteuid() == 0 and hasattr(os, "fchown"),
                         "requires root on POSIX for host-owned receipt checks")
    def test_receipt_is_root_owned_private_and_does_not_attest_archive(self):
        root = self.root / "host-root"
        root.mkdir(mode=0o755)
        root.chmod(0o755)
        receipt_dir = root / "private-artifact-receipts"
        with mock.patch.object(EXECUTOR, "ROOT", root), \
                mock.patch.object(EXECUTOR, "ARTIFACT_RECEIPT_DIR", receipt_dir), \
                mock.patch.object(EXECUTOR, "verify_installed_plugin_artifact",
                                  return_value={
                                      "payload_matches": True,
                                      "payload_sha256": "c" * 64,
                                      "recorded_wheel_sha256": "d" * 64,
                                      "wheel_hash_status": "recorded",
                                      "verification_scope": "pinned_package_and_dist_info_roots",
                                      "generated_console_script_verification": "presence_and_record_hash_only",
                                  }), \
                mock.patch.object(EXECUTOR, "PATRICIA_ASSOCIATION_ARTIFACTS", {
                    "test-plugin": {"version": "1.0.0", "source_commit": "a" * 40,
                                    "wheel_sha256": "b" * 64}}):
            result = EXECUTOR.write_installed_plugin_receipt("test-plugin")
            self.assertEqual(result["status"], "receipt_recorded")
            self.assertFalse(result["archive_hash_attested"])
            files = list(receipt_dir.iterdir())
            self.assertEqual(len(files), 1)
            self.assertEqual(stat.S_IMODE(receipt_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)
            self.assertEqual(files[0].stat().st_uid, 0)
            saved = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertFalse(saved["archive_hash_attested"])
            self.assertEqual(saved["recorded_wheel_hash_status"], "recorded")
            checked = EXECUTOR.verify_installed_plugin_receipts("test-plugin")
            self.assertEqual(checked["status"], "receipts_verified")
            saved["observed_payload_sha256"] = "e" * 64
            files[0].write_text(json.dumps(saved), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "installed_receipt_integrity_mismatch"):
                EXECUTOR.verify_installed_plugin_receipts("test-plugin")

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid")
                         and os.geteuid() == 0 and hasattr(os, "fchown"),
                         "requires root on POSIX for host-owned receipt checks")
    def test_receipt_is_not_written_for_mismatched_payload(self):
        root = self.root / "host-root"
        root.mkdir(mode=0o755)
        with mock.patch.object(EXECUTOR, "ROOT", root), \
                mock.patch.object(EXECUTOR, "ARTIFACT_RECEIPT_DIR",
                                  root / "private-artifact-receipts"), \
                mock.patch.object(EXECUTOR, "verify_installed_plugin_artifact",
                                  return_value={"payload_matches": False}), \
                mock.patch.object(EXECUTOR, "PATRICIA_ASSOCIATION_ARTIFACTS", {
                    "test-plugin": {"version": "1.0.0", "source_commit": "a" * 40,
                                    "wheel_sha256": "b" * 64}}):
            with self.assertRaisesRegex(RuntimeError, "installed_payload_not_eligible_for_receipt"):
                EXECUTOR.write_installed_plugin_receipt("test-plugin")
        self.assertFalse((root / "private-artifact-receipts").exists())

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid")
                         and os.geteuid() == 0 and hasattr(os, "fchown"),
                         "requires root on POSIX for host-owned receipt checks")
    def test_receipt_write_failure_leaves_no_partial_receipt(self):
        root = self.root / "host-root"
        root.mkdir(mode=0o755)
        receipt_dir = root / "private-artifact-receipts"
        success = {
            "payload_matches": True,
            "payload_sha256": "c" * 64,
            "recorded_wheel_sha256": None,
            "wheel_hash_status": "not_recorded",
            "verification_scope": "pinned_package_and_dist_info_roots",
            "generated_console_script_verification": "presence_and_record_hash_only",
        }
        with mock.patch.object(EXECUTOR, "ROOT", root), \
                mock.patch.object(EXECUTOR, "ARTIFACT_RECEIPT_DIR", receipt_dir), \
                mock.patch.object(EXECUTOR, "verify_installed_plugin_artifact",
                                  return_value=success), \
                mock.patch.object(EXECUTOR, "PATRICIA_ASSOCIATION_ARTIFACTS", {
                    "test-plugin": {"version": "1.0.0", "source_commit": "a" * 40,
                                    "wheel_sha256": "b" * 64}}), \
                mock.patch.object(EXECUTOR.os, "fsync", side_effect=OSError("synthetic")):
            with self.assertRaisesRegex(RuntimeError, "installed_receipt_write_failed"):
                EXECUTOR.write_installed_plugin_receipt("test-plugin")
        self.assertEqual(list(receipt_dir.iterdir()), [])

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid")
                         and os.geteuid() == 0 and hasattr(os, "fchown"),
                         "requires root on POSIX for host-owned receipt checks")
    def test_receipt_filename_collision_never_overwrites_existing_receipt(self):
        root = self.root / "host-root"
        root.mkdir(mode=0o755)
        receipt_dir = root / "private-artifact-receipts"
        receipt_dir.mkdir(mode=0o700)
        existing = receipt_dir / ("test-plugin-1700000000-" + "ab" * 8 + ".json")
        existing.write_text("sentinel", encoding="utf-8")
        existing.chmod(0o600)
        with mock.patch.object(EXECUTOR, "ROOT", root), \
                mock.patch.object(EXECUTOR, "ARTIFACT_RECEIPT_DIR", receipt_dir), \
                mock.patch.object(EXECUTOR, "verify_installed_plugin_artifact",
                                  return_value={"payload_matches": True,
                                                "payload_sha256": "c" * 64,
                                                "recorded_wheel_sha256": None,
                                                "wheel_hash_status": "not_recorded",
                                                "verification_scope": "pinned_package_and_dist_info_roots",
                                                "generated_console_script_verification": "presence_and_record_hash_only"}), \
                mock.patch.object(EXECUTOR, "PATRICIA_ASSOCIATION_ARTIFACTS", {
                    "test-plugin": {"version": "1.0.0", "source_commit": "a" * 40,
                                    "wheel_sha256": "b" * 64}}), \
                mock.patch.object(EXECUTOR, "time") as time_mock, \
                mock.patch.object(EXECUTOR.os, "urandom", return_value=bytes.fromhex("ab" * 8)):
            time_mock.time.return_value = 1700000000
            with self.assertRaisesRegex(RuntimeError, "installed_receipt_write_failed"):
                EXECUTOR.write_installed_plugin_receipt("test-plugin")
        self.assertEqual(existing.read_text(encoding="utf-8"), "sentinel")
        self.assertEqual(len(list(receipt_dir.iterdir())), 1)


if __name__ == "__main__":
    unittest.main()
