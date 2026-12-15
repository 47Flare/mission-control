from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import uuid
from contextlib import nullcontext
import unittest
from unittest.mock import patch


MODULE = Path(__file__).parents[1] / "dev" / "plugin_executor_update.py"
SPEC = importlib.util.spec_from_file_location("plugin_executor_update_test", MODULE)
UPDATER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(UPDATER)
VERIFY_UPDATER = UPDATER._verify_updater


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class PinnedExecutorSourceTests(unittest.TestCase):
    def test_pinned_transition_matches_published_executor_and_helper(self):
        candidate = MODULE.parent / "standalone_plugin_deploy.py"
        helper = MODULE.parent / "plugin-dev.ps1"
        expected_current = "3110e3b2d053fbfd3ab998b88827654e735359180be1baa504a0ceee3f9f02bd"
        expected_candidate = "9f581c667ab629b1e843428b28fe21663af9800b1eb6d2f0ffac61db231311a4"
        self.assertEqual(UPDATER.EXPECTED_CURRENT_SHA256, expected_current)
        self.assertEqual(UPDATER.APPROVED_EXECUTOR_SHA256, expected_candidate)
        self.assertEqual(sha(candidate.read_bytes()), expected_candidate)
        helper_text = helper.read_text(encoding="utf-8")
        self.assertIn(f"$expectedOld = '{expected_current}'", helper_text)
        self.assertIn(f"$expectedCandidate = '{expected_candidate}'", helper_text)
        source = candidate.read_text(encoding="utf-8")
        for approved in (
            "561505ea879f18efd9e86d7cc86b21bb7563ca89d83157304fc4c147e3da20c4",
            "4d274d0617d7a07724954262ba16a951b5829bbddc0bccc6a2ae15c9cd1e8d86",
            "dd20572657daa6cc95c9db0ad25fa9c2cc9ba609a1a60a9503fd7eac8e776674",
        ):
            self.assertIn(approved, source)


class PluginExecutorUpdateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.staging = self.root / "staging"
        self.staging.mkdir()
        self.backups = self.root / "private-backups" / "plugin-executor-updates"
        self.destination = self.root / "sbin" / "47flare-plugin-deploy.py"
        self.destination.parent.mkdir()
        self.lock = self.root / "plugin-deploy.lock"
        self.audit = self.backups / "operations.jsonl"
        self.old = b"EXECUTOR_OLD = True\n"
        self.new = b"EXECUTOR_NEW = True\n"
        self.old_sha = sha(self.old)
        self.new_sha = sha(self.new)
        self.candidate = self.staging / f"plugin-executor-candidate-{uuid.uuid4().hex}.py"
        self.candidate.write_bytes(self.new)
        self.destination.write_bytes(self.old)
        self.records = []
        self.patchers = [
            patch.object(UPDATER, "ROOT", self.root),
            patch.object(UPDATER, "STAGING", self.staging),
            patch.object(UPDATER, "BACKUPS", self.backups),
            patch.object(UPDATER, "DESTINATION", self.destination),
            patch.object(UPDATER, "DEPLOY_LOCK", self.lock),
            patch.object(UPDATER, "AUDIT_LOG", self.audit),
            patch.object(UPDATER, "EXPECTED_CURRENT_SHA256", self.old_sha),
            patch.object(UPDATER, "APPROVED_EXECUTOR_SHA256", self.new_sha),
            patch.object(UPDATER, "_require_root"),
            patch.object(UPDATER, "_verify_updater"),
            patch.object(UPDATER, "_deployment_lock", return_value=nullcontext()),
            patch.object(UPDATER, "_append_audit", side_effect=self.records.append),
        ]
        for item in self.patchers:
            item.start()

    def tearDown(self):
        for item in reversed(self.patchers):
            item.stop()
        self.temp.cleanup()

    def install(self):
        return UPDATER.install(
            candidate=self.candidate,
            expected_current=self.old_sha,
            candidate_sha256=self.new_sha,
            source_branch=UPDATER.APPROVED_SOURCE_BRANCH,
            source_commit="a" * 40,
            updater_sha256="c" * 64,
        )

    def test_install_backs_up_atomically_audits_and_reports_hash(self):
        result = self.install()
        self.assertEqual(result["status"], "installed")
        self.assertEqual(result["sha256"], self.new_sha)
        self.assertEqual(self.destination.read_bytes(), self.new)
        backup = self.backups / f"{result['backup_id']}.py"
        manifest = json.loads((self.backups / f"{result['backup_id']}.json").read_text())
        self.assertEqual(backup.read_bytes(), self.old)
        self.assertEqual(manifest["previous_sha256"], self.old_sha)
        self.assertEqual(manifest["installed_sha256"], self.new_sha)
        self.assertEqual([item["result"] for item in self.records], ["prepared", "installed"])
        self.assertFalse(list(self.destination.parent.glob("*.new-*")))

    def test_rollback_restores_only_its_verified_backup(self):
        result = self.install()
        rollback = UPDATER.rollback(
            backup_id=result["backup_id"], expected_current=self.new_sha,
            source_branch=UPDATER.APPROVED_SOURCE_BRANCH, source_commit="b" * 40,
            updater_sha256="c" * 64)
        self.assertEqual(rollback["status"], "rolled_back")
        self.assertEqual(rollback["sha256"], self.old_sha)
        self.assertEqual(self.destination.read_bytes(), self.old)
        self.assertEqual(self.records[-1]["result"], "rolled_back")

    def test_predecessor_and_candidate_hash_mismatches_fail_closed(self):
        with self.assertRaisesRegex(UPDATER.UpdateError, "executor_predecessor_not_approved"):
            UPDATER.install(candidate=self.candidate, expected_current="0" * 64,
                             candidate_sha256=self.new_sha,
                             source_branch=UPDATER.APPROVED_SOURCE_BRANCH,
                             source_commit="a" * 40, updater_sha256="c" * 64)
        with self.assertRaisesRegex(UPDATER.UpdateError, "executor_candidate_hash_not_approved"):
            UPDATER.install(candidate=self.candidate, expected_current=self.old_sha,
                             candidate_sha256="0" * 64,
                             source_branch=UPDATER.APPROVED_SOURCE_BRANCH,
                             source_commit="a" * 40, updater_sha256="c" * 64)
        self.assertEqual(self.destination.read_bytes(), self.old)

    def test_wrong_installed_hash_and_wrong_provenance_are_rejected(self):
        self.destination.write_bytes(b"unexpected")
        with self.assertRaisesRegex(UPDATER.UpdateError, "executor_installed_version_changed"):
            self.install()
        self.destination.write_bytes(self.old)
        with self.assertRaisesRegex(UPDATER.UpdateError, "executor_source_identity_invalid"):
            UPDATER.install(candidate=self.candidate, expected_current=self.old_sha,
                             candidate_sha256=self.new_sha,
                             source_branch="other-branch", source_commit="a" * 40,
                             updater_sha256="c" * 64)
        self.assertEqual(self.destination.read_bytes(), self.old)

    def test_audit_failure_after_replace_restores_old_executor(self):
        def fail_after_prepared(record):
            self.records.append(record)
            if record["result"] == "installed":
                raise OSError("synthetic audit failure")

        with patch.object(UPDATER, "_append_audit", side_effect=fail_after_prepared):
            with self.assertRaises(OSError):
                self.install()
        self.assertEqual(self.destination.read_bytes(), self.old)
        self.assertEqual(self.records[-1]["result"], "failed")

    def test_tampered_backup_is_rejected(self):
        result = self.install()
        (self.backups / f"{result['backup_id']}.py").write_bytes(b"tampered")
        with self.assertRaisesRegex(UPDATER.UpdateError, "executor_backup_manifest_invalid"):
            UPDATER.rollback(
                backup_id=result["backup_id"], expected_current=self.new_sha,
                source_branch=UPDATER.APPROVED_SOURCE_BRANCH, source_commit="b" * 40,
                updater_sha256="c" * 64)
        self.assertEqual(self.destination.read_bytes(), self.new)

    def test_updater_must_be_a_private_staged_file_with_matching_hash(self):
        staged = self.staging / f"plugin-executor-update-{uuid.uuid4().hex}.py"
        staged.write_bytes(b"approved updater fixture\n")
        with patch.object(UPDATER, "__file__", str(staged)):
            VERIFY_UPDATER(sha(staged.read_bytes()))
            with self.assertRaisesRegex(UPDATER.UpdateError, "executor_updater_provenance_invalid"):
                VERIFY_UPDATER("0" * 64)
        unsafe_name = self.staging / "arbitrary.py"
        unsafe_name.write_bytes(staged.read_bytes())
        with patch.object(UPDATER, "__file__", str(unsafe_name)):
            with self.assertRaisesRegex(UPDATER.UpdateError, "executor_updater_provenance_invalid"):
                VERIFY_UPDATER(sha(unsafe_name.read_bytes()))


if __name__ == "__main__":
    unittest.main()
