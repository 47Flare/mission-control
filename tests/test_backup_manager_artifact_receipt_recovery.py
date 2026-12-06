"""Crash recovery for the durable archive side effect and action receipt."""
from __future__ import annotations

import io
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch
import zipfile

from backup_manager.artifact_store import PrivateArtifactStore


def _archive_bytes():
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("site/index.html", b"synthetic")
        archive.writestr("database/db-synthetic.sql", b"CREATE TABLE sample(id INT);")
    return output.getvalue()


class BackupActionReceiptRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="backup-receipt-recovery-")
        self.addCleanup(self.temp.cleanup)
        self.store = PrivateArtifactStore(Path(self.temp.name) / "archives")
        self.command_id = "synthetic-command-crash-0001"
        self.binding_digest = "a" * 64
        self.idempotency_key = "synthetic-crash-operation-0001"
        self.idempotency_binding = {
            "action": "backup-manager.archives.create",
            "actor_id": "synthetic-actor", "account_id": "synthetic-account",
            "service_id": "synthetic-service", "site_id": "synthetic-site",
            "database_ids": ["db-synthetic"],
        }

    def _create(self):
        return self.store.create(
            account_id="synthetic-account", service_id="synthetic-service",
            site_id="synthetic-site", database_ids=["db-synthetic"],
            expires_at=4_000_000_000, chunks=[_archive_bytes()],
            max_archive_bytes=64_000, max_account_bytes=128_000,
            max_global_bytes=128_000, max_service_bytes=128_000,
            idempotency_key=self.idempotency_key,
            idempotency_binding=self.idempotency_binding,
            action_command_id=self.command_id,
            action_binding_digest=self.binding_digest,
            receipt_result_factory=lambda row: {
                "id": row["id"], "type": "individual", "state": "created",
                "size_bytes": row["size_bytes"],
                "created_at": "2026-12-06T00:00:00+00:00",
                "expires_at": "2096-10-02T07:06:40+00:00",
                "download_requires_dashboard_authorization": True,
            })

    def _interrupt_after_replace(self, source, target):
        self._replace_real(source, target)
        raise SystemExit("simulated_process_exit_after_publish")

    def _interrupt_before_replace(self, _source, _target):
        raise SystemExit("simulated_process_exit_before_publish")

    def _simulate_crash(self, interrupt):
        self._replace_real = os.replace
        with patch("backup_manager.artifact_store.os.replace", side_effect=interrupt):
            with self.assertRaises(SystemExit):
                self._create()

    def test_receipt_recovers_after_atomic_archive_publish_without_recreation(self):
        self._simulate_crash(self._interrupt_after_replace)

        receipt = self.store.assistant_action_receipt(
            command_id=self.command_id, binding_digest=self.binding_digest)

        self.assertEqual(receipt["status"], "completed")
        self.assertEqual(receipt["result"]["state"], "created")
        records = self.store.list_metadata(account_id="synthetic-account", cleanup=False)
        self.assertEqual(len(records), 1)
        archive_id = records[0]["id"]
        replay_id = self._create()
        self.assertEqual(replay_id, archive_id)
        self.assertEqual(len(self.store.list_metadata(
            account_id="synthetic-account", cleanup=False)), 1)

    def test_receipt_recovers_verified_staging_file_after_process_exit(self):
        self._simulate_crash(self._interrupt_before_replace)

        receipt = self.store.assistant_action_receipt(
            command_id=self.command_id, binding_digest=self.binding_digest)

        self.assertEqual(receipt["status"], "completed")
        records = self.store.list_metadata(account_id="synthetic-account", cleanup=False)
        self.assertEqual(len(records), 1)
        self.assertTrue((self.store.root / records[0]["filename"]).is_file())
        self.assertFalse((self.store.root / (records[0]["id"] + ".partial")).exists())

    def test_tampered_post_crash_archive_remains_pending_and_hidden(self):
        self._simulate_crash(self._interrupt_after_replace)
        final = next(self.store.root.glob("*.zip"))
        final.write_bytes(b"not-the-validated-archive")

        receipt = self.store.assistant_action_receipt(
            command_id=self.command_id, binding_digest=self.binding_digest)

        self.assertEqual(receipt["status"], "pending")
        self.assertEqual(self.store.list_metadata(
            account_id="synthetic-account", cleanup=False), [])
        with closing(self.store._connect()) as db:
            row = db.execute("SELECT state FROM action_requests WHERE command_hash=?",
                (__import__("hashlib").sha256(self.command_id.encode()).hexdigest(),)).fetchone()
        self.assertEqual(row["state"], "pending")


if __name__ == "__main__":
    unittest.main()
