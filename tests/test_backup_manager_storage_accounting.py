import io
import json
from pathlib import Path
import tempfile
import time
import unittest
import zipfile
from types import SimpleNamespace

import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))

from backup_manager.artifact_store import PrivateArtifactStore
from backup_manager.plugin import BackupManagerPlugin
from core.plugin_registry import manifest_from_mapping


def valid_zip():
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("site/index.html", b"synthetic")
        archive.writestr("database/db-a.sql", b"CREATE TABLE synthetic(id INT);\n")
    return target.getvalue()


class StoragePortRecorder:
    def __init__(self):
        self.calls = []

    def record(self, **kwargs):
        self.calls.append(kwargs)


class ResourceRegistryRecorder:
    def __init__(self):
        self.registered = []
        self.updated = []

    def resolve_service_id(self, service_key, *, permission):
        assert service_key == "backup-manager.archives"
        assert permission == "backup:view"
        return "svc-backup-account-a"

    def register(self, account_id, service_id, resource_type, external_ref, metadata):
        self.registered.append((account_id, service_id, resource_type, external_ref, metadata))
        return SimpleNamespace(id="res_backup_synthetic", revision=4)

    def update(self, resource_id, *, expected_revision, status):
        self.updated.append((resource_id, expected_revision, status))


class AuditRecorder:
    def __init__(self):
        self.events = []

    def emit(self, event, fields, *, context=None):
        self.events.append((event, fields))


class BackupStorageAccountingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="backup-storage-accounting-")
        self.addCleanup(self.temp.cleanup)
        self.store = PrivateArtifactStore(Path(self.temp.name) / "archives")
        self.resources = ResourceRegistryRecorder()
        self.port = StoragePortRecorder()
        self.audit = AuditRecorder()
        self.context = SimpleNamespace(
            resources=self.resources,
            services=SimpleNamespace(plugin_ports={"core.customer_storage": self.port}),
        )
        self.plugin = BackupManagerPlugin(store=self.store)
        self.plugin._audit = self.audit
        self.plugin._context = self.context

    def test_manifest_resource_declaration_is_accepted_by_current_sdk_parser(self):
        manifest_path = ROOT / "plugins" / "backup_manager" / "manifest.json"
        manifest = manifest_from_mapping(json.loads(manifest_path.read_text(encoding="utf-8")))
        declarations = {item["id"]: item for item in manifest.resource_types}
        self.assertIn("backup_archive", declarations)
        self.assertEqual(manifest.services, ("backup-manager.archives",))

    def create_archive(self, *, account_id="account-a", expires_at=None):
        return self.store.create(
            account_id=account_id, service_id="svc-site-a", site_id="site-a",
            database_ids=["db-a"],
            expires_at=expires_at or int(time.time()) + 900,
            chunks=[valid_zip()], max_archive_bytes=1024 * 1024,
            max_account_bytes=2 * 1024 * 1024,
            max_service_bytes=2 * 1024 * 1024,
            max_global_bytes=4 * 1024 * 1024, max_artifacts=8,
        )

    def test_reports_actual_file_bytes_for_owned_canonical_backup_resource(self):
        artifact_id = self.create_archive()
        record = self.store.metadata(artifact_id, account_id="account-a")

        self.plugin._record_storage_measurement(self.context, record, "account-a")

        self.assertEqual(len(self.resources.registered), 1)
        account, service, resource_type, external_ref, metadata = self.resources.registered[0]
        self.assertEqual((account, service, resource_type),
                         ("account-a", "svc-backup-account-a", "backup_archive"))
        self.assertTrue(external_ref.startswith("sha256/"))
        self.assertNotIn(artifact_id, external_ref)
        self.assertEqual(metadata, {})
        measured = self.port.calls[0]
        self.assertEqual(measured["resource_id"], "res_backup_synthetic")
        self.assertEqual(measured["usage_bytes"], len(valid_zip()))
        self.assertIsNone(measured["assigned_bytes"])
        self.assertEqual(measured["state"], "measured")
        self.assertTrue(measured["measured_at"].endswith("+00:00"))
        updated = self.store.metadata(artifact_id, account_id="account-a")
        self.assertEqual(updated["storage_resource_id"], "res_backup_synthetic")
        self.assertEqual(updated["storage_revision"], 4)

    def test_unavailable_port_does_not_fabricate_zero_or_register_resources(self):
        artifact_id = self.create_archive()
        record = self.store.metadata(artifact_id, account_id="account-a")
        self.context.services.plugin_ports = {}

        self.plugin._record_storage_measurement(self.context, record, "account-a")

        self.assertEqual(self.resources.registered, [])
        self.assertEqual(self.port.calls, [])

    def test_missing_zip_is_unknown_not_zero(self):
        artifact_id = self.create_archive()
        record = self.store.metadata(artifact_id, account_id="account-a")
        (self.store.root / record["filename"]).unlink()

        self.plugin._record_storage_measurement(self.context, record, "account-a")

        self.assertIsNone(self.port.calls[0]["usage_bytes"])
        self.assertEqual(self.port.calls[0]["state"], "unavailable")

    def test_account_a_measurement_does_not_register_account_b_artifact(self):
        artifact_a = self.create_archive(account_id="account-a")
        artifact_b = self.create_archive(account_id="account-b")
        record_a = self.store.metadata(artifact_a, account_id="account-a")
        record_b = self.store.metadata(artifact_b, account_id="account-b")

        self.plugin._record_storage_measurement(self.context, record_a, "account-a")
        self.plugin._record_storage_measurement(self.context, record_b, "account-a")

        self.assertEqual(len(self.resources.registered), 1)
        self.assertEqual(self.resources.registered[0][0], "account-a")
        self.assertEqual(len(self.port.calls), 1)

    def test_port_failure_uses_sanitized_audit_reason(self):
        artifact_id = self.create_archive()
        record = self.store.metadata(artifact_id, account_id="account-a")
        self.port.record = lambda **_kwargs: (_ for _ in ()).throw(
            RuntimeError("synthetic-secret-path-and-token"))

        self.plugin._record_storage_measurement(self.context, record, "account-a")

        event, fields = self.audit.events[-1]
        self.assertEqual(event, "backup.storage_measurement_failed")
        self.assertEqual(fields["reason_code"], "provider_unavailable")
        self.assertNotIn("synthetic-secret", repr(fields))
        self.assertNotIn(artifact_id, repr(fields))

    def test_expiration_revokes_registry_resource_before_removing_archive(self):
        expiration = int(time.time()) + 10
        artifact_id = self.create_archive(expires_at=expiration)
        record = self.store.metadata(artifact_id, account_id="account-a")
        self.plugin._record_storage_measurement(self.context, record, "account-a")
        self.plugin._now = lambda: expiration + 1

        self.plugin._cleanup_task()

        self.assertEqual(self.resources.updated,
                         [("res_backup_synthetic", 4, "revoked")])
        self.assertIsNone(self.store.metadata(artifact_id, account_id="account-a"))


if __name__ == "__main__":
    unittest.main()
