import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from core.audit_center import CoreAuditCenter
from core.contracts import ClientContext, Identity
from core.local_auth import LocalAuthStore
from core.plugin_audit import PluginAuditSink
from servers_manager.store import InventoryStore

from servers_manager.audit import (emit_operation_refused,
                                   emit_registry_sync_failure,
                                   local_resource_hash,
                                   project_inventory_event)


class StrictCoreAuditContractSink:
    """Test sink enforcing the published MC-LOGS-02 field boundary."""
    allowed_fields = {"category", "result", "severity", "reason_code", "metadata"}
    allowed_metadata = {"resource_type", "resource_hash", "operation", "permission",
                        "target", "service", "state", "feature", "status_code",
                        "duration_ms", "count", "bytes"}
    allowed_reasons = {"operation_not_approved", "admin_authorization_denied",
                       "authentication_required"}

    def __init__(self):
        self.events = []

    def emit(self, event, fields, *, context=None):
        assert set(fields) <= self.allowed_fields
        assert set(fields.get("metadata", {})) <= self.allowed_metadata
        assert fields.get("reason_code") is None or fields["reason_code"] in self.allowed_reasons
        self.events.append((event, fields, context))

    def emit_log(self, event, fields, *, context=None):
        assert set(fields) <= self.allowed_fields
        assert set(fields.get("metadata", {})) <= self.allowed_metadata
        self.events.append((event, fields, context))
        return True


class ServersManagerAuditTests(unittest.TestCase):
    def test_inventory_projection_uses_local_id_hash_and_never_registry_id(self):
        local_id = "a" * 32
        registry_id = "res_0123456789abcdef0123456789abcdef"
        event, payload = project_inventory_event(
            "servers_manager_hosting_created",
            {"hosting_id": local_id, "account_ids": ["account-private"],
             "registry_id": registry_id, "name": "synthetic hosting"})
        self.assertEqual(event, "hosting.associated")
        self.assertEqual(payload["metadata"]["resource_hash"], local_resource_hash("hosting", local_id))
        self.assertNotIn(local_id, repr(payload))
        self.assertNotIn(registry_id, repr(payload))
        self.assertNotIn("account-private", repr(payload))

    def test_status_and_archive_events_are_mapped_to_stable_codes(self):
        _, status = project_inventory_event("servers_manager_server_status_changed", {
            "server_id": "b" * 32, "status": "inactive", "previous_status": "active"})
        self.assertEqual(status["metadata"]["state"], "inactive")
        self.assertEqual(status["result"], "updated")
        self.assertEqual(project_inventory_event("servers_manager_server_archived", {
            "server_id": "b" * 32, "account_ids": []})[0], "resource.removed")

    def test_admin_refusal_and_registry_failure_use_official_event_shapes(self):
        sink = StrictCoreAuditContractSink()
        self.assertTrue(emit_operation_refused(
            sink, operation="inventory_access", reason_code="admin_authorization_denied"))
        self.assertTrue(emit_registry_sync_failure(
            sink, resource_type="hosting", local_id="c" * 32, error_code="relation_not_declared"))
        denied, failed = sink.events
        self.assertEqual(denied[0], "admin.operation_refused")
        self.assertEqual(denied[1]["result"], "denied")
        self.assertEqual(failed[0], "registry.sync_failed")
        self.assertEqual(failed[1]["metadata"]["state"], "relation_not_declared")
        self.assertNotIn("c" * 32, repr(failed))

    def test_real_core_sink_and_audit_center_isolate_shared_inventory_by_account(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            core_store = LocalAuthStore(root / "standalone.sqlite3")
            core_store.initialize_schema()
            with closing(sqlite3.connect(core_store.path)) as db:
                db.execute("CREATE TABLE core_accounts(id TEXT PRIMARY KEY,name TEXT NOT NULL)")
                db.executemany("INSERT INTO core_accounts VALUES(?,?)",
                               [("synthetic-a", "Synthetic A"), ("synthetic-b", "Synthetic B")])
                db.commit()
            identity_service = SimpleNamespace(current_identity=lambda: Identity(
                "synthetic-superadmin", None, "superadmin", True))
            resolver = lambda account: ClientContext(account, account)
            sink = PluginAuditSink(plugin_id="servers-manager", sink=core_store,
                identity=identity_service, client_context=lambda: None,
                account_context_resolver=resolver)
            inventory = InventoryStore(str(root / "inventory.sqlite3"))
            server_form = {"name": "Synthetic shared server", "description": "Audit test",
                "server_type": "vps", "hostname": "", "ip_address": "",
                "status": "active", "environment": "development",
                "management_port": "", "management_protocol": "", "operating_system": "",
                "ssh_fingerprint": "", "ownership": "internal"}
            item = inventory.create(server_form, "synthetic-a\nsynthetic-b")
            inventory.flush_audit(sink, resolver)
            inventory.update(item["id"], {**server_form, "name": "Synthetic updated"}, "synthetic-a")
            inventory.flush_audit(sink, resolver)
            inventory.update(item["id"], {**server_form, "name": "Synthetic updated",
                "status": "inactive"}, "synthetic-a")
            inventory.flush_audit(sink, resolver)
            inventory.archive(item["id"])
            inventory.flush_audit(sink, resolver)
            emit_registry_sync_failure(sink, resource_type="server", local_id=item["id"],
                                       error_code="resource_unavailable")
            emit_operation_refused(sink, operation="inventory_access",
                                   reason_code="admin_authorization_denied")
            self.assertEqual(inventory.pending_audit_count(), 0)

            def connect():
                db = sqlite3.connect(core_store.path)
                db.row_factory = sqlite3.Row
                return db

            center = CoreAuditCenter(instance_root=root,
                administration_store=SimpleNamespace(_connect=connect),
                plugin_ids_provider=lambda: ("servers-manager",),
                clock=lambda: datetime.now(timezone.utc), ensure_indexes=False)
            for account in ("synthetic-a", "synthetic-b"):
                result = center.query({"plugin": "servers-manager", "account": account})
                event_names = {event["event"] for event in result["events"]}
                self.assertIn("servers-manager.resource.created", event_names)
                self.assertIn("servers-manager.association.changed", event_names)
                self.assertEqual(result["events"][0]["account_label"],
                                 "Synthetic A" if account.endswith("a") else "Synthetic B")
                self.assertNotIn(item["id"], repr(result["events"]))
                if account == "synthetic-a":
                    self.assertIn("servers-manager.resource.status_changed", event_names)
                    self.assertIn("servers-manager.resource.removed", event_names)
                else:
                    self.assertNotIn("servers-manager.resource.status_changed", event_names)
                    self.assertNotIn("servers-manager.resource.removed", event_names)
            self.assertEqual(hashlib.sha256(b"synthetic-a").hexdigest()[:16],
                center.query({"plugin": "servers-manager", "account": "synthetic-a"})["events"][0]["account_ref"])
            technical = center.query({"plugin": "servers-manager", "stream": "log"})
            self.assertEqual([event["event"] for event in technical["events"]],
                             ["servers-manager.registry.sync_failed"])
            self.assertNotIn(item["id"], repr(technical["events"]))
            denied = center.query({"plugin": "servers-manager", "result": "denied"})
            self.assertIn("servers-manager.admin.operation_refused",
                          {event["event"] for event in denied["events"]})


if __name__ == "__main__":
    unittest.main()
