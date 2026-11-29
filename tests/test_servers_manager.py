import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from core import create_core_app
from core.contracts import (AuthorizationDecision, ClientContext, CoreConfig,
                            Identity, PluginManifest)
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginSource
from core.resource_registry import (ResourceRegistryDenied,
                                    SQLiteResourceRegistry)
from core.administration import AdministrationStore
from core.account_context import SuperadminAccountContextResolver
from servers_manager import _sync_error_fields, create_plugin
from servers_manager.store import (InventoryStore, InventoryValidationError, _valid_host_label,
                                   RegistryRelationFailure)


def form(name="edge-01", **changes):
    data = {
        "name": name, "description": "Inventory only", "server_type": "vps",
        "status": "active", "environment": "production", "hostname": "edge.example.test",
        "ip_address": "192.0.2.10", "management_port": "22",
        "management_protocol": "ssh", "operating_system": "Linux",
        "ssh_fingerprint": "SHA256:synthetic", "ownership": "internal",
    }
    data.update(changes)
    return data


class FakeRegistry:
    def __init__(self):
        self.items = {}
        self.fail = False
        self.calls = []
        self.status_overrides = {}
        self.next_id = 1

    def register(self, account_id, service_id, resource_type, external_ref, metadata):
        if self.fail:
            raise RuntimeError("registry offline")
        self.calls.append(("register", account_id, service_id, resource_type, external_ref, dict(metadata)))
        key = (account_id, external_ref)
        item = self.items.get(key)
        stale_epoch = bool(item and self.status_overrides.get((account_id, item["id"]), {}).get("reason_code")
                           == "provider_epoch_mismatch")
        if item is None or item["status"] == "revoked" or stale_epoch:
            item = {"id": "res_" + str(self.next_id), "revision": 1,
                    "status": "active", "metadata": dict(metadata), "type": resource_type,
                    "service_id": service_id}
            self.next_id += 1
            self.status_overrides[(account_id, item["id"])] = {
                "provider_epoch": 2, "current_provider_epoch": 2,
                "effective_status": "available", "reason_code": None,
            }
        else:
            item["revision"] += int(item["metadata"] != dict(metadata) or item["status"] != "active")
            item.update(status="active", metadata=dict(metadata), type=resource_type,
                        service_id=service_id)
        self.items[key] = item
        return item

    def inspect_status(self, resource_id, *, context):
        account_id = context.access_account_id
        self.calls.append(("inspect_status", account_id, resource_id))
        item = next((value for (account, _external), value in self.items.items()
                     if account == account_id and value["id"] == resource_id), None)
        if item is None:
            return None
        values = {"id": item["id"], "type": item["type"],
                  "provider_id": "servers-manager", "service_id": item["service_id"],
                  "status": item["status"], "provider_epoch": 2,
                  "current_provider_epoch": 2, "provider_active": True,
                  "plugin_active": True, "service_active": True,
                  "effective_status": "available", "reason_code": None}
        values.update(self.status_overrides.get((account_id, resource_id), {}))
        return SimpleNamespace(**values)

    def update(self, resource_id, *, expected_revision, metadata=None, status=None, service_id=None):
        for item in self.items.values():
            if item["id"] == resource_id:
                if item["revision"] != expected_revision:
                    raise RuntimeError("revision conflict")
                item["revision"] += 1
                if metadata is not None:
                    item["metadata"] = dict(metadata)
                if status:
                    item["status"] = status
                return item
        raise KeyError(resource_id)

    def invalidate(self, resource_id, *, expected_revision):
        self.calls.append(("invalidate", resource_id, expected_revision))
        return self.update(resource_id, expected_revision=expected_revision, status="revoked")

    def resolve_service_id(self, declarative_id, *, context):
        return f"svc_{context}" if declarative_id == "servers-manager.inventory" else None

    def relate(self, source_id, relation_type, target_id):
        self.calls.append(("relate", source_id, relation_type, target_id))
        return {"id": f"rel_{len(self.calls)}", "type": relation_type}

    def unrelate(self, relation_id):
        self.calls.append(("unrelate", relation_id))


class InventoryStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = InventoryStore(str(Path(self.temp.name) / "store" / "inventory.sqlite3"))
        self.registry = FakeRegistry()

    def test_relation_failure_logs_only_validated_class_and_code(self):
        safe = RegistryRelationFailure(ResourceRegistryDenied("relation_not_declared"))
        self.assertEqual(_sync_error_fields(safe),
                         ("ResourceRegistryDenied", "relation_not_declared"))
        unsafe = RegistryRelationFailure(RuntimeError("token=secret_value"))
        self.assertEqual(_sync_error_fields(unsafe), ("RuntimeError", "unclassified"))
        self.assertNotIn("secret_value", repr(_sync_error_fields(unsafe)))

    def test_targeted_registry_reconciliation_requeues_one_account_and_preserves_peer(self):
        server = self.store.create(form("Atlas Synthetic Test Shared Host", environment="development"),
                                   "acct_a\nacct_b")
        hosting = self.store.create_hosting({"name": "Atlas Synthetic Test Shared Hosting",
            "hosting_type": "shared", "status": "active", "environment": "development"},
            "server", server["id"], "acct_a\nacct_b")
        resolver = lambda account: SimpleNamespace(access_account_id=account)
        self.store.retry_pending(self.registry, resolver)
        self.store.sync_logical("hosting", hosting["id"], self.registry, resolver)
        original_server_a = self.store._ref(server["id"], "acct_a")["resource_id"]
        original_hosting_a = self.store._logical_ref("hosting", hosting["id"], "acct_a")["resource_id"]
        old_server_b = self.store._ref(server["id"], "acct_b")["resource_id"]
        old_hosting_b = self.store._logical_ref("hosting", hosting["id"], "acct_b")["resource_id"]
        self.store.queue_registry_reconciliation("hosting", hosting["id"], "acct_a")
        with self.assertRaisesRegex(InventoryValidationError, "pending"):
            self.store.queue_registry_reconciliation("hosting", hosting["id"], "acct_b")
        self.store.sync_logical("hosting", hosting["id"], self.registry, resolver)
        self.assertEqual(self.store._logical_ref("hosting", hosting["id"], "acct_a")["resource_id"],
                         original_hosting_a)
        self.registry.status_overrides[("acct_b", old_server_b)] = {
            "provider_epoch": 1, "current_provider_epoch": 2,
            "effective_status": "unavailable", "reason_code": "provider_epoch_mismatch"}
        self.registry.status_overrides[("acct_b", old_hosting_b)] = {
            "provider_epoch": 1, "current_provider_epoch": 2,
            "effective_status": "unavailable", "reason_code": "provider_epoch_mismatch"}

        with self.assertRaisesRegex(InventoryValidationError, "account_mismatch"):
            self.store.queue_registry_reconciliation("hosting", hosting["id"], "acct_c")
        self.store.queue_registry_reconciliation("hosting", hosting["id"], "acct_b")
        with self.assertRaisesRegex(InventoryValidationError, "pending"):
            self.store.queue_registry_reconciliation("hosting", hosting["id"], "acct_b")
        self.store.sync_logical("hosting", hosting["id"], self.registry, resolver)

        self.assertEqual(self.store._ref(server["id"], "acct_a")["resource_id"], original_server_a)
        self.assertEqual(self.store._logical_ref("hosting", hosting["id"], "acct_a")["resource_id"], original_hosting_a)
        self.assertNotEqual(self.store._ref(server["id"], "acct_b")["resource_id"], old_server_b)
        self.assertNotEqual(self.store._logical_ref("hosting", hosting["id"], "acct_b")["resource_id"], old_hosting_b)
        self.assertEqual(self.store._logical_get("hosting", hosting["id"])["registry_sync"], "synced")
        self.assertEqual(len(self.registry.items), 4)

    def test_create_has_stable_id_and_own_timestamps(self):
        item = self.store.create(form(), "acct_a")
        self.assertRegex(item["id"], r"^[a-f0-9]{32}$")
        self.assertTrue(item["created_at"])
        self.assertEqual(self.store.get(item["id"])["id"], item["id"])

    def test_account_associations_are_recorded_in_retryable_core_audit_outbox(self):
        item = self.store.create(form(), "acct_a\nacct_b")
        class Audit:
            fail = True
            events = []
            def emit(self, event, fields, *, context=None):
                if self.fail:
                    raise RuntimeError("audit unavailable")
                self.events.append((event, fields, context))
        sink = Audit()
        account_context = lambda account: SimpleNamespace(access_account_id=account)
        with self.assertRaises(RuntimeError):
            self.store.flush_audit(sink, account_context)
        self.assertEqual(self.store.pending_audit_count(), 1)
        sink.fail = False
        self.store.flush_audit(sink, account_context)
        self.assertEqual([event[0] for event in sink.events], ["resource.created", "resource.created"])
        self.assertEqual([event[2].access_account_id for event in sink.events], ["acct_a", "acct_b"])
        payload = sink.events[0][1]
        self.assertEqual(payload["category"], "administration")
        self.assertEqual(payload["metadata"]["resource_type"], "server")
        self.assertTrue(payload["metadata"]["resource_hash"].startswith("sha256/"))
        self.assertNotIn(item["id"], repr(sink.events))
        self.assertNotIn("account_ids", repr(sink.events))
        self.assertEqual(self.store.pending_audit_count(), 0)

    def test_audit_outbox_resumes_per_account_after_partial_delivery(self):
        self.store.create(form(), "acct_a\nacct_b")
        class Audit:
            events = []
            fail_account = "acct_b"
            def emit(self, event, fields, *, context=None):
                if context.access_account_id == self.fail_account:
                    raise RuntimeError("audit unavailable")
                self.events.append((event, context.access_account_id))
        sink = Audit()
        account_context = lambda account: SimpleNamespace(access_account_id=account)
        with self.assertRaises(RuntimeError):
            self.store.flush_audit(sink, account_context)
        self.assertEqual(sink.events, [("resource.created", "acct_a")])
        self.assertEqual(self.store.pending_audit_count(), 1)
        sink.fail_account = None
        self.store.flush_audit(sink, account_context)
        self.assertEqual(sink.events, [("resource.created", "acct_a"), ("resource.created", "acct_b")])
        self.assertEqual(self.store.pending_audit_count(), 0)

    def test_status_change_has_a_distinct_audit_event(self):
        item = self.store.create(form(), "acct_a")
        self.store.flush_audit(SimpleNamespace(emit=lambda *_a, **_k: None), lambda _account: object())
        self.store.update(item["id"], form(status="inactive"), "acct_a")
        db = self.store._connect()
        try:
            names = [row[0] for row in db.execute("SELECT event FROM audit_outbox ORDER BY id")]
        finally:
            db.close()
        self.assertIn("servers_manager_server_status_changed", names)

    def test_server_can_have_multiple_accounts_and_account_multiple_servers(self):
        first = self.store.create(form("one"), "acct_a\nacct_b")
        second = self.store.create(form("two"), "acct_a")
        self.assertEqual(self.store.accounts(first["id"]), ["acct_a", "acct_b"])
        self.assertEqual(self.store.accounts(second["id"]), ["acct_a"])

    def test_unassociated_internal_server_is_supported(self):
        item = self.store.create(form(), "")
        self.assertEqual(self.store.accounts(item["id"]), [])
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "synced")

    def test_account_associations_are_deduplicated_and_ids_validated(self):
        item = self.store.create(form(), "acct_a\nacct_a, acct_b")
        self.assertEqual(self.store.accounts(item["id"]), ["acct_a", "acct_b"])
        with self.assertRaises(InventoryValidationError):
            self.store.create(form(), "bad account")

    def test_validates_ip_port_type_and_required_name(self):
        with self.assertRaises(InventoryValidationError):
            self.store.create(form(ip_address="localhost"), "")
        with self.assertRaises(InventoryValidationError):
            self.store.create(form(management_port="70000"), "")
        with self.assertRaises(InventoryValidationError):
            self.store.create(form(name=" "), "")

    def test_update_persists_metadata_and_account_changes(self):
        item = self.store.create(form(), "acct_a")
        updated = self.store.update(item["id"], form("renamed", environment="staging"), "acct_b")
        self.assertEqual(updated["name"], "renamed")
        self.assertEqual(self.store.accounts(item["id"]), ["acct_b"])

    def test_archive_is_logical_and_keeps_record_and_associations(self):
        item = self.store.create(form(), "acct_a")
        self.store.archive(item["id"])
        self.assertEqual(self.store.get(item["id"])["status"], "archived")
        self.assertEqual(self.store.accounts(item["id"]), ["acct_a"])

    def test_instances_validate_host_types_accounts_and_cycles(self):
        server = self.store.create(form(), "acct_a\nacct_b")
        vm = self.store.create_instance({"name": "vm-a", "status": "active", "environment": "production"},
                                       "virtual_machine", "server", server["id"], "acct_a")
        container = self.store.create_instance({"name": "ct-a", "status": "active", "environment": "production"},
                                               "container", "virtual_machine", vm["id"], "acct_a")
        child_vm = self.store.create_instance({"name": "vm-child", "status": "active", "environment": "production"},
                                              "virtual_machine", "virtual_machine", vm["id"], "acct_a")
        self.assertEqual((vm["kind"], container["host_id"]), ("virtual_machine", vm["id"]))
        with self.assertRaisesRegex(InventoryValidationError, "host_account_mismatch"):
            self.store.create_instance({"name": "bad", "status": "active", "environment": "production"},
                                       "container", "virtual_machine", vm["id"], "acct_b")
        with self.assertRaisesRegex(InventoryValidationError, "host_kind_invalid"):
            self.store.create_instance({"name": "wrong-host-kind", "status": "active", "environment": "production"},
                                       "virtual_machine", "container", container["id"], "acct_a")
        with self.assertRaisesRegex(InventoryValidationError, "infrastructure_cycle"):
            self.store.update_instance(vm["id"], {"name": "vm-a", "status": "active", "environment": "production"},
                                      "virtual_machine", child_vm["id"], "acct_a")

    def test_host_account_removal_is_blocked_while_active_child_depends_on_it(self):
        server = self.store.create(form(), "acct_a\nacct_b")
        self.store.create_instance({"name": "vm-a", "status": "active", "environment": "production"},
                                   "virtual_machine", "server", server["id"], "acct_a")
        with self.assertRaisesRegex(InventoryValidationError, "server_has_active_instances"):
            self.store.update(server["id"], form(), "acct_b")

    def test_s04a_directory_paths_are_lexically_valid_and_id_survives_path_change(self):
        server = self.store.create(form(), "acct_a")
        record = {"name": "site-root", "directory_type": "document_root", "path": "/srv/www/site",
                  "path_style": "posix", "status": "active", "environment": "development"}
        item = self.store.create_directory(record, "server", server["id"], None, "acct_a")
        self.assertEqual(item["path"], "/srv/www/site")
        record.update(path=r"C:\\sites\\site", path_style="windows")
        changed = self.store.update_directory(item["id"], record, "server", server["id"], None, "acct_a")
        self.assertEqual(changed["id"], item["id"])
        self.assertEqual(changed["path"], record["path"])
        inferred = self.store.create_directory({**record, "name": "windows-root", "path": r"C:\\srv\\site", "path_style": ""},
                                               "server", server["id"], None, "acct_a")
        self.assertEqual(inferred["path_style"], "windows")
        with self.assertRaisesRegex(InventoryValidationError, "directory_path_not_absolute"):
            self.store.create_directory({**record, "path": "relative\\path"}, "server", server["id"], None, "acct_a")

    def test_s04a_directory_account_isolation_hosting_sites_and_unique_document_root(self):
        server = self.store.create(form(), "acct_a\nacct_b")
        hosting = self.store.create_hosting({"name": "Web", "hosting_type": "shared", "status": "active",
                                             "environment": "development"}, "server", server["id"], "acct_a")
        site_a = self.store.create_site({"name": "Site A", "status": "active", "environment": "development"}, hosting["id"], "acct_a")
        site_b = self.store.create_site({"name": "Site B", "status": "active", "environment": "development"}, hosting["id"], "acct_a")
        directory = {"name": "public", "directory_type": "document_root", "path": "/srv/site/public",
                     "path_style": "posix", "status": "active", "environment": "development"}
        first = self.store.create_directory(directory, "server", server["id"], hosting["id"], "acct_a",
                                            [site_a["id"], site_b["id"]], [site_a["id"]])
        self.assertEqual({site["id"] for site in first["sites"]}, {site_a["id"], site_b["id"]})
        self.assertEqual(first["root_site_ids"], [site_a["id"]])
        with self.assertRaisesRegex(InventoryValidationError, "site_document_root_exists"):
            self.store.create_directory({**directory, "name": "another"}, "server", server["id"], hosting["id"],
                                        "acct_a", [site_a["id"]], [site_a["id"]])
        with self.assertRaisesRegex(InventoryValidationError, "directory_site_account_mismatch"):
            self.store.create_directory({**directory, "name": "cross-account"}, "server", server["id"], None,
                                        "acct_b", [site_a["id"]])

    def test_s04a_directory_registry_excludes_private_path_and_revokes_relations_first(self):
        server = self.store.create(form(), "acct_a")
        hosting = self.store.create_hosting({"name": "Web", "hosting_type": "shared", "status": "active",
                                             "environment": "development"}, "server", server["id"], "acct_a")
        site = self.store.create_site({"name": "Docs", "status": "active", "environment": "development"}, hosting["id"], "acct_a")
        registry = FakeRegistry()
        self.store.sync_server(server["id"], registry, lambda account: account)
        self.store.sync_logical("hosting", hosting["id"], registry, lambda account: account)
        self.store.sync_logical("site", site["id"], registry, lambda account: account)
        directory = self.store.create_directory({"name": "root", "directory_type": "document_root",
            "path": "/private/site", "path_style": "posix", "status": "active", "environment": "development"},
            "server", server["id"], hosting["id"], "acct_a", [site["id"]], [site["id"]])
        self.store.sync_directory(directory["id"], registry, lambda account: account)
        call = next(call for call in registry.calls if call[0] == "register" and call[3] == "directory")
        self.assertEqual(set(call[5]), {"name", "directory_type", "environment", "status"})
        self.assertNotIn("/private/site", repr(call[5]))
        relation_types = {call[2] for call in registry.calls if call[0] == "relate"}
        self.assertIn("servers-manager.site.uses_directory", relation_types)
        self.assertIn("servers-manager.site.document_root", relation_types)
        self.store.archive_directory(directory["id"])
        start = len(registry.calls)
        self.store.sync_directory(directory["id"], registry, lambda account: account)
        revoke_calls = registry.calls[start:]
        first_invalidate = next(i for i, call in enumerate(revoke_calls) if call[0] == "invalidate")
        self.assertTrue(all(call[0] == "unrelate" for call in revoke_calls[:first_invalidate]))

    def test_schema_one_migrates_s01_rows_to_s04_without_loss(self):
        server = self.store.create(form(), "acct_a")
        db = self.store._connect()
        try:
            db.execute("UPDATE inventory_schema SET version=1")
        finally:
            db.close()
        reopened = InventoryStore(str(self.store.path))
        self.assertEqual(reopened.get(server["id"])["name"], server["name"])
        self.assertEqual(reopened.accounts(server["id"]), ["acct_a"])
        db = reopened._connect()
        try:
            self.assertEqual(db.execute("SELECT version FROM inventory_schema").fetchone()[0], 5)
        finally:
            db.close()

    def test_registry_publication_uses_allowlisted_non_sensitive_metadata(self):
        item = self.store.create(form(), "acct_a")
        class Registry(FakeRegistry):
            def resolve_service_id(self, key, *, context):
                self.context = context
                return "svc_acct_a" if key == "servers-manager.inventory" else None
        registry = Registry()
        self.store.sync_server(item["id"], registry, lambda account: account)
        call = registry.calls[0]
        self.assertEqual(call[:5], ("register", "acct_a", "svc_acct_a", "server", item["id"]))
        self.assertEqual(set(call[5]), {"name", "server_type", "environment"})
        self.assertNotIn("ip_address", call[5])
        self.assertNotIn("management_port", call[5])
        self.assertNotIn("ssh_fingerprint", call[5])
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "synced")

    def test_updates_reconcile_through_idempotent_registry_registration(self):
        item = self.store.create(form(), "acct_a")
        class Registry(FakeRegistry):
            def resolve_service_id(self, key, *, context): return "svc_acct_a"
        registry = Registry()
        self.store.sync_server(item["id"], registry, lambda account: account)
        original_id = registry.items[("acct_a", item["id"])]["id"]
        self.store.update(item["id"], form("changed"), "acct_a")
        self.store.sync_server(item["id"], registry, lambda account: account)
        updated = registry.items[("acct_a", item["id"])]
        self.assertEqual(updated["id"], original_id)
        self.assertEqual(updated["metadata"]["name"], "changed")

    def test_failed_publication_is_durable_and_retried(self):
        item = self.store.create(form(), "acct_a")
        self.registry.fail = True
        with self.assertRaises(RuntimeError):
            class Registry(FakeRegistry):
                def resolve_service_id(self, key, *, context): return "svc_acct_a"
            # Retain the failure toggle from the shared fixture.
            registry = Registry(); registry.fail = True
            self.store.sync_server(item["id"], registry, lambda account: account)
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "pending")
        registry.fail = False
        self.store.retry_pending(registry, lambda account: account)
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "synced")

    def test_older_sync_cannot_clear_a_newer_deactivation_intent(self):
        item = self.store.create(form(), "acct_a")
        parent = self
        class RacingRegistry(FakeRegistry):
            changed = False
            def resolve_service_id(self, key, *, context): return "svc_acct_a"
            def register(self, *args, **kwargs):
                result = super().register(*args, **kwargs)
                if not self.changed:
                    self.changed = True
                    parent.store.update(item["id"], form(status="inactive"), "acct_a")
                return result
        registry = RacingRegistry()
        self.store.sync_server(item["id"], registry, lambda account: account)
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "pending")
        self.store.sync_server(item["id"], registry, lambda account: account)
        self.assertEqual(registry.items[("acct_a", item["id"])]["status"], "revoked")
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "synced")

    def test_revocation_committed_before_lost_response_is_reconciled(self):
        item = self.store.create(form(), "acct_a")
        class BaseRegistry(FakeRegistry):
            def resolve_service_id(self, key, *, context): return "svc_acct_a"
        base_registry = BaseRegistry()
        self.store.sync_server(item["id"], base_registry, lambda account: account)
        class ResourceRegistryConflict(RuntimeError):
            pass
        class LostResponseRegistry(FakeRegistry):
            def resolve_service_id(self, key, *, context): return "svc_acct_a"
            def invalidate(self, resource_id, *, expected_revision):
                super().invalidate(resource_id, expected_revision=expected_revision)
                raise ResourceRegistryConflict("resource_revision_conflict")
        registry = LostResponseRegistry()
        registry.items = base_registry.items
        self.store.archive(item["id"])
        self.store.sync_server(item["id"], registry, lambda account: account)
        self.assertEqual(registry.items[("acct_a", item["id"])]["status"], "revoked")
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "synced")

    def test_detached_account_and_inactive_server_revoke_registry_resource(self):
        item = self.store.create(form(), "acct_a")
        class Registry(FakeRegistry):
            def resolve_service_id(self, key, *, context): return "svc_acct_a"
        registry = Registry()
        self.store.sync_server(item["id"], registry, lambda account: account)
        resource = registry.items[("acct_a", item["id"])]["id"]
        self.store.update(item["id"], form(status="inactive"), "")
        self.store.sync_server(item["id"], registry, lambda account: account)
        self.assertEqual(registry.items[("acct_a", item["id"])]["status"], "revoked")
        self.assertTrue(any(call[0] == "invalidate" and call[1] == resource for call in registry.calls))

    def test_archiving_revokes_published_resource_without_deleting_inventory(self):
        item = self.store.create(form(), "acct_a")
        class Registry(FakeRegistry):
            def resolve_service_id(self, key, *, context): return "svc_acct_a"
        registry = Registry()
        self.store.sync_server(item["id"], registry, lambda account: account)
        self.store.archive(item["id"])
        self.store.sync_server(item["id"], registry, lambda account: account)
        self.assertEqual(registry.items[("acct_a", item["id"])]["status"], "revoked")
        self.assertIsNotNone(self.store.get(item["id"]))

    def test_s02_schema_migrates_to_s04_without_losing_instance_associations(self):
        server = self.store.create(form(), "acct_a")
        instance = self.store.create_instance({"name": "vm-migration", "status": "active", "environment": "development"},
                                              "virtual_machine", "server", server["id"], "acct_a")
        db = self.store._connect()
        try:
            db.execute("UPDATE inventory_schema SET version=2")
        finally:
            db.close()
        reopened = InventoryStore(str(self.store.path))
        self.assertEqual(reopened.get(server["id"])["name"], server["name"])
        self.assertEqual(reopened.get_instance(instance["id"])["id"], instance["id"])
        db = reopened._connect()
        try:
            self.assertEqual(db.execute("SELECT version FROM inventory_schema").fetchone()[0], 5)
            self.assertEqual([row[0] for row in db.execute(
                "SELECT account_id FROM instance_accounts WHERE instance_id=?", (instance["id"],))], ["acct_a"])
        finally:
            db.close()

    def test_s03_schema_migrates_to_s04_without_losing_inventory_or_accounts(self):
        server = self.store.create(form(), "acct_a")
        instance = self.store.create_instance({"name": "vm-s03", "status": "active", "environment": "development"},
                                              "virtual_machine", "server", server["id"], "acct_a")
        db = self.store._connect()
        try:
            db.execute("UPDATE inventory_schema SET version=3")
        finally:
            db.close()
        reopened = InventoryStore(str(self.store.path))
        self.assertEqual(reopened.get(server["id"])["id"], server["id"])
        self.assertEqual(reopened.get_instance(instance["id"])["accounts"], ["acct_a"])
        db = reopened._connect()
        try:
            self.assertEqual(db.execute("SELECT version FROM inventory_schema").fetchone()[0], 5)
            self.assertIsNone(db.execute("SELECT 1 FROM directory_registry_outbox").fetchone())
        finally:
            db.close()
    def test_schema_four_migrates_to_five_without_losing_existing_records(self):
        server = self.store.create(form("migration-host"), "acct_a")
        instance = self.store.create_instance({"name": "migration-vm", "status": "active", "environment": "development"},
                                              "virtual_machine", "server", server["id"], "acct_a")
        hosting = self.store.create_hosting({"name": "migration-hosting", "hosting_type": "shared", "status": "active",
            "environment": "development"}, "server", server["id"], "acct_a")
        site = self.store.create_site({"name": "migration-site", "status": "active", "environment": "development"},
                                      hosting["id"], "acct_a")
        directory = self.store.create_directory({"name": "migration-dir", "directory_type": "document_root",
            "path": "/tmp/migration", "status": "active", "environment": "development"},
            "server", server["id"], hosting["id"], "acct_a", [site["id"]], [site["id"]])
        db = self.store._connect()
        try:
            ref_rows = (
                ("registry_refs", "server_id", server["id"], "res_server", 3),
                ("instance_registry_refs", "instance_id", instance["id"], "res_instance", 4),
                ("hosting_registry_refs", "hosting_id", hosting["id"], "res_hosting", 5),
                ("site_registry_refs", "site_id", site["id"], "res_site", 6),
                ("directory_registry_refs", "directory_id", directory["id"], "res_directory", 7),
            )
            for table, id_column, ident, resource_id, revision in ref_rows:
                db.execute(f"INSERT INTO {table} VALUES(?,?,?,?)", (ident, "acct_a", resource_id, revision))
            for table, id_column, values in (
                ("registry_outbox", "server_id", (server["id"], "acct_a", "active", "before-migration", 8)),
                ("instance_registry_outbox", "instance_id", (instance["id"], "acct_a", "active", "before-migration", 9)),
                ("hosting_registry_outbox", "hosting_id", (hosting["id"], "acct_a", "active", "before-migration", 10)),
                ("site_registry_outbox", "site_id", (site["id"], "acct_a", "active", "before-migration", 11)),
                ("directory_registry_outbox", "directory_id", (directory["id"], "acct_a", "active", "before-migration", 12)),
            ):
                db.execute(f"INSERT INTO {table} VALUES(?,?,?,?,?) ON CONFLICT({id_column},account_id) DO UPDATE "
                           "SET desired_status=excluded.desired_status,updated_at=excluded.updated_at,generation=excluded.generation", values)
            db.execute("UPDATE inventory_schema SET version=4")
            db.commit()
        finally:
            db.close()
        reopened = InventoryStore(str(self.store.path))
        self.assertEqual(reopened.get(server["id"])["name"], "migration-host")
        self.assertEqual(reopened.get_instance(instance["id"])["accounts"], ["acct_a"])
        self.assertEqual(reopened._logical_get("site", site["id"])["id"], site["id"])
        self.assertEqual(reopened.get_directory(directory["id"])["id"], directory["id"])
        db = reopened._connect()
        try:
            self.assertEqual(db.execute("SELECT version FROM inventory_schema").fetchone()[0], 5)
            for table, id_column, ident, resource_id, _revision in ref_rows:
                self.assertEqual(db.execute(f"SELECT resource_id FROM {table} WHERE {id_column}=? AND account_id='acct_a'",
                                            (ident,)).fetchone()[0], resource_id)
            for table, id_column, ident, generation in (
                ("registry_outbox", "server_id", server["id"], 8),
                ("instance_registry_outbox", "instance_id", instance["id"], 9),
                ("hosting_registry_outbox", "hosting_id", hosting["id"], 10),
                ("site_registry_outbox", "site_id", site["id"], 11),
                ("directory_registry_outbox", "directory_id", directory["id"], 12),
            ):
                self.assertEqual(db.execute(f"SELECT generation FROM {table} WHERE {id_column}=? AND account_id='acct_a'",
                                            (ident,)).fetchone()[0], generation)
        finally:
            db.close()

    def test_database_inventory_enforces_explicit_account_scope_and_stable_ids(self):
        server = self.store.create(form("database-host"), "acct_a\nacct_b")
        service = self.store.create_database_service({"name": "DB service", "engine": "postgresql", "status": "active",
            "environment": "development", "ownership": "internal", "endpoint": "private.test", "port": "5432"},
            "server", server["id"], "acct_a")
        with self.assertRaisesRegex(InventoryValidationError, "database_service_account_mismatch"):
            self.store.create_database({"name": "bad", "database_name": "bad", "status": "active",
                "environment": "development"}, service["id"], "acct_b")
        database = self.store.create_database({"name": "App DB", "database_name": "real_app_schema", "status": "active",
            "environment": "development"}, service["id"], "acct_a")
        updated = self.store.update_database(database["id"], {"name": "App DB renamed", "database_name": "new_schema",
            "status": "active", "environment": "staging"}, service["id"], "acct_a")
        self.assertEqual(updated["id"], database["id"])
        self.assertEqual(self.store.get_database(database["id"])["database_name"], "new_schema")
        with self.assertRaisesRegex(InventoryValidationError, "database_service_has_active_databases"):
            self.store.archive_database_service(service["id"])
        self.assertEqual(self.store.get_database(database["id"])["accounts"], ["acct_a"])

    def test_hostings_and_sites_validate_direct_parent_and_account_scope(self):
        server = self.store.create(form(), "acct_a\nacct_b")
        vm = self.store.create_instance({"name": "vm-host", "status": "active", "environment": "development"},
                                        "virtual_machine", "server", server["id"], "acct_a")
        hosting = self.store.create_hosting({"name": "Shared Web", "hosting_type": "shared hosting",
                                             "status": "active", "environment": "development"},
                                            "server", server["id"], "acct_a")
        second_server_hosting = self.store.create_hosting({"name": "Second on same server", "hosting_type": "managed",
                                                           "status": "active", "environment": "staging"},
                                                          "server", server["id"], "acct_b")
        nested = self.store.create_hosting({"name": "VM Hosting", "hosting_type": "custom",
                                            "status": "active", "environment": "staging"},
                                           "virtual_machine", vm["id"], "acct_a")
        container = self.store.create_instance({"name": "ct-host", "status": "active", "environment": "development"},
                                               "container", "virtual_machine", vm["id"], "acct_a")
        container_hosting = self.store.create_hosting({"name": "Container Hosting", "hosting_type": "managed",
                                                       "status": "active", "environment": "development"},
                                                      "container", container["id"], "acct_a")
        site = self.store.create_site({"name": "Docs", "status": "active", "environment": "development"},
                                      hosting["id"], "acct_a")
        site_two = self.store.create_site({"name": "Store", "status": "active", "environment": "production"},
                                          hosting["id"], "acct_a")
        self.assertEqual({row["id"] for row in self.store.hosting_detail(hosting["id"])["sites"]},
                         {site["id"], site_two["id"]})
        by_id = {row["id"]: row for row in self.store.list_hostings()}
        self.assertEqual(by_id[hosting["id"]]["host_name"], server["name"])
        self.assertEqual(by_id[second_server_hosting["id"]]["host_name"], server["name"])
        self.assertEqual(by_id[nested["id"]]["host_name"], vm["name"])
        self.assertEqual(by_id[container_hosting["id"]]["host_name"], container["name"])
        reopened = InventoryStore(str(self.store.path))
        self.assertEqual(reopened._logical_get("hosting", hosting["id"])["accounts"], ["acct_a"])
        self.assertEqual(reopened._logical_get("site", site["id"])["hosting_id"], hosting["id"])
        with self.assertRaisesRegex(InventoryValidationError, "hosting_account_mismatch"):
            self.store.create_site({"name": "Cross account", "status": "active", "environment": "development"},
                                   hosting["id"], "acct_b")
        with self.assertRaisesRegex(InventoryValidationError, "host_account_mismatch"):
            self.store.create_hosting({"name": "Invalid subset", "hosting_type": "custom", "status": "active",
                                       "environment": "development"}, "virtual_machine", vm["id"], "acct_b")
        with self.assertRaisesRegex(InventoryValidationError, "hosting_unavailable"):
            self.store.create_site({"name": "Orphan", "status": "active", "environment": "development"},
                                   "f" * 32, "acct_a")
        with self.assertRaisesRegex(InventoryValidationError, "hosting_has_active_sites"):
            self.store.archive_hosting(hosting["id"])
        with self.assertRaisesRegex(InventoryValidationError, "hosting_has_active_sites"):
            self.store.update_hosting(hosting["id"], {"name": "Shared Web", "hosting_type": "shared hosting",
                                                      "status": "inactive", "environment": "development"},
                                      "server", server["id"], "acct_a")
        self.store.archive_site(site["id"])
        self.store.archive_site(site_two["id"])
        self.assertEqual(self.store._logical_get("site", site["id"])["status"], "archived")
        self.assertEqual(self.store._logical_get("hosting", nested["id"])["host_id"], vm["id"])

    def test_hosting_waits_for_child_registry_revocation(self):
        server = self.store.create(form(), "acct_a\nacct_b")
        class ActiveRegistry(FakeRegistry):
            def resolve_service_id(self, key, *, context):
                return f"svc_{context}" if key == "servers-manager.inventory" else None
        registry = ActiveRegistry()
        self.store.sync_server(server["id"], registry, lambda account: account)
        hosting = self.store.create_hosting({"name": "Shared", "hosting_type": "managed",
                                             "status": "active", "environment": "production"},
                                            "server", server["id"], "acct_a\nacct_b")
        self.store.sync_logical("hosting", hosting["id"], registry, lambda account: account)
        site = self.store.create_site({"name": "Tenant B", "status": "active", "environment": "production"},
                                      hosting["id"], "acct_b")
        self.store.sync_logical("site", site["id"], registry, lambda account: account)
        self.store.archive_site(site["id"])
        with self.assertRaisesRegex(InventoryValidationError, "hosting_has_published_sites"):
            self.store.update_hosting(hosting["id"], {"name": "Shared", "hosting_type": "managed",
                                                       "status": "active", "environment": "production"},
                                      "server", server["id"], "acct_a")
        with self.assertRaisesRegex(InventoryValidationError, "hosting_has_published_sites"):
            self.store.archive_hosting(hosting["id"])
        self.store.sync_logical("site", site["id"], registry, lambda account: account)
        before_a = self.store._logical_ref("hosting", hosting["id"], "acct_a")
        self.store.update_hosting(hosting["id"], {"name": "Shared", "hosting_type": "managed",
                                                   "status": "active", "environment": "production"},
                                  "server", server["id"], "acct_a")
        self.store.sync_logical("hosting", hosting["id"], registry, lambda account: account)
        self.assertEqual(self.store._logical_ref("hosting", hosting["id"], "acct_a"), before_a)
        self.assertIsNone(self.store._logical_ref("hosting", hosting["id"], "acct_b"))

    def test_hosting_reassociation_is_additive_and_site_hosting_change_preserves_record(self):
        first_host = self.store.create(form("first"), "acct_a")
        other_host = self.store.create(form("other"), "acct_a")
        hosting = self.store.create_hosting({"name": "Origin", "hosting_type": "bare metal",
                                             "status": "active", "environment": "production"},
                                            "server", first_host["id"], "acct_a")
        second = self.store.create_hosting({"name": "Secondary", "hosting_type": "application",
                                            "status": "active", "environment": "production"},
                                           "server", other_host["id"], "acct_a")
        site = self.store.create_site({"name": "Storefront", "status": "active", "environment": "production"},
                                      hosting["id"], "acct_a")
        self.store.update_site(site["id"], {"name": "Storefront v2", "status": "active",
                                            "environment": "staging", "application_type": "CMS"}, second["id"], "acct_a")
        self.assertEqual(self.store._logical_get("site", site["id"])["hosting_id"], second["id"])
        with self.assertRaisesRegex(InventoryValidationError, "host_unavailable"):
            self.store.create_hosting({"name": "Inactive", "hosting_type": "x", "status": "active",
                                       "environment": "development"}, "server", "f" * 32, "acct_a")


class PluginIntegrationTests(unittest.TestCase):
    def test_manifest_is_v1_compatible_and_package_has_independent_factory(self):
        raw = json.loads((Path(__file__).parents[1] / "servers_manager" / "manifest.json").read_text(encoding="utf-8"))
        manifest = manifest_from_mapping(raw)
        self.assertEqual((manifest.name, manifest.resource_registry_version), ("servers-manager", 1))
        self.assertEqual(manifest.resource_types[0]["id"], "server")
        self.assertEqual({item["id"] for item in manifest.resource_types},
                         {"server", "virtual_machine", "container", "hosting", "site", "directory",
                          "database_service", "database"})
        self.assertEqual(len(manifest.resource_relations), 20)
        self.assertEqual(manifest.navigation[0]["roles"], ["superadmin"])
        self.assertEqual(create_plugin().__class__.__name__, "ServersManagerPlugin")

    def test_real_registry_requires_host_owned_account_service_association(self):
        raw = json.loads((Path(__file__).parents[1] / "servers_manager" / "manifest.json").read_text(encoding="utf-8"))
        manifest = manifest_from_mapping(raw)
        with tempfile.TemporaryDirectory() as tmp:
            admin_db = Path(tmp) / "administration.sqlite3"
            admin_db.touch()
            admin = AdministrationStore(admin_db)
            admin.initialize_schema()
            account_a = admin.mutate("test-admin", "account_create", {"name": "Synthetic A"})
            account_b = admin.mutate("test-admin", "account_create", {"name": "Synthetic B"})
            catalog_id = "sc_servers_manager"
            db = admin._connect()
            try:
                db.execute("INSERT INTO core_service_catalog VALUES(?,?,?,?,?,'active',?,?,?,?)",
                           (catalog_id, "servers-manager.inventory", "Servers Manager", "inventory",
                            "servers-manager", "synthetic test service", "test-admin", "now", "now"))
                db.commit()
            finally:
                db.close()
            self.addCleanup(lambda: None)
            association_id = admin.associate_catalog_service("test-admin", account_a, catalog_id)
            admin.update_account_service("test-admin", association_id, {"status": "active"})
            association_b = admin.associate_catalog_service("test-admin", account_b, catalog_id)
            admin.update_account_service("test-admin", association_b, {"status": "active"})
            identity_state = {"value": Identity("synthetic-admin", None, "superadmin", True)}
            identity_service = type("IdentityService", (), {
                "current_identity": lambda _self: identity_state["value"]})()
            auth = type("Auth", (), {"authorize": lambda *_a: AuthorizationDecision(True)})()
            resolver = SuperadminAccountContextResolver(identity_service, auth, admin.account_is_active)
            registry = SQLiteResourceRegistry(Path(tmp) / "registry.sqlite3",
                service_is_active=admin.resource_service_is_active,
                services_for_account=admin.resource_services_for_account)
            registry.initialize_schema()
            # The directory provider's constructor is Core-internal. Its permissions and
            # port injection are tested by Core; plugins consume only the injected port.
            account_context = resolver(account_a)
            account_context_b = resolver(account_b)
            active = {"servers-manager": True}
            registry.synchronize_lifecycle(active)
            view = registry.for_plugin("servers-manager", manifest, readable_types=(),
                readable_relations=(), identity=identity_service,
                client_context=lambda: None, authorization=auth, account_context_resolver=resolver,
                active_plugin=lambda plugin: active.get(plugin) is True)
            actual_service_id = view.resolve_service_id("servers-manager.inventory", context=account_context)
            self.assertEqual(actual_service_id, association_id)
            self.assertNotEqual(actual_service_id, "servers-manager.inventory")
            self.assertEqual(view.resolve_service_id("servers-manager.inventory", context=account_context_b), association_b)
            published = view.register(account_a, actual_service_id, "server", "server_stable_id",
                                       {"name": "edge", "server_type": "physical", "environment": "production"})
            self.assertEqual((published.account_id, published.provider_id, published.service_id),
                             (account_a, "servers-manager", association_id))
            refreshed = view.register(account_a, actual_service_id, "server", "server_stable_id",
                                      {"name": "edge-new", "server_type": "physical", "environment": "production"})
            self.assertEqual(refreshed.id, published.id)
            self.assertEqual(refreshed.revision, published.revision + 1)
            self.assertEqual(refreshed.metadata["name"], "edge-new")
            inventory = InventoryStore(str(Path(tmp) / "inventory.sqlite3"))
            host = inventory.create(form(), f"{account_a}\n{account_b}")
            inventory.retry_pending(view, resolver)
            host_ref_before = inventory._ref(host["id"], account_a)
            view.update(host_ref_before["resource_id"],
                        expected_revision=host_ref_before["revision"], status="stale")
            stale_hosting = inventory.create_hosting({"name": "Stale host retry", "hosting_type": "shared",
                "status": "active", "environment": "development"}, "server", host["id"], account_a)
            hosting_preview = view.register(account_a, association_id, "hosting", stale_hosting["id"], {
                "name": "Stale host retry", "environment": "development", "status": "active",
                "hosting_type": "shared"})
            with self.assertRaisesRegex(ResourceRegistryDenied, "resource_relation_not_authorized"):
                view.relate(host_ref_before["resource_id"], "servers-manager.server.hosts_hosting",
                            hosting_preview.id)
            class RelationFailsOnce:
                failed = False
                def __getattr__(self, name): return getattr(view, name)
                def relate(self, source_id, relation_type, target_id):
                    if not self.failed:
                        self.failed = True
                        raise RuntimeError("synthetic relation interruption")
                    return view.relate(source_id, relation_type, target_id)
            with self.assertRaises(RegistryRelationFailure) as failure:
                inventory.sync_logical("hosting", stale_hosting["id"], RelationFailsOnce(), resolver)
            self.assertEqual(failure.exception.registry_error_class, "RuntimeError")
            self.assertEqual(failure.exception.registry_error_code, "unclassified")
            self.assertEqual(inventory.hosting_detail(stale_hosting["id"])["registry_sync"], "pending")
            refreshed_host_ref = inventory._ref(host["id"], account_a)
            self.assertEqual(refreshed_host_ref["resource_id"], host_ref_before["resource_id"])
            self.assertGreater(refreshed_host_ref["revision"], host_ref_before["revision"])
            inventory.sync_logical("hosting", stale_hosting["id"], view, resolver)
            self.assertEqual(inventory.hosting_detail(stale_hosting["id"])["registry_sync"], "synced")
            relation = inventory._logical_relation("hosting", stale_hosting["id"], account_a)
            self.assertEqual(relation["relation_type"], "servers-manager.server.hosts_hosting")
            inventory.sync_logical("hosting", stale_hosting["id"], view, resolver)
            self.assertEqual(inventory._logical_relation("hosting", stale_hosting["id"], account_a), relation)
            inventory.archive_hosting(stale_hosting["id"])
            inventory.sync_logical("hosting", stale_hosting["id"], view, resolver)
            self.assertEqual(inventory.hosting_detail(stale_hosting["id"])["registry_sync"], "synced")
            self.assertIsNone(inventory._logical_relation("hosting", stale_hosting["id"], account_a))
            self.assertIsNone(inventory._logical_ref("hosting", stale_hosting["id"], account_a))
            vm = inventory.create_instance({"name": "vm-one", "status": "active", "environment": "production",
                                            "operating_system": "Linux", "virtualization_technology": "KVM",
                                            "description": "private notes", "external_id": "host-secret"},
                                           "virtual_machine", "server", host["id"], account_a)
            class RelationUnavailable:
                def resolve_service_id(self, *args, **kwargs): return view.resolve_service_id(*args, **kwargs)
                def register(self, *args, **kwargs): return view.register(*args, **kwargs)
                def relate(self, *args, **kwargs): raise RuntimeError("relation temporarily unavailable")
                def invalidate(self, *args, **kwargs): return view.invalidate(*args, **kwargs)
                def unrelate(self, *args, **kwargs): return view.unrelate(*args, **kwargs)
            with self.assertRaises(RegistryRelationFailure) as failure:
                inventory.sync_instance(vm["id"], RelationUnavailable(), resolver)
            self.assertEqual(failure.exception.registry_error_class, "RuntimeError")
            self.assertEqual(failure.exception.registry_error_code, "unclassified")
            self.assertIsNotNone(inventory._instance_ref(vm["id"], account_a))
            self.assertEqual(inventory.get_instance(vm["id"])["registry_sync"], "pending")
            inventory.sync_instance(vm["id"], view, resolver)
            vm_ref = inventory._instance_ref(vm["id"], account_a)
            vm_resource = view.register(account_a, actual_service_id, "virtual_machine", vm["id"], {
                "name": "vm-one", "environment": "production", "status": "active",
                "operating_system": "Linux", "virtualization_technology": "KVM"})
            self.assertEqual(set(vm_resource.metadata), {"name", "environment", "status", "operating_system", "virtualization_technology"})
            self.assertIsNotNone(vm_ref)
            container = inventory.create_instance({"name": "ct-one", "status": "active", "environment": "production"},
                                                  "container", "virtual_machine", vm["id"], account_a)
            inventory.sync_instance(container["id"], view, resolver)
            relation = inventory._relation_checkpoint(container["id"], account_a)
            self.assertEqual(relation["relation_type"], "servers-manager.container.hosted_on_virtual_machine")
            self.assertEqual(view.relate(vm_ref["resource_id"], "servers-manager.virtual_machine.hosted_on_server",
                                         inventory._ref(host["id"], account_a)["resource_id"]).type,
                             "servers-manager.virtual_machine.hosted_on_server")
            restarted = InventoryStore(str(Path(tmp) / "inventory.sqlite3"))
            self.assertEqual(restarted.get_instance(container["id"])["host_id"], vm["id"])
            restarted.update_instance(container["id"], {"name": "ct-one", "status": "active", "environment": "staging",
                                                         "operating_system": "Alpine", "virtualization_technology": "Podman"},
                                      "server", host["id"], account_a)
            restarted.sync_instance(container["id"], view, resolver)
            relation = restarted._relation_checkpoint(container["id"], account_a)
            self.assertEqual(relation["relation_type"], "servers-manager.container.hosted_on_server")
            updated_resource = view.register(account_a, actual_service_id, "container", container["id"], {
                "name": "ct-one", "environment": "staging", "status": "active",
                "operating_system": "Alpine", "virtualization_technology": "Podman"})
            self.assertEqual(updated_resource.metadata["virtualization_technology"], "Podman")
            class FailRelationOnce:
                def __init__(self, relation_type):
                    self.relation_type, self.failed = relation_type, False
                def __getattr__(self, name):
                    return getattr(view, name)
                def relate(self, source_id, relation_type, target_id):
                    if relation_type == self.relation_type and not self.failed:
                        self.failed = True
                        raise ResourceRegistryDenied("resource_relation_not_authorized")
                    return view.relate(source_id, relation_type, target_id)
            hosting = inventory.create_hosting({"name": "Synthetic Hosting", "hosting_type": "shared",
                                                "status": "active", "environment": "development",
                                                "description": "not published"},
                                               "virtual_machine", vm["id"], account_a)
            hosting_sync = FailRelationOnce("servers-manager.virtual_machine.hosts_hosting")
            with self.assertRaises(RegistryRelationFailure) as failure:
                inventory.sync_logical("hosting", hosting["id"], hosting_sync, resolver)
            self.assertEqual(failure.exception.registry_error_class, "ResourceRegistryDenied")
            self.assertEqual(failure.exception.registry_error_code, "resource_relation_not_authorized")
            hosting_ref = inventory._logical_ref("hosting", hosting["id"], account_a)
            self.assertEqual(inventory._logical_get("hosting", hosting["id"])["registry_sync"], "pending")
            inventory.sync_logical("hosting", hosting["id"], view, resolver)
            hosting_relation = inventory._logical_relation("hosting", hosting["id"], account_a)
            self.assertEqual(hosting_relation["relation_type"], "servers-manager.virtual_machine.hosts_hosting")
            hosted_resource = view.register(account_a, actual_service_id, "hosting", hosting["id"], {
                "name": "Synthetic Hosting", "environment": "development", "status": "active",
                "hosting_type": "shared"})
            self.assertEqual(hosted_resource.type, "hosting")
            self.assertEqual(set(hosted_resource.metadata), {"name", "environment", "status", "hosting_type"})
            shared_hosting = inventory.create_hosting({"name": "Shared Accounts", "hosting_type": "managed",
                                                       "status": "active", "environment": "staging"},
                                                      "server", host["id"], f"{account_a}\n{account_b}")
            inventory.sync_logical("hosting", shared_hosting["id"], view, resolver)
            shared_ref_a = inventory._logical_ref("hosting", shared_hosting["id"], account_a)
            self.assertIsNotNone(inventory._logical_ref("hosting", shared_hosting["id"], account_b))
            shared_site_b = inventory.create_site({"name": "Tenant B Site", "status": "active",
                                                   "environment": "staging"}, shared_hosting["id"], account_b)
            inventory.sync_logical("site", shared_site_b["id"], view, resolver)
            inventory.archive_site(shared_site_b["id"])
            with self.assertRaisesRegex(InventoryValidationError, "hosting_has_published_sites"):
                inventory.update_hosting(shared_hosting["id"], {"name": "Shared Accounts", "hosting_type": "managed",
                                                                "status": "active", "environment": "staging"},
                                         "server", host["id"], account_a)
            inventory.sync_logical("site", shared_site_b["id"], view, resolver)
            inventory.update_hosting(shared_hosting["id"], {"name": "Shared Accounts", "hosting_type": "managed",
                                                            "status": "active", "environment": "staging"},
                                     "server", host["id"], account_a)
            inventory.sync_logical("hosting", shared_hosting["id"], view, resolver)
            self.assertEqual(inventory._logical_ref("hosting", shared_hosting["id"], account_a), shared_ref_a)
            self.assertIsNone(inventory._logical_ref("hosting", shared_hosting["id"], account_b))
            site = inventory.create_site({"name": "Synthetic Site", "application_type": "CMS",
                                          "status": "active", "environment": "development",
                                          "description": "private notes"}, hosting["id"], account_a)
            site_sync = FailRelationOnce("servers-manager.hosting.contains_site")
            with self.assertRaises(RegistryRelationFailure) as failure:
                inventory.sync_logical("site", site["id"], site_sync, resolver)
            self.assertEqual(failure.exception.registry_error_class, "ResourceRegistryDenied")
            self.assertEqual(failure.exception.registry_error_code, "resource_relation_not_authorized")
            site_ref = inventory._logical_ref("site", site["id"], account_a)
            self.assertEqual(inventory._logical_get("site", site["id"])["registry_sync"], "pending")
            inventory.sync_logical("site", site["id"], view, resolver)
            site_relation = inventory._logical_relation("site", site["id"], account_a)
            self.assertEqual(site_relation["relation_type"], "servers-manager.hosting.contains_site")
            published_site = view.register(account_a, actual_service_id, "site", site["id"], {
                "name": "Synthetic Site", "environment": "development", "status": "active",
                "application_type": "CMS"})
            self.assertEqual(published_site.type, "site")
            self.assertEqual(set(published_site.metadata), {"name", "environment", "status", "application_type"})
            self.assertEqual(published_site.id, site_ref["resource_id"])
            directory_item = inventory.create_directory({"name": "Synthetic document root",
                "directory_type": "document_root", "path": "/synthetic/private/site", "path_style": "posix",
                "status": "active", "environment": "development"}, "virtual_machine", vm["id"],
                hosting["id"], account_a, [site["id"]], [site["id"]])
            inventory.sync_directory(directory_item["id"], view, resolver)
            actual_directory = view.register(account_a, actual_service_id, "directory", directory_item["id"], {
                "name": "Synthetic document root", "directory_type": "document_root",
                "environment": "development", "status": "active"})
            self.assertEqual(actual_directory.id, inventory._directory_ref(directory_item["id"], account_a)["resource_id"])
            self.assertEqual(set(actual_directory.metadata), {"name", "directory_type", "environment", "status"})
            directory_relation_types = {row["relation_type"] for row in inventory._directory_relations(directory_item["id"], account_a)}
            self.assertEqual(directory_relation_types, {"servers-manager.virtual_machine.has_directory",
                "servers-manager.hosting.has_directory", "servers-manager.site.uses_directory",
                "servers-manager.site.document_root"})
            inventory.archive_site(site["id"])
            inventory.sync_logical("site", site["id"], view, resolver)
            remaining_directory_relations = inventory._directory_relations(directory_item["id"], account_a)
            self.assertFalse(any(row["source_kind"] == "site" for row in remaining_directory_relations))
            inventory.archive_directory(directory_item["id"])
            inventory.sync_directory(directory_item["id"], view, resolver)
            self.assertIsNone(inventory._directory_ref(directory_item["id"], account_a))
            site_two = inventory.create_site({"name": "Synthetic Site Two", "status": "active",
                                              "environment": "production"}, hosting["id"], account_a)
            inventory.sync_logical("site", site_two["id"], view, resolver)
            database_service = inventory.create_database_service({"name": "Synthetic DB service", "engine": "mariadb",
                "engine_version": "11", "status": "active", "environment": "development", "ownership": "internal",
                "endpoint": "db.internal.test", "port": "3306", "protocol": "mysql"},
                "virtual_machine", vm["id"], account_a)
            inventory.retry_pending(view, resolver)
            inventory.retry_pending_instances(view, resolver, "active")
            inventory.retry_pending_hostings(view, resolver, "active")
            inventory.retry_pending_sites(view, resolver, "active")
            self.assertIsNotNone(inventory._instance_ref(vm["id"], account_a))
            inventory.sync_database_resource("database_service", database_service["id"], view, resolver)
            actual_db_service = view.register(account_a, actual_service_id, "database_service", database_service["id"], {
                "name": "Synthetic DB service", "environment": "development", "administrative_status": "active",
                "engine": "mariadb"})
            self.assertEqual(set(actual_db_service.metadata), {"name", "environment", "administrative_status", "engine"})
            self.assertEqual(inventory._database_relations("database_service", database_service["id"], account_a)[0]["relation_type"],
                             "servers-manager.virtual_machine.hosts_database_service")
            server_service = inventory.create_database_service({"name": "Server DB service", "engine": "postgresql",
                "status": "active", "environment": "development", "ownership": "internal"},
                "server", host["id"], account_a)
            inventory.sync_database_resource("database_service", server_service["id"], view, resolver)
            self.assertEqual(inventory._database_relations("database_service", server_service["id"], account_a)[0]["relation_type"],
                             "servers-manager.server.hosts_database_service")
            vm_service = inventory.create_database_service({"name": "VM PostgreSQL service", "engine": "postgresql",
                "status": "active", "environment": "development", "ownership": "internal"},
                "virtual_machine", vm["id"], account_a)
            inventory.sync_database_resource("database_service", vm_service["id"], view, resolver)
            self.assertEqual(inventory._database_relations("database_service", vm_service["id"], account_a)[0]["relation_type"],
                             "servers-manager.virtual_machine.hosts_database_service")
            service_before_move = inventory._database_ref("database_service", database_service["id"], account_a)
            service_form = {key: database_service[key] for key in ("name", "description", "engine", "engine_version",
                "status", "environment", "ownership", "endpoint", "port", "protocol")}
            service_form.update(engine="postgresql", engine_version="17", endpoint="db-v2.internal.test", port=5433)
            inventory.update_database_service(database_service["id"], service_form, "container", container["id"], account_a)
            inventory.sync_database_resource("database_service", database_service["id"], view, resolver)
            service_after_move = inventory._database_ref("database_service", database_service["id"], account_a)
            self.assertEqual(service_after_move["registry_resource_id"], service_before_move["registry_resource_id"])
            self.assertEqual(inventory._database_relations("database_service", database_service["id"], account_a)[0]["relation_type"],
                             "servers-manager.container.hosts_database_service")
            external_service = inventory.create_database_service({"name": "External shared service", "engine": "postgresql",
                "status": "active", "environment": "development", "ownership": "external"}, None, None,
                f"{account_a}\n{account_b}")
            inventory.sync_database_resource("database_service", external_service["id"], view, resolver)
            self.assertFalse(inventory._database_relations("database_service", external_service["id"], account_a))
            external_database = inventory.create_database({"name": "Account A only", "database_name": "account_a_db",
                "status": "active", "environment": "development"}, external_service["id"], account_a)
            inventory.sync_database_resource("database", external_database["id"], view, resolver)
            self.assertIsNotNone(inventory._database_ref("database", external_database["id"], account_a))
            self.assertIsNone(inventory._database_ref("database", external_database["id"], account_b))
            external_service_b_ref = inventory._database_ref("database_service", external_service["id"], account_b)
            inventory.archive_database(external_database["id"])
            inventory.sync_database_resource("database", external_database["id"], view, resolver)
            self.assertIsNone(inventory._database_ref("database", external_database["id"], account_a))
            self.assertEqual(inventory._database_ref("database_service", external_service["id"], account_b),
                             external_service_b_ref)
            database = inventory.create_database({"name": "Synthetic inventory DB", "database_name": "private_schema",
                "status": "active", "environment": "development", "description": "private"},
                database_service["id"], account_a, [site_two["id"]])
            web_server = inventory.create(form("Synthetic web host"), account_a)
            inventory.sync_server(web_server["id"], view, resolver)
            web_hosting = inventory.create_hosting({"name": "Remote web hosting", "hosting_type": "managed",
                "status": "active", "environment": "development"}, "server", web_server["id"], account_a)
            inventory.sync_logical("hosting", web_hosting["id"], view, resolver)
            remote_site = inventory.create_site({"name": "Remote web site", "status": "active",
                "environment": "development"}, web_hosting["id"], account_a)
            inventory.sync_logical("site", remote_site["id"], view, resolver)
            database = inventory.update_database(database["id"], {"name": "Synthetic inventory DB",
                "database_name": "private_schema", "status": "active", "environment": "development",
                "description": "private"}, database_service["id"], account_a, [site_two["id"], remote_site["id"]])
            database_sync = FailRelationOnce("servers-manager.site.uses_database")
            with self.assertRaises(RegistryRelationFailure) as failure:
                inventory.sync_database_resource("database", database["id"], database_sync, resolver)
            self.assertEqual(failure.exception.registry_error_class, "ResourceRegistryDenied")
            self.assertEqual(failure.exception.registry_error_code, "resource_relation_not_authorized")
            self.assertIsNotNone(inventory._database_ref("database", database["id"], account_a))
            self.assertEqual(inventory.get_database(database["id"])["registry_sync"], "pending")
            inventory.sync_database_resource("database", database["id"], view, resolver)
            published_db = view.register(account_a, actual_service_id, "database", database["id"], {
                "name": "Synthetic inventory DB", "environment": "development", "administrative_status": "active"})
            self.assertEqual(set(published_db.metadata), {"name", "environment", "administrative_status"})
            self.assertNotIn("private_schema", repr(published_db.metadata))
            self.assertEqual({row["relation_type"] for row in inventory._database_relations("database", database["id"], account_a)},
                {"servers-manager.database_service.contains_database", "servers-manager.site.uses_database"})
            self.assertEqual(len(inventory._database_relations("database", database["id"], account_a)), 3)
            database_two = inventory.create_database({"name": "Second synthetic DB", "database_name": "second_schema",
                "status": "active", "environment": "development"}, database_service["id"], account_a,
                [site_two["id"], remote_site["id"]])
            inventory.sync_database_resource("database", database_two["id"], view, resolver)
            self.assertEqual({row["source_local_id"] for row in inventory._database_relations(
                "database", database_two["id"], account_a) if row["source_kind"] == "site"},
                {site_two["id"], remote_site["id"]})
            self.assertEqual({row["source_local_id"] for row in inventory._database_relations(
                "database", database["id"], account_a) if row["source_kind"] == "site"}, {site_two["id"], remote_site["id"]})
            hosting_b = inventory.create_hosting({"name": "Tenant B hosting", "hosting_type": "shared",
                "status": "active", "environment": "development"}, "server", host["id"], account_b)
            inventory.sync_logical("hosting", hosting_b["id"], view, resolver)
            active_site_b = inventory.create_site({"name": "Active tenant B site", "status": "active",
                "environment": "development"}, hosting_b["id"], account_b)
            inventory.sync_logical("site", active_site_b["id"], view, resolver)
            with self.assertRaises(ResourceRegistryDenied):
                view.relate(inventory._logical_ref("site", active_site_b["id"], account_b)["resource_id"],
                            "servers-manager.site.uses_database", published_db.id)
            changed_db = inventory.update_database(database["id"], {"name": "Synthetic inventory DB v2",
                "database_name": "private_schema_renamed", "status": "active", "environment": "staging",
                "description": "private"}, database_service["id"], account_a, [])
            self.assertEqual(changed_db["id"], database["id"])
            inventory.sync_database_resource("database", database["id"], view, resolver)
            updated_db = view.register(account_a, actual_service_id, "database", database["id"], {
                "name": "Synthetic inventory DB v2", "environment": "staging", "administrative_status": "active"})
            self.assertEqual(updated_db.id, published_db.id)
            self.assertEqual(updated_db.metadata["name"], "Synthetic inventory DB v2")
            self.assertEqual({row["relation_type"] for row in inventory._database_relations("database", database["id"], account_a)},
                             {"servers-manager.database_service.contains_database"})
            inventory.archive_database(database["id"])
            inventory.sync_database_resource("database", database["id"], view, resolver)
            self.assertFalse(inventory._database_relations("database", database["id"], account_a))
            self.assertEqual(inventory._database_ref("database", database["id"], account_a), None)
            self.assertIsNotNone(inventory._database_ref("database_service", database_service["id"], account_a))
            self.assertIsNotNone(inventory._database_ref("database", database_two["id"], account_a))
            inventory.archive_database(database_two["id"])
            inventory.sync_database_resource("database", database_two["id"], view, resolver)
            self.assertIsNone(inventory._database_ref("database", database_two["id"], account_a))
            inventory.archive_database_service(database_service["id"])
            inventory.sync_database_resource("database_service", database_service["id"], view, resolver)
            self.assertIsNone(inventory._database_ref("database_service", database_service["id"], account_a))
            inventory.archive_database_service(vm_service["id"])
            inventory.sync_database_resource("database_service", vm_service["id"], view, resolver)
            inventory.archive_database_service(server_service["id"])
            inventory.sync_database_resource("database_service", server_service["id"], view, resolver)
            inventory.archive_site(site["id"])
            inventory.sync_logical("site", site["id"], view, resolver)
            self.assertIsNone(inventory._logical_relation("site", site["id"], account_a))
            self.assertIsNotNone(inventory._logical_ref("site", site_two["id"], account_a))
            inventory.archive_site(site_two["id"])
            inventory.sync_logical("site", site_two["id"], view, resolver)
            self.assertIsNotNone(inventory._logical_ref("hosting", hosting["id"], account_a))
            self.assertIn("resource.relation_revoked", {row["event"] for row in registry.audit_rows()})
            self.assertIn("resource.updated", {row["event"] for row in registry.audit_rows()})
            container_hosting = inventory.create_hosting({"name": "Container Hosting", "hosting_type": "app",
                                                           "status": "active", "environment": "staging"},
                                                          "container", container["id"], account_a)
            inventory.sync_logical("hosting", container_hosting["id"], view, resolver)
            self.assertEqual(inventory._logical_relation("hosting", container_hosting["id"], account_a)["relation_type"],
                             "servers-manager.container.hosts_hosting")
            inventory.archive_hosting(container_hosting["id"])
            inventory.sync_logical("hosting", container_hosting["id"], view, resolver)
            restarted.archive_instance(container["id"])
            restarted.sync_instance(container["id"], view, resolver)
            self.assertIsNone(restarted._relation_checkpoint(container["id"], account_a))
            self.assertEqual(restarted.get_instance(container["id"])["registry_sync"], "synced")
            host_b = inventory.create(form("account-b-host"), account_b)
            inventory.retry_pending(view, resolver)
            with self.assertRaises(ResourceRegistryDenied):
                view.relate(inventory._ref(host_b["id"], account_b)["resource_id"],
                            "servers-manager.server.hosts_hosting", hosting_ref["resource_id"])
            with self.assertRaises(ResourceRegistryDenied):
                view.relate(vm_ref["resource_id"], "servers-manager.virtual_machine.hosted_on_server",
                            inventory._ref(host_b["id"], account_b)["resource_id"])
            inventory.archive_hosting(hosting["id"])
            inventory.sync_logical("hosting", hosting["id"], view, resolver)
            restarted.update_instance(vm["id"], {"name": "vm-one", "status": "active", "environment": "production",
                                                  "operating_system": "Linux", "virtualization_technology": "KVM"},
                                     "server", host["id"], "")
            restarted.sync_instance(vm["id"], view, resolver)
            self.assertIsNone(restarted._instance_ref(vm["id"], account_a))
            self.assertIsNotNone(restarted._ref(host["id"], account_a))
            with self.assertRaises(ResourceRegistryDenied):
                view.register(account_b, actual_service_id, "server", "server_stable_id",
                              {"name": "edge", "server_type": "physical", "environment": "production"})
            with self.assertRaises(ResourceRegistryDenied):
                view.register(account_a, "servers-manager.inventory", "server", "wrong_service_key",
                              {"name": "edge", "server_type": "physical", "environment": "production"})
            identity_state["value"] = Identity("synthetic-client", account_a, "client", True)
            self.assertIsNone(resolver(account_a))
            self.assertGreaterEqual(len(registry.audit_rows()), 4)
            del view, resolver, account_context, account_context_b, registry, admin

    def test_external_consumer_discovers_only_account_scoped_authorized_resources(self):
        """Exercise Registry v1 as a limited client plugin, not as its provider."""
        provider_raw = json.loads((Path(__file__).parents[1] / "servers_manager" / "manifest.json").read_text(encoding="utf-8"))
        provider_manifest = manifest_from_mapping(provider_raw)
        consumer_manifest = manifest_from_mapping({
            "name": "synthetic-consumer", "version": "1.0.0",
            "entrypoint": "synthetic_consumer:create_plugin", "api_min": "1.1.0", "api_max": "1.1.0",
            "permissions": ["synthetic-consumer:read"], "services": [], "navigation": [],
            "resource_registry": {"version": 1, "types": [], "relations": []}})
        with tempfile.TemporaryDirectory() as tmp:
            admin_db = Path(tmp) / "admin.sqlite3"
            admin_db.touch()
            admin = AdministrationStore(admin_db)
            admin.initialize_schema()
            account_a = admin.mutate("fixture-admin", "account_create", {"name": "Synthetic A"})
            account_b = admin.mutate("fixture-admin", "account_create", {"name": "Synthetic B"})
            catalog = "sc_servers_manager"
            db = admin._connect()
            try:
                db.execute("INSERT INTO core_service_catalog VALUES(?,?,?,?,?,'active',?,?,?,?)",
                    (catalog, "servers-manager.inventory", "Servers Manager", "inventory", "servers-manager",
                     "test fixture", "fixture-admin", "now", "now"))
                db.commit()
            finally:
                db.close()
            association_a = admin.associate_catalog_service("fixture-admin", account_a, catalog)
            association_b = admin.associate_catalog_service("fixture-admin", account_b, catalog)
            admin.update_account_service("fixture-admin", association_a, {"status": "active"})
            admin.update_account_service("fixture-admin", association_b, {"status": "active"})

            identity_state = {"value": Identity("consumer-user", account_a, "client", True)}
            identity = type("IdentityService", (), {
                "current_identity": lambda self: identity_state["value"]})()
            client_state = {"value": ClientContext(account_a, account_a, False)}
            authorization_state = {"allowed": False, "permissions": set()}
            class Authorization:
                def authorize(self, request):
                    ok = (authorization_state["allowed"] and request.permission == "synthetic-consumer:read"
                          and request.permission in authorization_state["permissions"]
                          and request.client is not None
                          and request.client.access_account_id == identity_state["value"].account_id)
                    return AuthorizationDecision(ok, "synthetic_account_permission")
            authorization = Authorization()
            active = {"servers-manager": True, "synthetic-consumer": True}
            registry = SQLiteResourceRegistry(Path(tmp) / "registry.sqlite3",
                service_is_active=admin.resource_service_is_active,
                services_for_account=admin.resource_services_for_account)
            registry.initialize_schema()
            registry.synchronize_lifecycle(active)
            provider_identity_state = {"value": Identity("fixture-admin", None, "superadmin", True)}
            provider_identity = type("ProviderIdentity", (), {
                "current_identity": lambda self: provider_identity_state["value"]})()
            provider = registry.for_plugin("servers-manager", provider_manifest,
                readable_types=(), readable_relations=(), identity=provider_identity, client_context=lambda: None,
                authorization=type("Allow", (), {"authorize": lambda *args: AuthorizationDecision(True)})(),
                account_context_resolver=SuperadminAccountContextResolver(
                    provider_identity,
                    type("Allow", (), {"authorize": lambda *args: AuthorizationDecision(True)})(),
                    admin.account_is_active), active_plugin=lambda plugin: active.get(plugin) is True)
            store = InventoryStore(str(Path(tmp) / "inventory.sqlite3"))
            shared = store.create(form("Shared host"), f"{account_a}\n{account_b}")
            private_a = store.create_hosting({"name":"Hosting A", "hosting_type":"shared", "status":"active", "environment":"development"},
                                             "server", shared["id"], account_a)
            private_b = store.create_hosting({"name":"Hosting B", "hosting_type":"shared", "status":"active", "environment":"development"},
                                             "server", shared["id"], account_b)
            account_context = lambda account: ClientContext(account, account, False)
            resolver = SuperadminAccountContextResolver(provider_identity,
                type("Allow", (), {"authorize": lambda *args: AuthorizationDecision(True)})(), admin.account_is_active)
            store.retry_pending(provider, resolver)
            store.sync_logical("hosting", private_a["id"], provider, resolver)
            store.sync_logical("hosting", private_b["id"], provider, resolver)
            identity_a = store.hosting_registry_identity(private_a["id"], account_a)
            identity_b = store.hosting_registry_identity(private_b["id"], account_b)
            self.assertIsNotNone(identity_a)
            self.assertIsNotNone(identity_b)
            self.assertEqual(identity_a["relation_type"], "servers-manager.server.hosts_hosting")
            self.assertNotEqual(identity_a["host_resource_id"], identity_b["host_resource_id"])
            self.assertNotEqual(identity_a["hosting_resource_id"], identity_b["hosting_resource_id"])
            self.assertIsNone(store.hosting_registry_identity(private_a["id"], account_b))
            self.assertIsNone(store.hosting_registry_identity(private_b["id"], account_a))
            self.assertEqual(store.server_registry_identity(shared["id"], account_a),
                             store._ref(shared["id"], account_a)["resource_id"])
            self.assertIsNone(store.server_registry_identity(shared["id"], "unassociated-account"))

            consumer = registry.for_plugin("synthetic-consumer", consumer_manifest,
                readable_types=("server", "hosting"),
                readable_relations=("servers-manager.server.hosts_hosting",), identity=identity,
                client_context=lambda: client_state["value"], authorization=authorization,
                active_plugin=lambda plugin: active.get(plugin) is True)
            self.assertEqual(consumer.discover("server", permission="synthetic-consumer:read"), ())
            with self.assertRaises(ResourceRegistryDenied):
                consumer.discover("server", permission="not-declared:read")
            authorization_state["permissions"].add("synthetic-consumer:read")
            authorization_state["allowed"] = True
            servers = consumer.discover("server", permission="synthetic-consumer:read")
            self.assertEqual(len(servers), 1)
            self.assertEqual(servers[0].metadata["name"], "Shared host")
            hostings = consumer.related(servers[0].id, "servers-manager.server.hosts_hosting",
                                       permission="synthetic-consumer:read")
            self.assertEqual({row.metadata["name"] for row in hostings}, {"Hosting A"})
            self.assertIsNone(consumer.get(store._logical_ref("hosting", private_b["id"], account_b)["resource_id"],
                                           permission="synthetic-consumer:read"))
            client_state["value"] = ClientContext(account_b, account_b, False)
            identity_state["value"] = Identity("consumer-user", account_b, "client", True)
            hostings_b = consumer.discover("hosting", permission="synthetic-consumer:read")
            self.assertEqual({row.metadata["name"] for row in hostings_b}, {"Hosting B"})
            self.assertNotIn("198.51.100.20", repr(servers[0].metadata))

            with self.assertRaises(ResourceRegistryDenied):
                consumer.discover("database", permission="synthetic-consumer:read")
            authorization_state["allowed"] = False
            self.assertEqual(consumer.discover("hosting", permission="synthetic-consumer:read"), ())

    def test_reactivation_republishes_resources_in_new_registry_epoch(self):
        raw = json.loads((Path(__file__).parents[1] / "servers_manager" / "manifest.json").read_text(encoding="utf-8"))
        manifest = manifest_from_mapping(raw)
        with tempfile.TemporaryDirectory() as tmp:
            admin_db = Path(tmp) / "administration.sqlite3"
            admin_db.touch()
            admin = AdministrationStore(admin_db)
            admin.initialize_schema()
            account = admin.mutate("test-admin", "account_create", {"name": "Synthetic"})
            catalog_id = "sc_servers_manager"
            db = admin._connect()
            try:
                db.execute("INSERT INTO core_service_catalog VALUES(?,?,?,?,?,'active',?,?,?,?)",
                           (catalog_id, "servers-manager.inventory", "Servers Manager", "inventory",
                            "servers-manager", "synthetic test service", "test-admin", "now", "now"))
                db.commit()
            finally:
                db.close()
            association_id = admin.associate_catalog_service("test-admin", account, catalog_id)
            admin.update_account_service("test-admin", association_id, {"status": "active"})
            identity_service = type("IdentityService", (), {
                "current_identity": lambda _self: Identity("synthetic-admin", None, "superadmin", True)})()
            auth = type("Auth", (), {"authorize": lambda *_a: AuthorizationDecision(True)})()
            resolver = SuperadminAccountContextResolver(identity_service, auth, admin.account_is_active)
            active = {"servers-manager": True}
            registry = SQLiteResourceRegistry(Path(tmp) / "registry.sqlite3",
                service_is_active=admin.resource_service_is_active,
                services_for_account=admin.resource_services_for_account)
            registry.initialize_schema()
            registry.synchronize_lifecycle(active)
            view = registry.for_plugin("servers-manager", manifest, readable_types=(), readable_relations=(),
                identity=identity_service, client_context=lambda: None, authorization=auth, account_context_resolver=resolver,
                active_plugin=lambda plugin: active.get(plugin) is True)
            store = InventoryStore(str(Path(tmp) / "inventory.sqlite3"))
            server = store.create(form(), account)
            store.retry_pending(view, resolver)
            first = store._ref(server["id"], account)["resource_id"]
            before = view.inspect_status(first, context=resolver(account))
            self.assertEqual(before.effective_status, "available")
            registry.synchronize_lifecycle({"servers-manager": False})
            registry.synchronize_lifecycle({"servers-manager": True})
            active["servers-manager"] = True
            old_epoch = view.inspect_status(first, context=resolver(account))
            self.assertEqual(old_epoch.effective_status, "unavailable")
            self.assertEqual(old_epoch.reason_code, "provider_epoch_mismatch")
            store.reconcile_all()
            store.retry_pending(view, resolver)
            second = store._ref(server["id"], account)["resource_id"]
            self.assertNotEqual(first, second)
            reconciled = view.inspect_status(second, context=resolver(account))
            self.assertEqual(reconciled.effective_status, "available")
            self.assertIsNone(reconciled.reason_code)
            self.assertEqual(store.list_servers()[0]["registry_sync"], "synced")
            del view, resolver, identity_service, store, account, association_id, auth, active, manifest, registry, admin

    def _app(self, tmpdir, customer_storage_port=None):
        state = {"identity": Identity("synthetic-admin", None, "superadmin", True)}
        registry = FakeRegistry()
        audit_events = []
        class AccountDirectory:
            def list_active(self):
                return ({"id": "acct_a", "name": "Synthetic A"}, {"id": "acct_b", "name": "Synthetic B"})
        class AccountContext:
            def __call__(self, account_id):
                return ClientContext(account_id, account_id) if account_id in {"acct_a", "acct_b"} else None
        account_context = AccountContext()
        class Host:
            identity = authorization = audit = None
            client_context = None
            hosting_context = None
            plugin_ports = {"core.account_context": account_context,
                            "core.account_directory": AccountDirectory()}
            if customer_storage_port is not None:
                plugin_ports["core.customer_storage"] = customer_storage_port
            def current_identity(self):
                return state["identity"]
            def authorize(self, request):
                return AuthorizationDecision(True)
            def emit(self, *_args, **_kwargs):
                audit_events.append(_args)
        host = Host()
        host.identity = host.authorization = host.audit = host
        class RegistryHub:
            def for_plugin(self, *_args, **_kwargs):
                return registry
            def synchronize_lifecycle(self, _states):
                return None
        class ConfigView:
            def get(self, key, default=None):
                return str(Path(tmpdir) / "inventory.sqlite3") if key.endswith("database_path") else default
        class ConfigProvider:
            def for_plugin(self, *_args):
                return ConfigView()
        host.resource_registry = RegistryHub()
        host.plugin_configuration = ConfigProvider()
        raw = json.loads((Path(__file__).parents[1] / "servers_manager" / "manifest.json").read_text(encoding="utf-8"))
        manifest = manifest_from_mapping(raw)
        port_keys = ("core.account_context", "core.account_directory")
        if customer_storage_port is not None:
            port_keys += ("core.customer_storage",)
        source = PluginSource(manifest, create_plugin, port_keys=port_keys)
        app = create_core_app(secret_key="synthetic-session-key-for-tests-only",
                              services=host, sources=(source,), enabled_plugins=(manifest.name,),
                              trusted_plugins=(manifest.name,), config=CoreConfig(),
                              template_folder=str(Path(__import__("core").__file__).resolve().parents[1] / "templates"))
        app.testing = True
        app.extensions["test_registry"] = registry
        app.extensions["test_audit_events"] = audit_events
        return app, state, registry

    def test_pages_render_inside_official_dashboard_shell_once(self):
        from core.dashboard_shell import install_modular_dashboard_shell

        with tempfile.TemporaryDirectory() as tmp:
            app, _, _ = self._app(tmp)
            app.extensions["47flare.dashboard.read_model"] = SimpleNamespace(read=lambda identity: SimpleNamespace(
                tools=(), client_links=(), client_context=None, ticket_access=False,
                ticket_manage=False, unread=0, context_count=0,
                admin=identity.role == "superadmin"))
            install_modular_dashboard_shell(app)

            client = app.test_client()
            import re
            new_page = client.get("/servers-manager/new")
            token = re.search(r'name="csrf_token" value="([^"]+)"',
                              new_page.get_data(as_text=True)).group(1)
            synthetic = form(name="Synthetic shell target")
            synthetic.update(csrf_token=token, account_ids=["acct_a"])
            self.assertEqual(client.post("/servers-manager", data=synthetic).status_code, 303)
            page_paths = (
                "/servers-manager", "/servers-manager/instances",
                "/servers-manager/hostings", "/servers-manager/sites",
                "/servers-manager/directories", "/servers-manager/database-services",
                "/servers-manager/databases",
            )
            for path in page_paths:
                with self.subTest(path=path):
                    response = client.get(path)
                    body = response.get_data(as_text=True)
                    self.assertEqual(response.status_code, 200)
                    self.assertIn('class="shell"', body)
                    if path == "/servers-manager":
                        self.assertIn("Synthetic shell target", body)
                    self.assertEqual(body.count('class="dock"'), 1)
                    self.assertEqual(body.count('class="command-search"'), 1)
                    # One menu entry and one search result, both supplied by
                    # the host's authorized PluginContext navigation registry.
                    self.assertEqual(body.count('href="/servers-manager"'),
                                     2 if path == "/servers-manager" else 3)
                    self.assertIn('/dashboard/preferences.js', body)

            for path, expected_status in (("/servers-manager/missing-resource", 404),
                                          ("/servers-manager?type=invalid", 400)):
                response = client.get(path)
                body = response.get_data(as_text=True)
                self.assertEqual(response.status_code, expected_status)
                self.assertIn('class="shell"', body)
                self.assertEqual(body.count('class="dock"'), 1)

    def test_hosting_storage_measurement_uses_registry_ids_and_records_only_complete(self):
        import re
        class CustomerStoragePort:
            def __init__(self):
                self.completeness = "complete"
                self.measured = []
                self.recorded = []
            def measure(self, *, resource_id):
                self.measured.append(resource_id)
                complete = self.completeness == "complete"
                unavailable = self.completeness == "unavailable"
                return {"resource_id": resource_id,
                        "usage_bytes": 0 if complete else None if unavailable else 4096,
                        "measured_at": "2026-11-28T12:00:00+00:00",
                        "completeness": self.completeness,
                        "error_code": None if complete else "measurement_failed" if unavailable else "measurement_incomplete"}
            def record(self, **measurement):
                self.recorded.append(measurement)
                return {"status": "recorded", "state": "measured"}

        with tempfile.TemporaryDirectory() as tmp:
            port = CustomerStoragePort()
            app, state, _ = self._app(tmp, port)
            client = app.test_client()
            page = client.get("/servers-manager/new")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', page.get_data(as_text=True)).group(1)
            server_form = form(name="Synthetic storage host")
            server_form.update(csrf_token=token, account_ids=["acct_a", "acct_b"])
            self.assertEqual(client.post("/servers-manager", data=server_form).status_code, 303)
            server_id = InventoryStore(str(Path(tmp) / "inventory.sqlite3")).list_servers()[0]["id"]

            page = client.get("/servers-manager/hostings/new")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', page.get_data(as_text=True)).group(1)
            hosting_data = {"csrf_token": token, "name": "Synthetic hosting meter",
                "hosting_type": "shared", "status": "active", "environment": "development",
                "host_ref": f"server:{server_id}", "account_ids": ["acct_a", "acct_b"],
                "description": "synthetic storage fixture"}
            response = client.post("/servers-manager/hostings", data=hosting_data)
            self.assertEqual(response.status_code, 303)
            hosting_id = response.headers["Location"].rstrip("/").split("/")[-1]
            detail = client.get(f"/servers-manager/hostings/{hosting_id}")
            self.assertEqual(detail.status_code, 200)
            self.assertIn("Medição de armazenamento", detail.get_data(as_text=True))
            token = re.search(r'name="csrf_token" value="([^\"]+)"', detail.get_data(as_text=True)).group(1)
            measure_url = f"/servers-manager/hostings/{hosting_id}/measure"
            self.assertEqual(client.post(measure_url, data={}).status_code, 400)
            self.assertEqual(port.measured, [])
            response = client.post(measure_url, data={"csrf_token": token})
            self.assertEqual(response.status_code, 303)
            self.assertIn("storage=measured", response.headers["Location"])
            self.assertEqual(len(port.measured), 2)
            self.assertEqual(len(port.recorded), 2)
            self.assertEqual({entry["resource_id"] for entry in port.recorded}, set(port.measured))
            self.assertNotIn(server_id, port.measured)
            self.assertTrue(all(entry["state"] == "measured" and entry["usage_bytes"] == 0
                                and entry["assigned_bytes"] is None for entry in port.recorded))

            port.completeness = "partial"
            before = list(port.recorded)
            response = client.post(measure_url, data={"csrf_token": token})
            self.assertIn("storage=incomplete", response.headers["Location"])
            self.assertEqual(port.recorded, before)
            self.assertEqual(len(port.measured), 4)

            port.completeness = "unavailable"
            response = client.post(measure_url, data={"csrf_token": token})
            self.assertIn("storage=incomplete", response.headers["Location"])
            self.assertEqual(port.recorded, before)
            self.assertEqual(len(port.measured), 6)

            state["identity"] = Identity("synthetic-client", "acct_a", "client", True)
            self.assertEqual(client.get(f"/servers-manager/hostings/{hosting_id}").status_code, 403)
            self.assertEqual(client.post(measure_url, data={"csrf_token": token}).status_code, 403)
            self.assertEqual(len(port.measured), 6)

    def test_route_requires_superadmin_even_if_policy_would_be_granted(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, state, _ = self._app(tmp)
            client = app.test_client()
            self.assertEqual(client.get("/servers-manager").status_code, 200)
            state["identity"] = Identity("synthetic-client", "acct_a", "client", True)
            self.assertEqual(client.get("/servers-manager").status_code, 403)
            self.assertEqual(client.get("/servers-manager/new").status_code, 403)
            self.assertEqual(client.get("/servers-manager/instances").status_code, 403)
            self.assertEqual(client.get("/servers-manager/instances/new/container").status_code, 403)
            self.assertEqual(client.get("/servers-manager/hostings").status_code, 403)
            self.assertEqual(client.get("/servers-manager/sites").status_code, 403)
            self.assertEqual(client.get("/servers-manager/directories").status_code, 403)
            self.assertEqual(client.get("/servers-manager/directories/new").status_code, 403)
            self.assertEqual(client.get("/servers-manager/database-services").status_code, 403)
            self.assertEqual(client.get("/servers-manager/databases").status_code, 403)
            state["identity"] = Identity("synthetic-admin", None, "superadmin", True)
            import re
            token = re.search(r'name="csrf_token" value="([^"]+)"',
                              client.get("/servers-manager/databases/new").get_data(as_text=True)).group(1)
            state["identity"] = Identity("synthetic-client", "acct_a", "client", True)
            self.assertEqual(client.post("/servers-manager/databases", data={"csrf_token": token}).status_code, 403)

    def test_admin_can_read_synced_server_registry_id_for_hosting_account_only(self):
        import re
        with tempfile.TemporaryDirectory() as tmp:
            app, state, registry = self._app(tmp)
            client = app.test_client()
            page = client.get("/servers-manager/new")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', page.get_data(as_text=True)).group(1)
            server_form = form(name="Synthetic Registry host")
            server_form.update(csrf_token=token, account_ids=["acct_a"])
            self.assertEqual(client.post("/servers-manager", data=server_form).status_code, 303)
            store = InventoryStore(str(Path(tmp) / "inventory.sqlite3"))
            server_id = store.list_servers()[0]["id"]

            page = client.get("/servers-manager/hostings/new")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', page.get_data(as_text=True)).group(1)
            hosting_form = {"csrf_token": token, "name": "Synthetic Registry hosting",
                "hosting_type": "shared", "status": "active", "environment": "development",
                "host_ref": f"server:{server_id}", "account_ids": ["acct_a"], "description": "synthetic"}
            response = client.post("/servers-manager/hostings", data=hosting_form)
            self.assertEqual(response.status_code, 303)
            hosting_id = response.headers["Location"].rstrip("/").split("/")[-1]

            response = client.get(f"/servers-manager/hostings/{hosting_id}/registry-server-id?account_id=acct_a")
            self.assertEqual(response.status_code, 200)
            payload = response.get_json()
            self.assertEqual(payload["account_id"], "acct_a")
            self.assertEqual(payload["relation_type"], "servers-manager.server.hosts_hosting")
            self.assertTrue(payload["server_registry_id"].startswith("res_"))
            self.assertNotEqual(payload["server_registry_id"], server_id)
            self.assertTrue(payload["hosting_registry_id"].startswith("res_"))
            self.assertTrue(any(call[0] == "relate"
                                and call[1] == payload["server_registry_id"]
                                and call[3] == payload["hosting_registry_id"]
                                for call in registry.calls))
            self.assertEqual(client.get(
                f"/servers-manager/hostings/{hosting_id}/registry-server-id?account_id=acct_b").status_code, 404)

            state["identity"] = Identity("synthetic-client-b", "acct_b", "client", True)
            self.assertEqual(client.get(
                f"/servers-manager/hostings/{hosting_id}/registry-server-id?account_id=acct_a").status_code, 403)

    def test_database_pages_support_admin_create_edit_and_core_csrf(self):
        import re
        with tempfile.TemporaryDirectory() as tmp:
            app, _, registry = self._app(tmp)
            app.config["PROPAGATE_EXCEPTIONS"] = False
            client = app.test_client()
            response = client.get("/servers-manager")
            self.assertIn("database-services", response.get_data(as_text=True))
            self.assertEqual(client.post("/servers-manager/database-services", data={}).status_code, 400)
            response = client.get("/servers-manager/database-services/new")
            self.assertEqual(response.status_code, 200)
            self.assertIn("Cada conta selecionada tem de estar associada ao anfitrião escolhido", response.get_data(as_text=True))
            token = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)).group(1)
            service_data = {"csrf_token": token, "name": "QA DB service", "engine": "mariadb",
                "engine_version": "11", "status": "active", "environment": "development",
                "ownership": "internal", "host_ref": "", "endpoint": "private.test", "port": "3306",
                "protocol": "mysql", "account_ids": ["acct_a"], "description": "test-only"}
            response = client.post("/servers-manager/database-services", data=service_data)
            self.assertEqual(response.status_code, 303)
            service_url = response.headers["Location"]
            service_id = service_url.rstrip("/").split("/")[-1]
            listing = client.get("/servers-manager/database-services")
            self.assertEqual(listing.status_code, 200)
            self.assertIn("QA DB service", listing.get_data(as_text=True))
            self.assertIn("Synthetic A (acct_a)", listing.get_data(as_text=True))
            service_detail = client.get(service_url).get_data(as_text=True)
            self.assertIn("QA DB service", service_detail)
            self.assertIn("Synthetic A (acct_a)", service_detail)
            response = client.get("/servers-manager/databases/new")
            self.assertIn("Cada conta selecionada tem de estar associada ao serviço principal e aos sites escolhidos.",
                          response.get_data(as_text=True))
            token = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)).group(1)
            database_data = {"csrf_token": token, "name": "QA database", "database_name": "private_test_schema",
                "database_service_id": service_id, "status": "active", "environment": "development",
                "account_ids": ["acct_a"], "description": "test-only"}
            response = client.post("/servers-manager/databases", data=database_data)
            self.assertEqual(response.status_code, 303)
            db_url = response.headers["Location"]
            db_id = db_url.rstrip("/").split("/")[-1]
            listing = client.get("/servers-manager/databases")
            self.assertEqual(listing.status_code, 200)
            self.assertIn("QA database", listing.get_data(as_text=True))
            self.assertIn("Synthetic A (acct_a)", listing.get_data(as_text=True))
            detail = client.get(db_url).get_data(as_text=True)
            self.assertIn("private_test_schema", detail)
            self.assertIn("Synthetic A (acct_a)", detail)
            self.assertTrue(any(call[0] == "register" and call[3] == "database_service" for call in registry.calls))
            self.assertTrue(any(call[0] == "register" and call[3] == "database" for call in registry.calls))
            response = client.get(db_url + "/edit")
            token = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)).group(1)
            database_data.update(csrf_token=token, name="QA database updated", database_name="private_test_schema_v2")
            response = client.post(f"/servers-manager/databases/{db_id}", data=database_data)
            self.assertEqual(response.status_code, 303)
            self.assertIn("QA database updated", client.get(response.headers["Location"]).get_data(as_text=True))
            self.assertEqual(client.post(f"/servers-manager/databases/{db_id}/archive", data={}).status_code, 400)

    def test_writes_require_core_csrf_and_validated_server_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, _, registry = self._app(tmp)
            client = app.test_client()
            self.assertEqual(client.post("/servers-manager", data=form()).status_code, 400)
            response = client.get("/servers-manager/new")
            import re
            token = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)).group(1)
            data = form()
            data.update(csrf_token=token, account_ids="")
            response = client.post("/servers-manager", data=data, follow_redirects=True)
            self.assertEqual(response.status_code, 200)
            self.assertIn("edge-01", response.get_data(as_text=True))
            self.assertEqual(len(registry.calls), 0)

    def test_server_form_is_compact_bilingual_and_uses_neutral_legacy_defaults(self):
        import re
        with tempfile.TemporaryDirectory() as tmp:
            app, _, _ = self._app(tmp)
            client = app.test_client()
            response = client.get("/servers-manager/new")
            body = response.get_data(as_text=True)
            self.assertEqual(response.status_code, 200)
            for label in ("Identificação", "Conectividade", "Autenticação", "Sistema"):
                self.assertIn(label, body)
            english = client.get("/servers-manager/new", headers={"Accept-Language": "en"}).get_data(as_text=True)
            for label in ("Identification", "Connectivity", "Authentication", "System"):
                self.assertIn(label, english)
            self.assertIn('value="22"', body)
            self.assertIn('name="management_protocol"', body)
            self.assertNotIn('name="ownership"', body)
            self.assertIn("não disponibiliza um executor", body)
            token = re.search(r'name="csrf_token" value="([^\"]+)"', body).group(1)
            data = {"csrf_token": token, "name": "Synthetic unclassified", "status": "active",
                    "environment": "development", "hostname": "synthetic.example.test",
                    "ip_address": "2001:db8::10", "management_port": "22",
                    "management_protocol": "ssh", "operating_system": "Linux",
                    "account_ids": []}
            response = client.post("/servers-manager", data=data)
            self.assertEqual(response.status_code, 303)
            server_id = response.headers["Location"].rsplit("/", 1)[-1].split("?", 1)[0]
            stored = InventoryStore(Path(tmp) / "inventory.sqlite3").get(server_id)
            self.assertEqual(stored["server_type"], "unclassified")
            self.assertEqual(stored["ownership"], "unspecified")
            self.assertEqual(stored["management_port"], 22)
            self.assertEqual(stored["ip_address"], "2001:db8::10")

    def test_dashboard_language_preference_controls_server_rendered_plugin_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, _, _ = self._app(tmp)
            client = app.test_client()
            client.set_cookie("servers_manager_lang", "en")
            response = client.get("/servers-manager/new", headers={"Accept-Language": "pt-PT,pt;q=0.9"})
            body = response.get_data(as_text=True)
            self.assertEqual(response.status_code, 200)
            self.assertIn("Connectivity", body)
            self.assertIn("Save port", body)
            self.assertNotIn("<legend>Conectividade</legend>", body)
            self.assertIn("data-rendered-language=\"en\"", body)

            bridge = client.get("/servers-manager/static/language-bridge.js")
            bridge_source = bridge.get_data(as_text=True)
            self.assertEqual(bridge.status_code, 200)
            self.assertIn("localStorage.getItem('47flare_lang')", bridge_source)
            self.assertIn("closest('[data-lang-choice]')", bridge_source)
            self.assertIn("location.replace(url.href)", bridge_source)

            # A valid menu bridge override must work even while a previous
            # preference cookie still carries the other language.
            portuguese = client.get("/servers-manager/new?_sm_lang=pt",
                                    headers={"Accept-Language": "en"})
            self.assertEqual(portuguese.status_code, 200)
            self.assertIn("<legend>Conectividade</legend>", portuguese.get_data(as_text=True))

    def test_server_form_rejects_url_hostnames_and_unimplemented_protocols(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = InventoryStore(Path(tmp) / "inventory.sqlite3")
            with self.assertRaises(InventoryValidationError):
                store.create(form(hostname="https://example.test/admin"), "")
            with self.assertRaises(InventoryValidationError):
                store.create(form(management_protocol="telnet"), "")
            self.assertTrue(_valid_host_label("server.example.test"))
            self.assertTrue(_valid_host_label("2001:db8::10"))
            self.assertFalse(_valid_host_label("user@server.example.test"))

    def test_update_without_legacy_classification_preserves_existing_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = InventoryStore(Path(tmp) / "inventory.sqlite3")
            server = store.create(form(), "acct_a")
            update_data = form(name="Renamed synthetic server")
            for legacy_key in ("server_type", "ownership", "ssh_fingerprint", "management_protocol"):
                update_data.pop(legacy_key)
            updated = store.update(server["id"], update_data, "acct_a")
            self.assertEqual(updated["server_type"], "vps")
            self.assertEqual(updated["ownership"], "internal")
            self.assertEqual(updated["ssh_fingerprint"], "SHA256:synthetic")
            self.assertEqual(updated["management_protocol"], "ssh")

    def test_server_port_catalog_migrates_additively_and_validates_named_ports(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.sqlite3"
            store = InventoryStore(path)
            server = store.create(form(), "acct_a")
            db = sqlite3.connect(path)
            db.execute("DROP TABLE server_port_presets")
            db.execute("UPDATE inventory_schema SET version=5")
            db.commit()
            db.close()

            migrated = InventoryStore(path)
            self.assertEqual(migrated.get(server["id"])["name"], "edge-01")
            self.assertEqual(migrated.list_server_port_presets()[0],
                             {"id": 1, "name": "SSH", "port": 22})
            named = migrated.add_server_port_preset("SSH alternativo", "2222")
            self.assertEqual(named["port"], 2222)
            with self.assertRaises(InventoryValidationError):
                migrated.add_server_port_preset("SSH", "2200")
            with self.assertRaises(InventoryValidationError):
                migrated.add_server_port_preset("Bad port", "70000")
            db = sqlite3.connect(path)
            self.assertEqual(db.execute("SELECT version FROM inventory_schema").fetchone()[0], 5)
            db.close()

    def test_http_saved_port_preset_is_superadmin_csrf_protected_and_applied(self):
        import re
        with tempfile.TemporaryDirectory() as tmp:
            app, state, _ = self._app(tmp)
            client = app.test_client()
            response = client.get("/servers-manager/new")
            body = response.get_data(as_text=True)
            token = re.search(r'name="csrf_token" value="([^\"]+)"', body).group(1)
            self.assertEqual(client.post("/servers-manager/ports", data={"name": "Custom SSH", "port": "2222"}).status_code, 400)
            state["identity"] = Identity("synthetic-client", "acct_a", "client", True)
            self.assertEqual(client.post("/servers-manager/ports", data={"csrf_token": token,
                "name": "Denied SSH", "port": "2200"}).status_code, 403)
            state["identity"] = Identity("synthetic-admin", None, "superadmin", True)
            saved = client.post("/servers-manager/ports", data={"csrf_token": token,
                "name": "Custom SSH", "port": "2222"})
            self.assertEqual(saved.status_code, 303)
            audit_events = app.extensions["test_audit_events"]
            self.assertTrue(any(event[0] == "servers-manager.configuration.changed" for event in audit_events))
            self.assertNotIn("Custom SSH", repr(audit_events))
            self.assertNotIn("2222", repr(audit_events))
            store = InventoryStore(Path(tmp) / "inventory.sqlite3")
            preset = next(row for row in store.list_server_port_presets() if row["name"] == "Custom SSH")
            response = client.get("/servers-manager/new")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            data = {"csrf_token": token, "name": "Synthetic custom port host", "status": "active",
                    "environment": "development", "hostname": "synthetic.example.test",
                    "management_protocol": "ssh", "management_port": "22",
                    "port_preset": str(preset["id"]), "account_ids": []}
            self.assertEqual(client.post("/servers-manager", data=data).status_code, 303)
            server = next(row for row in store.list_servers() if row["name"] == "Synthetic custom port host")
            self.assertEqual(server["management_port"], 2222)

    def test_overview_filters_and_safe_bilingual_errors(self):
        import re
        with tempfile.TemporaryDirectory() as tmp:
            app, _, _ = self._app(tmp)
            client = app.test_client()
            response = client.get("/servers-manager/new")
            token = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)).group(1)
            data = form()
            data.update(csrf_token=token, account_ids=["acct_a"], name="QA edge inventory")
            response = client.post("/servers-manager", data=data)
            self.assertEqual(response.status_code, 303)

            overview = client.get("/servers-manager?q=QA+edge&status=active&environment=production&account_id=acct_a")
            body = overview.get_data(as_text=True)
            self.assertEqual(overview.status_code, 200)
            self.assertIn("QA edge inventory", body)
            self.assertIn("Servidores", body)
            self.assertIn("Sincronizações pendentes", body)
            self.assertNotIn("QA edge inventory", client.get("/servers-manager?q=missing").get_data(as_text=True))
            self.assertNotIn("QA edge inventory", client.get("/servers-manager?account_id=acct_b").get_data(as_text=True))

            missing_pt = client.get("/servers-manager/missing-resource")
            self.assertEqual(missing_pt.status_code, 404)
            self.assertIn("não existe", missing_pt.get_data(as_text=True))
            missing_en = client.get("/servers-manager/missing-resource", headers={"Accept-Language":"en"})
            self.assertEqual(missing_en.status_code, 404)
            self.assertIn("requested resource does not exist", missing_en.get_data(as_text=True))
            invalid = client.post("/servers-manager", data={"name":""}, headers={"Accept-Language":"en"})
            self.assertEqual(invalid.status_code, 400)
            self.assertIn("association is invalid", invalid.get_data(as_text=True))

    def test_type_filter_uses_model_values_and_preserves_combined_filters(self):
        import re
        with tempfile.TemporaryDirectory() as tmp:
            app, _, registry = self._app(tmp)
            client = app.test_client()
            server_ids = {}
            for name, kind in (("QA physical", "physical"), ("QA virtual", "virtual")):
                page = client.get("/servers-manager/new")
                token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
                data = form(name=name, server_type=kind)
                data.update(csrf_token=token, account_ids=["acct_a"])
                response = client.post("/servers-manager", data=data)
                self.assertEqual(response.status_code, 303)
                server_ids[kind] = response.headers["Location"].split("?", 1)[0].rstrip("/").split("/")[-1]

            calls_before_read = list(registry.calls)
            response = client.get("/servers-manager?type=physical&q=QA&status=active&environment=production&account_id=acct_a")
            body = response.get_data(as_text=True)
            self.assertEqual(response.status_code, 200)
            self.assertIn("QA physical", body)
            self.assertNotIn("QA virtual", body)
            self.assertIn('value="physical" selected', body)
            self.assertEqual(registry.calls, calls_before_read)
            self.assertEqual(client.get(f"/servers-manager/{server_ids['physical']}").status_code, 200)
            self.assertEqual(client.get(f"/servers-manager/{server_ids['virtual']}").status_code, 200)

            calls_before_invalid_filter = list(registry.calls)
            invalid_type = client.get("/servers-manager?type=not-a-server-type")
            self.assertEqual(invalid_type.status_code, 400)
            self.assertEqual(registry.calls, calls_before_invalid_filter)

            for kind, name in (("virtual_machine", "QA VM"), ("container", "QA container")):
                page = client.get(f"/servers-manager/instances/new/{kind}")
                token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
                response = client.post(f"/servers-manager/instances/new/{kind}", data={
                    "csrf_token": token, "name": name, "status": "active", "environment": "production",
                    "host_ref": f"server:{server_ids['physical']}", "account_ids": ["acct_a"]})
                self.assertEqual(response.status_code, 303)
            calls_before_instance_read = list(registry.calls)
            instances = client.get("/servers-manager/instances?type=virtual_machine&q=QA&status=active&environment=production&account_id=acct_a")
            instance_body = instances.get_data(as_text=True)
            self.assertEqual(instances.status_code, 200)
            self.assertIn("QA VM", instance_body)
            self.assertNotIn("QA container", instance_body)
            self.assertIn('value="virtual_machine" selected', instance_body)
            self.assertEqual(registry.calls, calls_before_instance_read)

    def test_hosting_customer_navigation_registry_ids_and_combined_filters(self):
        import re
        with tempfile.TemporaryDirectory() as tmp:
            app, _, registry = self._app(tmp)
            client = app.test_client()

            def create_server(name, account):
                page = client.get("/servers-manager/new")
                token = re.search(r'name="csrf_token" value="([^\"]+)"', page.get_data(as_text=True)).group(1)
                response = client.post("/servers-manager", data={**form(name=name), "csrf_token": token,
                                                                    "account_ids": [account]})
                self.assertEqual(response.status_code, 303)
                return response.headers["Location"].split("?", 1)[0].rstrip("/").split("/")[-1]

            def create_hosting(name, account, server_id):
                page = client.get("/servers-manager/hostings/new")
                token = re.search(r'name="csrf_token" value="([^\"]+)"', page.get_data(as_text=True)).group(1)
                response = client.post("/servers-manager/hostings", data={
                    "csrf_token": token, "name": name, "hosting_type": "shared", "status": "active",
                    "environment": "development", "host_ref": f"server:{server_id}",
                    "account_ids": [account], "description": "synthetic customer mapping"})
                self.assertEqual(response.status_code, 303)
                return response.headers["Location"].rstrip("/").split("/")[-1]

            server_a = create_server("Customer A host", "acct_a")
            server_b = create_server("Customer B host", "acct_b")
            hosting_a = create_hosting("Customer A hosting", "acct_a", server_a)
            hosting_b = create_hosting("Customer B hosting", "acct_b", server_b)
            page = client.get(f"/servers-manager/hostings/{hosting_b}")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', page.get_data(as_text=True)).group(1)
            response = client.post(f"/servers-manager/hostings/{hosting_b}/archive", data={"csrf_token": token})
            self.assertEqual(response.status_code, 303)

            filtered = client.get(f"/servers-manager/hostings?host_ref=server:{server_a}"
                                  "&account_id=acct_a&status=active&q=Customer")
            body = filtered.get_data(as_text=True)
            self.assertEqual(filtered.status_code, 200)
            self.assertIn("Customer A hosting", body)
            self.assertNotIn("Customer B hosting", body)
            self.assertIn('name="host_ref"', body)
            self.assertIn(f'value="server:{server_a}" selected', body)
            self.assertEqual(client.get(f"/servers-manager/hostings?host_ref=server:{server_b}"
                                        "&account_id=acct_a&status=active").status_code, 200)
            self.assertNotIn("Customer B hosting", client.get(
                f"/servers-manager/hostings?host_ref=server:{server_b}&account_id=acct_a&status=active"
            ).get_data(as_text=True))
            archived = client.get(f"/servers-manager/hostings?host_ref=server:{server_b}"
                                  "&account_id=acct_b&status=archived&q=Customer")
            self.assertIn("Customer B hosting", archived.get_data(as_text=True))
            self.assertNotIn("Customer A hosting", archived.get_data(as_text=True))
            self.assertEqual(client.get("/servers-manager/hostings?host_ref=unknown:forged").status_code, 400)
            self.assertEqual(client.get("/servers-manager/hostings?account_id=unlisted-account").status_code, 400)
            self.assertEqual(client.get("/servers-manager/hostings?status=deleted").status_code, 400)

            detail = client.get(f"/servers-manager/hostings/{hosting_a}")
            detail_body = detail.get_data(as_text=True)
            self.assertEqual(detail.status_code, 200)
            self.assertIn("ID local (Servers Manager)", detail_body)
            self.assertIn(hosting_a, detail_body)
            self.assertIn("ID Registry conhecido do alojamento · acct_a", detail_body)
            self.assertIn("ID Registry conhecido do anfitrião · acct_a", detail_body)
            self.assertIn("Outbox Registry (estado local)", detail_body)
            self.assertIn(f'href="/servers-manager/{server_a}"', detail_body)
            self.assertIn("/dashboard/admin/core/accounts/acct_a/infrastructure", detail_body)
            self.assertNotIn("/dashboard/admin/core/accounts/acct_b/infrastructure", detail_body)
            server_detail = client.get(f"/servers-manager/{server_a}")
            self.assertIn("/dashboard/admin/core/accounts/acct_a/infrastructure",
                          server_detail.get_data(as_text=True))
            self.assertIn("ID Registry conhecido · acct_a", server_detail.get_data(as_text=True))
            self.assertNotIn("/dashboard/admin/core/accounts/acct_b/infrastructure",
                             server_detail.get_data(as_text=True))
            english = client.get(f"/servers-manager/hostings/{hosting_a}", headers={"Accept-Language": "en"})
            self.assertIn("Local ID (Servers Manager)", english.get_data(as_text=True))
            self.assertIn("Customers / Atlas accounts", english.get_data(as_text=True))
            self.assertTrue(any(call[0] == "relate" for call in registry.calls))

    def test_registry_status_detail_and_targeted_synthetic_reconciliation_are_account_scoped(self):
        import re
        with tempfile.TemporaryDirectory() as tmp:
            app, state, registry = self._app(tmp)
            client = app.test_client()

            def create_server(name, accounts):
                page = client.get("/servers-manager/new")
                token = re.search(r'name="csrf_token" value="([^\"]+)"',
                                  page.get_data(as_text=True)).group(1)
                response = client.post("/servers-manager", data={**form(name=name),
                    "environment": "development", "csrf_token": token, "account_ids": accounts})
                self.assertEqual(response.status_code, 303)
                return response.headers["Location"].split("?", 1)[0].rstrip("/").split("/")[-1]

            def create_hosting(name, server_id, accounts):
                page = client.get("/servers-manager/hostings/new")
                token = re.search(r'name="csrf_token" value="([^\"]+)"',
                                  page.get_data(as_text=True)).group(1)
                response = client.post("/servers-manager/hostings", data={
                    "csrf_token": token, "name": name, "hosting_type": "shared", "status": "active",
                    "environment": "development", "host_ref": f"server:{server_id}",
                    "account_ids": accounts, "description": "synthetic Registry recovery"})
                self.assertEqual(response.status_code, 303)
                return response.headers["Location"].rstrip("/").split("/")[-1]

            server_id = create_server("Atlas Synthetic Test Shared Host", ["acct_a", "acct_b"])
            hosting_id = create_hosting("Atlas Synthetic Test Shared Hosting", server_id,
                                        ["acct_a", "acct_b"])
            old_server_a = registry.items[("acct_a", server_id)]["id"]
            old_server_b = registry.items[("acct_b", server_id)]["id"]
            old_hosting_a = registry.items[("acct_a", hosting_id)]["id"]
            old_hosting_b = registry.items[("acct_b", hosting_id)]["id"]
            mismatch = {"provider_epoch": 1, "current_provider_epoch": 2,
                        "effective_status": "unavailable", "reason_code": "provider_epoch_mismatch"}
            registry.status_overrides[("acct_b", old_server_b)] = dict(mismatch)
            registry.status_overrides[("acct_b", old_hosting_b)] = dict(mismatch)

            server_page = client.get(f"/servers-manager/{server_id}").get_data(as_text=True)
            self.assertIn("Estado efetivo no Resource Registry", server_page)
            self.assertIn("Disponível", server_page)
            self.assertIn("Indisponível", server_page)
            self.assertIn("provider_epoch_mismatch", server_page)
            self.assertIn("1 → 2", server_page)
            self.assertIn(f"registry/reconcile/server/{server_id}/acct_b", server_page)
            self.assertNotIn(f"registry/reconcile/server/{server_id}/acct_a", server_page)

            hosting_page = client.get(f"/servers-manager/hostings/{hosting_id}")
            hosting_body = hosting_page.get_data(as_text=True)
            self.assertEqual(hosting_page.status_code, 200)
            self.assertIn("Outbox Registry (estado local)", hosting_body)
            self.assertIn("provider_epoch_mismatch", hosting_body)
            self.assertIn(f"registry/reconcile/hosting/{hosting_id}/acct_b", hosting_body)
            self.assertNotIn(f"registry/reconcile/hosting/{hosting_id}/acct_a", hosting_body)
            observed_accounts = {call[1] for call in registry.calls if call[0] == "inspect_status"}
            self.assertEqual(observed_accounts, {"acct_a", "acct_b"})

            token = re.search(r'name="csrf_token" value="([^\"]+)"', hosting_body).group(1)
            reconcile_url = f"/servers-manager/registry/reconcile/hosting/{hosting_id}/acct_b"
            registrations_before = len([call for call in registry.calls if call[0] == "register"])
            calls_before_csrf_rejection = list(registry.calls)
            self.assertEqual(client.post(reconcile_url, data={}).status_code, 400)
            self.assertEqual(registry.calls, calls_before_csrf_rejection)
            response = client.post(reconcile_url, data={"csrf_token": token})
            self.assertEqual(response.status_code, 303)
            self.assertIn("registry_reconciled", response.headers["Location"])

            self.assertEqual(registry.items[("acct_a", server_id)]["id"], old_server_a)
            self.assertEqual(registry.items[("acct_a", hosting_id)]["id"], old_hosting_a)
            new_server_b = registry.items[("acct_b", server_id)]["id"]
            new_hosting_b = registry.items[("acct_b", hosting_id)]["id"]
            self.assertNotEqual(new_server_b, old_server_b)
            self.assertNotEqual(new_hosting_b, old_hosting_b)
            self.assertEqual(len(registry.items), 4)
            reconciled_calls = [call for call in registry.calls[registrations_before:]
                                if call[0] == "register"]
            self.assertTrue(reconciled_calls)
            self.assertTrue(all(call[1] == "acct_b" for call in reconciled_calls))
            self.assertNotIn("provider_epoch_mismatch",
                             client.get(f"/servers-manager/hostings/{hosting_id}").get_data(as_text=True))
            self.assertTrue(any(event and str(event[0]).endswith("registry.reconciliation_completed")
                                for event in app.extensions["test_audit_events"]))

            state["identity"] = Identity("synthetic-client", "acct_b", "client", True)
            calls_before_denied_read = list(registry.calls)
            self.assertEqual(client.get(f"/servers-manager/hostings/{hosting_id}").status_code, 403)
            self.assertEqual(client.post(reconcile_url, data={"csrf_token": token}).status_code, 403)
            self.assertEqual(registry.calls, calls_before_denied_read)

    def test_instance_pages_are_integrated_and_mutations_require_csrf(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, _, _ = self._app(tmp)
            client = app.test_client()
            response = client.get("/servers-manager")
            self.assertEqual(response.status_code, 200)
            self.assertIn("containers", response.get_data(as_text=True))
            response = client.get("/servers-manager/instances")
            self.assertEqual(response.status_code, 200)
            self.assertIn("hierarquia", response.get_data(as_text=True).lower())
            response = client.get("/servers-manager/instances/new/virtual_machine")
            self.assertEqual(response.status_code, 200)
            self.assertIn("virtualização", response.get_data(as_text=True).lower())
            self.assertEqual(client.post("/servers-manager/instances/new/virtual_machine", data={}).status_code, 400)

    def test_hosting_and_site_pages_create_edit_and_archive_with_core_csrf(self):
        import re
        with tempfile.TemporaryDirectory() as tmp:
            app, _, registry = self._app(tmp)
            client = app.test_client()
            response = client.get("/servers-manager/new")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            response = client.post("/servers-manager", data={**form(), "csrf_token": token,
                                                               "account_ids": "acct_a"})
            self.assertEqual(response.status_code, 303)
            server_id = response.headers["Location"].split("?", 1)[0].rstrip("/").split("/")[-1]

            response = client.get("/servers-manager/hostings/new")
            self.assertEqual(response.status_code, 200)
            self.assertIn("Synthetic A (acct_a)", response.get_data(as_text=True))
            self.assertIn("Cada conta selecionada tem de estar associada ao anfitrião escolhido.",
                          response.get_data(as_text=True))
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            hosting_data = {"csrf_token": token, "name": "QA Hosting", "hosting_type": "shared",
                            "status": "active", "environment": "development", "host_ref": f"server:{server_id}",
                            "account_ids": "acct_a", "description": "test-only"}
            invalid_hosting = client.post("/servers-manager/hostings", data={**hosting_data, "account_ids": "acct_b"})
            self.assertEqual(invalid_hosting.status_code, 400)
            response = client.post("/servers-manager/hostings", data=hosting_data)
            self.assertEqual(response.status_code, 303)
            hosting_url = response.headers["Location"]
            hosting_id = hosting_url.rstrip("/").split("/")[-1]
            hosting_detail = client.get(hosting_url)
            self.assertEqual(hosting_detail.status_code, 200, hosting_url)
            self.assertIn("QA Hosting", hosting_detail.get_data(as_text=True))
            self.assertIn("Synthetic A (acct_a)", hosting_detail.get_data(as_text=True))
            response = client.get(hosting_url + "/edit")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            hosting_data.update(csrf_token=token, name="QA Hosting Edited")
            response = client.post(f"/servers-manager/hostings/{hosting_id}", data=hosting_data)
            self.assertEqual(response.status_code, 303)
            self.assertIn("QA Hosting Edited", client.get(response.headers["Location"]).get_data(as_text=True))

            response = client.get("/servers-manager/sites/new")
            self.assertEqual(response.status_code, 200)
            self.assertIn("Cada conta selecionada tem de estar associada ao alojamento escolhido.",
                          response.get_data(as_text=True))
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            site_data = {"csrf_token": token, "name": "QA Site", "application_type": "CMS",
                         "status": "active", "environment": "development", "hosting_id": hosting_id,
                         "account_ids": "acct_a", "description": "test-only"}
            invalid_site = client.post("/servers-manager/sites", data={**site_data, "account_ids": "acct_b"})
            self.assertEqual(invalid_site.status_code, 400)
            response = client.post("/servers-manager/sites", data=site_data)
            self.assertEqual(response.status_code, 303)
            site_url = response.headers["Location"]
            site_id = site_url.rstrip("/").split("/")[-1]
            self.assertIn("QA Site", client.get(site_url).get_data(as_text=True))
            response = client.get(site_url + "/edit")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            site_data.update(csrf_token=token, name="QA Site Updated")
            response = client.post(f"/servers-manager/sites/{site_id}", data=site_data)
            self.assertEqual(response.status_code, 303)
            self.assertIn("QA Site Updated", client.get(response.headers["Location"]).get_data(as_text=True))
            self.assertIn("Synthetic A (acct_a)", client.get(response.headers["Location"]).get_data(as_text=True))
            site_detail_url = response.headers["Location"]

            response = client.get("/servers-manager/directories/new", headers={"Accept-Language": "en"})
            self.assertEqual(response.status_code, 200)
            self.assertIn("Not read from the filesystem or published to Registry", response.get_data(as_text=True))
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            directory_data = {"csrf_token": token, "name": "QA root", "directory_type": "document_root",
                "path": "/synthetic/qa-root", "path_style": "posix", "status": "active",
                "environment": "development", "host_ref": f"server:{server_id}", "hosting_id": hosting_id,
                "account_ids": ["acct_a"], "site_ids": [site_id], "document_root_site_ids": [site_id]}
            response = client.post("/servers-manager/directories", data=directory_data)
            self.assertEqual(response.status_code, 303)
            directory_url = response.headers["Location"]
            directory_id = directory_url.rstrip("/").split("/")[-1]
            self.assertIn("/synthetic/qa-root", client.get(directory_url).get_data(as_text=True))
            self.assertTrue(any(call[0] == "relate" and call[2] == "servers-manager.site.document_root"
                                for call in registry.calls))
            response = client.get(directory_url + "/edit")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            directory_data.update(csrf_token=token, path="/synthetic/qa-root-updated")
            response = client.post(f"/servers-manager/directories/{directory_id}", data=directory_data)
            self.assertEqual(response.status_code, 303)
            self.assertIn("/synthetic/qa-root-updated", client.get(response.headers["Location"]).get_data(as_text=True))
            response = client.get(response.headers["Location"])
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            response = client.post(f"/servers-manager/directories/{directory_id}/archive", data={"csrf_token": token})
            self.assertEqual(response.status_code, 303)

            response = client.get(site_detail_url + "/edit")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            response = client.post(f"/servers-manager/sites/{site_id}/archive", data={"csrf_token": token})
            self.assertEqual(response.status_code, 303)
            self.assertTrue(any(call[0] == "unrelate" for call in registry.calls))
            self.assertEqual(client.post(f"/servers-manager/hostings/{hosting_id}/archive", data={}).status_code, 400)

    def test_superadmin_can_create_edit_and_archive_vm_through_integrated_pages(self):
        import re
        with tempfile.TemporaryDirectory() as tmp:
            app, _, registry = self._app(tmp)
            client = app.test_client()
            response = client.get("/servers-manager/new")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            server_data = form()
            server_data.update(csrf_token=token, account_ids="acct_a")
            response = client.post("/servers-manager", data=server_data)
            self.assertEqual(response.status_code, 303)
            server_id = response.headers["Location"].split("/")[-1].split("?")[0]
            response = client.get("/servers-manager/instances/new/virtual_machine")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            data = {"csrf_token": token, "name": "vm-route", "status": "active", "environment": "development",
                    "host_ref": f"server:{server_id}", "account_ids": "acct_a", "operating_system": "Linux",
                    "virtualization_technology": "KVM", "external_id": "ext-1", "description": "test-only"}
            response = client.post("/servers-manager/instances/new/virtual_machine", data=data)
            self.assertEqual(response.status_code, 303)
            instance_id = response.headers["Location"].split("/")[-1].split("?")[0]
            self.assertTrue(any(call[0] == "relate" for call in registry.calls))
            self.assertIn("edge-01 → vm-route", client.get("/servers-manager/instances").get_data(as_text=True))
            self.assertIn("vm-route", client.get(f"/servers-manager/instances/{instance_id}").get_data(as_text=True))
            response = client.get(f"/servers-manager/instances/{instance_id}/edit")
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            data.update(csrf_token=token, name="vm-route-edited")
            response = client.post(f"/servers-manager/instances/{instance_id}", data=data)
            self.assertEqual(response.status_code, 303, response.get_data(as_text=True))
            self.assertIn("vm-route-edited", client.get(response.headers["Location"]).get_data(as_text=True))
            response = client.get(response.headers["Location"])
            token = re.search(r'name="csrf_token" value="([^\"]+)"', response.get_data(as_text=True)).group(1)
            response = client.post(f"/servers-manager/instances/{instance_id}/archive", data={"csrf_token": token})
            self.assertEqual(response.status_code, 303, response.get_data(as_text=True))
            self.assertTrue(any(call[0] == "unrelate" for call in registry.calls))

    def test_account_selector_lists_only_authorized_directory_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, _, _ = self._app(tmp)
            response = app.test_client().get("/servers-manager/new")
            self.assertEqual(response.status_code, 200)
            body = response.get_data(as_text=True)
            self.assertIn("Synthetic A (acct_a)", body)
            self.assertIn('multiple size="5"', body)
            self.assertNotIn("textarea id=\"account_ids\"", body)

    def test_account_selector_fails_closed_without_host_capability(self):
        raw = json.loads((Path(__file__).parents[1] / "servers_manager" / "manifest.json").read_text(encoding="utf-8"))
        manifest = manifest_from_mapping(raw)
        with tempfile.TemporaryDirectory() as tmp:
            class Host:
                identity = authorization = audit = None
                client_context = hosting_context = None
                plugin_ports = {}
                resource_registry = None
                plugin_configuration = None
                def current_identity(self):
                    return Identity("synthetic-admin", None, "superadmin", True)
                def authorize(self, _request):
                    return AuthorizationDecision(True)
                def emit(self, *_args, **_kwargs):
                    return None
            host = Host()
            host.identity = host.authorization = host.audit = host
            class Hub:
                def for_plugin(self, *_args, **_kwargs): return FakeRegistry()
                def synchronize_lifecycle(self, _states): return None
            host.resource_registry = Hub()
            class Config:
                def get(self, _key, default=None): return default
            class ConfigProvider:
                def for_plugin(self, *_args): return Config()
            host.plugin_configuration = ConfigProvider()
            app = create_core_app(secret_key="synthetic-session-key-for-tests-only", services=host,
                sources=(PluginSource(manifest, create_plugin, port_keys=(
                    "core.account_context", "core.account_directory")),),
                enabled_plugins=(manifest.name,), trusted_plugins=(manifest.name,), config=CoreConfig())
            app.testing = True
            with self.assertRaises(Exception) as failure:
                app.test_client().get("/servers-manager/new")
            self.assertIn("account_directory_unavailable", str(failure.exception))

    def test_core_inactive_and_active_composition_route_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, _, _ = self._app(tmp)
            self.assertEqual(app.test_client().get("/servers-manager").status_code, 200)
            absent = create_core_app(secret_key="synthetic-session-key-for-tests-only",
                                     services=type("Services", (), {
                                         "identity": type("I", (), {"current_identity": lambda _s: None})(),
                                         "authorization": type("A", (), {"authorize": lambda *_a: AuthorizationDecision(False)})(),
                                         "audit": type("U", (), {"emit": lambda *_a: None})()})(),
                                     trusted_plugins=("servers-manager",))
            self.assertEqual(absent.test_client().get("/servers-manager").status_code, 404)


if __name__ == "__main__":
    unittest.main()
