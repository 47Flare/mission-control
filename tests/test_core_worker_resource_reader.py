import unittest
import json
import tempfile
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from core.contracts import PluginManifest
from core.plugins import PluginSource, WorkerResourceScope
from core.resource_registry import ResourceRegistryDenied, SQLiteResourceRegistry
from core.worker_resource_reader import WorkerResourceReader


def _resource(resource_id, kind, account="account-a", provider="servers-manager"):
    import json
    return {"id": resource_id, "resource_type": kind, "account_id": account,
            "provider_id": provider, "service_id": provider + "-service",
            "provider_epoch": 2, "epoch": 2, "active": 1, "status": "active",
            "metadata_json": json.dumps({"name": kind}), "revision": 1,
            "last_validated_at": "2026-11-30T00:00:00+00:00", "external_ref": "opaque"}


class _Cursor:
    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None


class _DB:
    def __init__(self, resources):
        self.resources = resources

    def execute(self, query, params):
        if "FROM core_resources r" in query and "r.resource_type=?" in query:
            account_id, kind, limit = params
            return _Cursor([row for row in self.resources
                            if row["account_id"] == account_id
                            and row["resource_type"] == kind][:limit])
        if "FROM core_resources r" in query and "r.id=?" in query:
            resource_id, account_id = params
            return _Cursor([row for row in self.resources
                            if row["id"] == resource_id
                            and row["account_id"] == account_id])
        if "FROM core_resource_relations x" in query:
            resource_id, account_id, relation_type, *_ = params
            if (resource_id, account_id, relation_type) != (
                    "res_" + "a" * 32, "account-a", "servers-manager.server.hosts_hosting"):
                return _Cursor([])
            return _Cursor([self.resources[1]])
        raise AssertionError("unexpected registry query")

    def close(self):
        pass


class _Registry:
    _resource = staticmethod(SQLiteResourceRegistry._resource)

    def __init__(self):
        self.resources = [_resource("res_" + "a" * 32, "server"),
                          _resource("res_" + "b" * 32, "hosting", provider="hosting-manager")]

    def _sync_core_servers(self, _account_id):
        pass

    def _connect(self):
        return _DB(self.resources)

    @staticmethod
    def _service_is_active(_account_id, _service_id, _provider_id):
        return True


class _Administration:
    def __init__(self):
        self.calls = []

    def active_accounts_for_worker_capability(self, *args):
        self.calls.append(args)
        return ("account-a",)

    @staticmethod
    def account_is_active(account_id):
        return account_id == "account-a"


class WorkerResourceReaderTests(unittest.TestCase):
    def setUp(self):
        self.scope = WorkerResourceScope(
            task_id="monitor_inventory", service_key="ssl.hosting",
            package_capability="ssl-manager:inventory",
            resource_types=("server", "hosting"),
            relation_types=("servers-manager.server.hosts_hosting",), max_results=10)
        self.admin = _Administration()
        self.audit = []
        self.current_composition = "composition-1"
        self.host_reader = WorkerResourceReader(
            _Registry(), self.admin,
            audit=lambda event, fields: self.audit.append((event, fields)),
            pseudonym_key=b"a" * 32,
            validate_composition=lambda _composition: self.current_composition)
        self.reader = self.host_reader.for_plugin(
            "ssl-manager", (self.scope,), active_plugin=lambda _plugin: True)

    def _bound(self, callback=None):
        return self.host_reader._task_authority.bind(
            "ssl-manager", "monitor_inventory", "composition-1")

    def test_requires_host_bound_task_and_does_not_take_account_id(self):
        with self.assertRaisesRegex(ResourceRegistryDenied, "worker_task_context_required"):
            self.reader.discover("server")
        with self._bound():
            result = self.reader.discover("server")
        self.assertEqual([item.id for item in result], ["res_" + "a" * 32])
        self.assertEqual(self.admin.calls, [("ssl-manager", "ssl.hosting",
                                             "ssl-manager:inventory")] * 2)

    def test_unapproved_types_and_relations_are_denied(self):
        with self._bound():
            with self.assertRaisesRegex(ResourceRegistryDenied, "worker_resource_type_not_approved"):
                self.reader.discover("domain")
            with self.assertRaisesRegex(ResourceRegistryDenied, "worker_relation_not_approved"):
                self.reader.related("res_" + "a" * 32, "domain-watcher.domain.hosted_on")

    def test_related_is_outgoing_and_returns_only_scoped_resource_types(self):
        with self._bound():
            related = self.reader.related(
                "res_" + "a" * 32, "servers-manager.server.hosts_hosting")
        self.assertEqual([item.id for item in related], ["res_" + "b" * 32])
        self.assertEqual(related[0].type, "hosting")

    def test_core_server_registry_refs_are_accepted(self):
        from core.worker_resource_reader import _resource_ref
        self.assertEqual(_resource_ref("srv_" + "a" * 32), "srv_" + "a" * 32)
        with self.assertRaisesRegex(ValueError, "resource_ref_invalid"):
            _resource_ref("not-a-resource-ref")

    def test_change_feed_requires_explicit_task_scope(self):
        with self._bound():
            with self.assertRaisesRegex(ResourceRegistryDenied,
                                        "worker_change_subscription_not_approved"):
                self.reader.resource_changes()
            with self.assertRaisesRegex(ResourceRegistryDenied,
                                        "worker_change_subscription_not_approved"):
                self.reader.ack_resource_change("chg_" + "1" * 32)

    def test_stale_composition_fails_before_registry_access(self):
        with self._bound():
            self.current_composition = "composition-2"
            with self.assertRaisesRegex(ResourceRegistryDenied, "worker_composition_changed"):
                self.reader.discover("server")
        self.current_composition = "composition-1"
        self.assertEqual(self.admin.calls, [])

    def test_untrusted_binding_authority_cannot_authorize_reader(self):
        from core.worker_resource_reader import WorkerTaskBindingAuthority
        unrelated_authority = WorkerTaskBindingAuthority(lambda value: value)
        with unrelated_authority.bind("ssl-manager", "monitor_inventory", "composition-1"):
            with self.assertRaisesRegex(ResourceRegistryDenied, "worker_task_context_required"):
                self.reader.discover("server")

    def test_plugin_view_does_not_expose_task_binding_authority(self):
        self.assertFalse(hasattr(self.reader, "for_plugin"))
        self.assertFalse(hasattr(self.reader, "_host"))
        with self.assertRaises(AttributeError):
            self.reader._task_authority.bind(
                "ssl-manager", "monitor_inventory", "composition-1")

    def test_audit_hmac_key_is_required(self):
        with self.assertRaisesRegex(ValueError, "worker_audit_hmac_key_required"):
            WorkerResourceReader(_Registry(), self.admin, pseudonym_key=None,
                                 validate_composition=lambda value: value)

    def test_resource_change_feed_is_scoped_ordered_and_idempotently_acked(self):
        from core.resource_registry import SQLiteResourceRegistry

        with tempfile.TemporaryDirectory(prefix="worker-change-feed-") as directory:
            registry = SQLiteResourceRegistry(
                Path(directory) / "registry.sqlite3",
                service_is_active=lambda *_args: True,
                services_for_account=lambda _account: ())
            registry.initialize_schema()
            scope = WorkerResourceScope(
                task_id="monitor_inventory", service_key="ssl.hosting",
                package_capability="ssl-manager:inventory",
                resource_types=("server", "hosting"),
                relation_types=("servers-manager.server.hosts_hosting",),
                change_event_types=("core.resource.relation.attached",
                                    "core.resource.relation.detached",
                                    "core.resource.updated",
                                    "core.resource.revoked"), max_results=10)
            host_reader = WorkerResourceReader(
                registry, self.admin, pseudonym_key=b"b" * 32,
                validate_composition=lambda _composition: "composition-1",
                registry_restore_epoch="restore-epoch-1")
            reader = host_reader.for_plugin(
                "ssl-manager", (scope,), active_plugin=lambda _plugin: True)

            def insert_change(event_id, account_id):
                db = registry._connect()
                try:
                    db.execute("""INSERT INTO core_resource_change_outbox
                        (event_id,event_type,occurred_at,account_id,relation_id,relation_type,
                         relation_revision,relation_state,source_id,source_type,source_revision,
                         target_id,target_type,target_revision,producer_id)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (event_id, "core.resource.relation.attached", "2026-11-30T00:00:00+00:00",
                         account_id, "rel_" + "c" * 32,
                         "servers-manager.server.hosts_hosting", 1, "active",
                         "res_" + "a" * 32, "server", 1,
                         "res_" + "b" * 32, "hosting", 1, "servers-manager"))
                finally:
                    db.close()

            with host_reader._task_authority.bind(
                    "ssl-manager", "monitor_inventory", "composition-1"):
                initial = reader.resource_changes()
                self.assertTrue(initial.resync_required)
                self.assertTrue(reader.complete_resource_resync(initial.resync_token))
                insert_change("chg_" + "1" * 32, "account-a")
                insert_change("chg_" + "2" * 32, "account-a")
                insert_change("chg_" + "3" * 32, "account-b")
                batch = reader.resource_changes().events
                self.assertEqual([event.event_id for event in batch],
                                 ["chg_" + "1" * 32, "chg_" + "2" * 32])
                self.assertFalse(hasattr(batch[0], "account_id"))
                with self.assertRaisesRegex(ResourceRegistryDenied,
                                            "worker_change_ack_out_of_order"):
                    reader.ack_resource_change(batch[1].event_id)
                self.assertEqual([event.event_id for event in reader.resource_changes().events],
                                 [event.event_id for event in batch])

                def ack_first():
                    with host_reader._task_authority.bind(
                            "ssl-manager", "monitor_inventory", "composition-1"):
                        return reader.ack_resource_change(batch[0].event_id)

                with ThreadPoolExecutor(max_workers=2) as executor:
                    self.assertEqual(list(executor.map(lambda _item: ack_first(), range(2))),
                                     [True, True])
                self.assertTrue(reader.ack_resource_change(batch[0].event_id))
                db = registry._connect()
                try:
                    db.execute("UPDATE core_resource_change_outbox SET occurred_at=? WHERE event_id=?",
                               ("2026-10-01T00:00:00+00:00", batch[0].event_id))
                    from core.resource_registry import _prune_resource_change_outbox
                    _prune_resource_change_outbox(
                        db, now=datetime(2026, 12, 1, tzinfo=timezone.utc))
                    db.commit()
                finally:
                    db.close()
                # The cursor remembers its most recent ack even after the row is pruned.
                self.assertTrue(reader.ack_resource_change(batch[0].event_id))
                with self.assertRaisesRegex(ResourceRegistryDenied,
                                            "worker_change_event_not_found"):
                    reader.ack_resource_change("chg_" + "3" * 32)

            # A new host provider instance resumes from the durable cursor.
            restarted_host = WorkerResourceReader(
                registry, self.admin, pseudonym_key=b"b" * 32,
                validate_composition=lambda _composition: "composition-1",
                registry_restore_epoch="restore-epoch-1")
            restarted_reader = restarted_host.for_plugin(
                "ssl-manager", (scope,), active_plugin=lambda _plugin: True)
            with restarted_host._task_authority.bind(
                    "ssl-manager", "monitor_inventory", "composition-1"):
                next_batch = restarted_reader.resource_changes().events
                self.assertEqual([event.event_id for event in next_batch],
                                 ["chg_" + "2" * 32])
                self.assertTrue(restarted_reader.ack_resource_change(next_batch[0].event_id))
                self.assertEqual(restarted_reader.resource_changes().events, ())

    def test_resource_change_retention_requires_snapshot_resync(self):
        from core.resource_registry import SQLiteResourceRegistry, _prune_resource_change_outbox

        with tempfile.TemporaryDirectory(prefix="worker-change-retention-") as directory:
            registry = SQLiteResourceRegistry(
                Path(directory) / "registry.sqlite3",
                service_is_active=lambda *_args: True,
                services_for_account=lambda _account: ())
            registry.initialize_schema()
            scope = WorkerResourceScope(
                task_id="monitor_inventory", service_key="ssl.hosting",
                package_capability="ssl-manager:inventory",
                resource_types=("server", "hosting"),
                relation_types=("servers-manager.server.hosts_hosting",),
                change_event_types=("core.resource.relation.attached",), max_results=10)
            host = WorkerResourceReader(
                registry, self.admin, pseudonym_key=b"c" * 32,
                validate_composition=lambda _composition: "composition-1",
                registry_restore_epoch="restore-epoch-1")
            reader = host.for_plugin("ssl-manager", (scope,), active_plugin=lambda _plugin: True)

            def insert(event_id, occurred_at):
                db = registry._connect()
                try:
                    db.execute("""INSERT INTO core_resource_change_outbox
                        (event_id,event_type,occurred_at,account_id,relation_id,relation_type,
                         relation_revision,relation_state,source_id,source_type,source_revision,
                         target_id,target_type,target_revision,producer_id)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (event_id, "core.resource.relation.attached", occurred_at,
                         "account-a", "rel_" + "d" * 32,
                         "servers-manager.server.hosts_hosting", 1, "active",
                         "res_" + "a" * 32, "server", 1,
                         "res_" + "b" * 32, "hosting", 1, "servers-manager"))
                    db.commit()
                finally:
                    db.close()

            with host._task_authority.bind("ssl-manager", "monitor_inventory", "composition-1"):
                initial = reader.resource_changes()
                self.assertTrue(initial.resync_required)
                self.assertTrue(reader.complete_resource_resync(initial.resync_token))
                insert("chg_" + "4" * 32, "2026-10-01T00:00:00+00:00")
                db = registry._connect()
                try:
                    _prune_resource_change_outbox(
                        db, now=datetime(2026, 12, 1, tzinfo=timezone.utc))
                    db.commit()
                finally:
                    db.close()

                batch = reader.resource_changes()
                self.assertEqual(batch.events, ())
                self.assertTrue(batch.resync_required)
                self.assertTrue(batch.resync_token.startswith("rsync_"))
                first_token = batch.resync_token

                # Another retention gap during the full snapshot extends the resync window.
                insert("chg_" + "5" * 32, "2026-10-02T00:00:00+00:00")
                db = registry._connect()
                try:
                    _prune_resource_change_outbox(
                        db, now=datetime(2026, 12, 1, tzinfo=timezone.utc))
                    db.commit()
                finally:
                    db.close()
                self.assertFalse(reader.complete_resource_resync(first_token))
                refreshed = reader.resource_changes()
                self.assertTrue(refreshed.resync_required)
                self.assertNotEqual(refreshed.resync_token, first_token)
                self.assertTrue(reader.complete_resource_resync(refreshed.resync_token))
                self.assertEqual(reader.resource_changes().events, ())

    def test_expired_rows_count_toward_event_cap_prune_once(self):
        from unittest.mock import patch
        from core.resource_registry import SQLiteResourceRegistry, _prune_resource_change_outbox

        with tempfile.TemporaryDirectory(prefix="worker-change-cap-") as directory:
            registry = SQLiteResourceRegistry(
                Path(directory) / "registry.sqlite3",
                service_is_active=lambda *_args: True,
                services_for_account=lambda _account: ())
            registry.initialize_schema()
            db = registry._connect()
            try:
                for index, occurred_at in enumerate((
                        "2026-10-01T00:00:00+00:00", "2026-11-30T00:00:00+00:00",
                        "2026-11-29T00:00:00+00:00")):
                    db.execute("""INSERT INTO core_resource_change_outbox
                        (event_id,event_type,occurred_at,account_id,relation_id,relation_type,
                         relation_revision,relation_state,source_id,source_type,source_revision,
                         target_id,target_type,target_revision,producer_id)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        ("chg_" + str(index + 6) * 32,
                         "core.resource.relation.attached", occurred_at, "account-a",
                         "rel_" + "e" * 32, "servers-manager.server.hosts_hosting", 1,
                         "active", "res_" + "a" * 32, "server", 1,
                         "res_" + "b" * 32, "hosting", 1, "servers-manager"))
                with patch("core.resource_registry.RESOURCE_CHANGE_MAX_EVENTS", 1):
                    removed = _prune_resource_change_outbox(
                        db, now=datetime(2026, 12, 1, tzinfo=timezone.utc))
                remaining = db.execute(
                    "SELECT COUNT(*) FROM core_resource_change_outbox").fetchone()[0]
                self.assertEqual(removed, 2)
                self.assertEqual(remaining, 1)
            finally:
                db.close()

    def test_audit_failures_and_restore_epoch_keep_full_resync_idempotent(self):
        from core.resource_registry import SQLiteResourceRegistry

        with tempfile.TemporaryDirectory(prefix="worker-change-audit-resync-") as directory:
            registry = SQLiteResourceRegistry(
                Path(directory) / "registry.sqlite3",
                service_is_active=lambda *_args: True,
                services_for_account=lambda _account: ())
            registry.initialize_schema()
            scope = WorkerResourceScope(
                task_id="monitor_inventory", service_key="ssl.hosting",
                package_capability="ssl-manager:inventory",
                resource_types=("server", "hosting"),
                relation_types=("servers-manager.server.hosts_hosting",),
                change_event_types=("core.resource.relation.attached",), max_results=10)
            fail = {"create": True, "complete": True}

            def audit(_event, fields):
                operation = fields["operation"]
                if operation == "resource_changes" and fail["create"]:
                    fail["create"] = False
                    raise OSError("audit store temporarily unavailable")
                if operation == "complete_resource_resync" and fail["complete"]:
                    fail["complete"] = False
                    raise OSError("audit store temporarily unavailable")

            host = WorkerResourceReader(
                registry, self.admin, audit=audit, pseudonym_key=b"d" * 32,
                validate_composition=lambda _composition: "composition-1",
                registry_restore_epoch="restore-epoch-1")
            reader = host.for_plugin("ssl-manager", (scope,), active_plugin=lambda _plugin: True)
            with host._task_authority.bind("ssl-manager", "monitor_inventory", "composition-1"):
                with self.assertRaisesRegex(ResourceRegistryDenied, "worker_audit_unavailable"):
                    reader.resource_changes()
                batch = reader.resource_changes()
                self.assertTrue(batch.resync_required)
                with self.assertRaisesRegex(ResourceRegistryDenied, "worker_audit_unavailable"):
                    reader.complete_resource_resync(batch.resync_token)
                # Completion committed before audit failed; retry remains idempotent.
                self.assertTrue(reader.complete_resource_resync(batch.resync_token))

            restored_host = WorkerResourceReader(
                registry, self.admin, audit=audit, pseudonym_key=b"d" * 32,
                validate_composition=lambda _composition: "composition-1",
                registry_restore_epoch="restore-epoch-2")
            restored_reader = restored_host.for_plugin(
                "ssl-manager", (scope,), active_plugin=lambda _plugin: True)
            with restored_host._task_authority.bind(
                    "ssl-manager", "monitor_inventory", "composition-1"):
                restored_batch = restored_reader.resource_changes()
                self.assertTrue(restored_batch.resync_required)
                self.assertNotEqual(restored_batch.resync_token, batch.resync_token)

                db = registry._connect()
                try:
                    db.execute("UPDATE core_resource_change_cursors SET updated_at=?",
                               ("2026-10-01T00:00:00+00:00",))
                    db.commit()
                finally:
                    db.close()
                renewed = restored_reader.resource_changes()
                self.assertTrue(renewed.resync_required)
                self.assertNotEqual(renewed.resync_token, restored_batch.resync_token)

    def test_resource_change_cursor_schema_migrates_previous_candidate(self):
        from core.resource_registry import SQLiteResourceRegistry

        with tempfile.TemporaryDirectory(prefix="worker-change-migration-") as directory:
            registry = SQLiteResourceRegistry(
                Path(directory) / "registry.sqlite3",
                service_is_active=lambda *_args: True,
                services_for_account=lambda _account: ())
            registry.initialize_schema()
            db = registry._connect()
            try:
                db.execute("DROP TABLE core_resource_change_cursors")
                db.execute("""CREATE TABLE core_resource_change_cursors (
                    plugin_id TEXT NOT NULL, task_id TEXT NOT NULL,
                    subscription_hash TEXT NOT NULL,
                    acked_sequence INTEGER NOT NULL CHECK(acked_sequence >= 0),
                    last_acked_event_id TEXT, resync_token TEXT,
                    resync_through_sequence INTEGER, updated_at TEXT NOT NULL,
                    PRIMARY KEY(plugin_id,task_id,subscription_hash))""")
                db.commit()
            finally:
                db.close()

            registry.initialize_schema()
            db = registry._connect()
            try:
                columns = {row["name"] for row in db.execute(
                    "PRAGMA table_info(core_resource_change_cursors)").fetchall()}
                self.assertIn("last_completed_resync_token", columns)
                index = db.execute("""SELECT name FROM sqlite_master
                    WHERE type='index' AND name='core_resource_change_cursor_retention'""")\
                    .fetchone()
                self.assertIsNotNone(index)
            finally:
                db.close()

    def test_audit_uses_pseudonymous_account_reference(self):
        with self._bound():
            self.reader.discover("server")
        fields = self.audit[-1][1]
        self.assertIn("account_ref", fields)
        self.assertNotIn("account_id", fields)
        self.assertNotIn("account-a", repr(fields))

    def test_source_grant_must_fit_declared_task_service_and_host_read_scope(self):
        manifest = PluginManifest(
            "ssl-manager", "0.1.0", "ssl_manager:create_plugin",
            services=("ssl.hosting",),
            periodic_tasks=({"id": "monitor_inventory", "interval_seconds": 60,
                             "timeout_seconds": 30},))
        PluginSource(
            manifest, lambda: None, resource_read_types=("server", "hosting"),
            resource_read_relations=("servers-manager.server.hosts_hosting",),
            port_keys=("core.worker_resource_reader",),
            worker_resource_scopes=(self.scope,))
        unapproved = WorkerResourceScope(
            task_id="monitor_inventory", service_key="ssl.hosting",
            package_capability="ssl-manager:inventory",
            resource_types=("server", "domain"), max_results=10)
        with self.assertRaisesRegex(ValueError, "worker scope exceeds host approval"):
            PluginSource(manifest, lambda: None, resource_read_types=("server",),
                         worker_resource_scopes=(unapproved,))

    def test_host_catalog_parses_worker_scope_as_host_owned_data(self):
        from core.standalone import _load_plugin_catalog

        entry = {
            "name": "ssl-manager", "distribution_name": "47flare-ssl-manager",
            "entry_point_name": "ssl-manager",
            "entry_point_value": "ssl_manager:create_plugin",
            "module_name": "ssl_manager", "manifest_path": "ssl_manager/manifest.json",
            "port_keys": ["core.worker_resource_reader"],
            "initialize_on_startup": True,
            "resource_read_types": ["server", "hosting", "domain"],
            "resource_read_relations": ["servers-manager.server.hosts_hosting"],
            "worker_resource_scopes": [{
                "task_id": "monitor_inventory", "service_key": "ssl.hosting",
                "package_capability": "ssl-manager:inventory",
                "resource_types": ["server", "hosting", "domain"],
                "relation_types": ["servers-manager.server.hosts_hosting"],
                "change_event_types": ["core.resource.relation.attached",
                                       "core.resource.relation.detached",
                                       "core.resource.updated"],
                "max_results": 500,
            }],
        }
        with tempfile.TemporaryDirectory(prefix="worker-reader-catalog-") as directory:
            path = Path(directory) / "plugins.json"
            path.write_text(json.dumps({"format": 1, "plugins": [entry]}), encoding="utf-8")
            spec, = _load_plugin_catalog(Path(directory))
        self.assertEqual(spec.worker_resource_scopes[0].task_id, "monitor_inventory")
        self.assertEqual(spec.worker_resource_scopes[0].package_capability,
                         "ssl-manager:inventory")
        self.assertEqual(spec.worker_resource_scopes[0].change_event_types,
                         ("core.resource.relation.attached",
                          "core.resource.relation.detached",
                          "core.resource.updated"))


if __name__ == "__main__":
    unittest.main()

