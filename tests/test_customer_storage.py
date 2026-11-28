from datetime import datetime, timezone
import shutil
import tempfile
from pathlib import Path
import unittest

from core.customer_storage import (CustomerStorageError, SQLiteCustomerStorage,
                                   quota_bytes)
from core.resource_registry import SQLiteResourceRegistry


class CustomerStorageTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1] / "devdata"
        root.mkdir(exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="customer-storage-", dir=root))
        self.path = self.tmp / "resource-registry.sqlite3"
        self.plugins = {"servers-manager", "sql-manager", "maily", "backup-manager"}
        self.registry = SQLiteResourceRegistry(
            self.path, service_is_active=lambda account, service, provider: True,
            services_for_account=lambda account: (), core_servers_for_account=lambda account: ())
        self.registry.initialize_schema()
        self.registry.synchronize_lifecycle({name: True for name in self.plugins})
        self.audit = []
        self.ledger = SQLiteCustomerStorage(
            self.path,
            service_is_active=lambda account, service, provider: True,
            plugin_is_active=lambda plugin: plugin in self.plugins,
            plugin_port_is_approved=lambda plugin, key: key == "core.customer_storage",
            account_is_active=lambda account: account in {"acct_a", "acct_b"},
            audit=lambda *row: self.audit.append(row))
        self.ledger.initialize_schema()
        self._seed("acct_a", "site-a1", "site", "servers-manager")
        self._seed("acct_a", "site-a2", "site", "servers-manager")
        self._seed("acct_a", "site-a3", "site", "servers-manager")
        self._seed("acct_a", "hosting-a1", "hosting", "servers-manager")
        self._relate("acct_a", "site-a1", "hosting-a1")
        self._relate("acct_a", "site-a2", "hosting-a1")
        self._seed("acct_a", "db-a1", "database", "sql-manager")
        self._seed("acct_a", "db-a2", "database", "sql-manager")
        for index in range(1, 7):
            self._seed("acct_a", f"mail-a{index}", "mailbox", "maily")
        self._seed("acct_a", "backup-a1", "backup", "backup-manager")
        self._seed("acct_a", "domain-a1", "domain", "servers-manager")
        self._seed("acct_b", "site-b1", "site", "servers-manager")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _seed(self, account, resource_id, kind, provider):
        db = self.registry._connect()
        try:
            epoch = db.execute("SELECT epoch FROM resource_registry_providers WHERE plugin_id=?",
                               (provider,)).fetchone()[0]
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            db.execute("""INSERT INTO core_resources
                (id,resource_type,account_id,provider_id,service_id,provider_epoch,
                 external_ref,incarnation,status,metadata_json,revision,last_validated_at,
                 created_at,updated_at)
                 VALUES(?,?,?,?,?,?,?,1,'active','{}',1,?,?,?)""",
                       (resource_id, kind, account, provider, provider + "-service", epoch,
                        resource_id, now, now, now))
        finally:
            db.close()

    def _record(self, provider, resource_id, usage, assigned=None, state="measured"):
        return self.ledger.record_measurement(
            provider, resource_id=resource_id, usage_bytes=usage,
            assigned_bytes=assigned, state=state)

    def _relate(self, account, site_id, hosting_id):
        db = self.registry._connect()
        try:
            epoch = db.execute("SELECT epoch FROM resource_registry_providers WHERE plugin_id=?",
                               ("servers-manager",)).fetchone()[0]
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            db.execute("""INSERT INTO core_resource_relations
                (id,account_id,source_id,target_id,relation_type,provider_id,
                 provider_epoch,status,revision,created_at,updated_at)
                 VALUES(?,?,?,?,?, ?,?,'active',1,?,?)""",
                       ("rel-" + site_id, account, site_id, hosting_id,
                        "servers.site.hosted_on", "servers-manager", epoch, now, now))
        finally:
            db.close()

    def test_global_accounting_deduplicates_by_registry_id_and_separates_backup(self):
        self.ledger.set_quota("acct_a", bytes_limit=50_000_000_000,
                              unit="GB", actor_id="admin")
        self._record("servers-manager", "site-a1", 10, 100)
        self._record("servers-manager", "site-a2", 20, 100)
        self._record("servers-manager", "site-a3", 30, 100)
        self._record("servers-manager", "hosting-a1", 25, 150)
        self._record("sql-manager", "db-a1", 40, 200)
        self._record("sql-manager", "db-a2", 50, 200)
        for index in range(1, 7):
            self._record("maily", f"mail-a{index}", 1, 10)
        self._record("backup-manager", "backup-a1", 500, 600)
        # Same canonical Registry ID updates one row; it is never added twice.
        self._record("sql-manager", "db-a1", 45, 200)
        result = self.ledger.account_summary("acct_a")
        self.assertEqual(result["usage"]["total_bytes"], 156)
        self.assertEqual(result["usage"]["resource_count"], 10)
        self.assertEqual(result["assigned_quota_bytes"], 710)
        self.assertEqual(result["backup_usage"]["total_bytes"], 500)
        self.assertEqual(result["available_bytes"], 49_999_999_844)
        self.assertEqual(result["backup_policy"], "excluded_from_customer_quota")
        self.assertEqual(result["quota_enforcement"], "monitoring_only")
        self._record("servers-manager", "site-b1", 999_999)
        self.assertEqual(self.ledger.account_summary("acct_a")["usage"]["total_bytes"], 156)
        # Domains do not silently become storage-consuming resources.
        self.assertEqual(self.audit[-1][0], "customer_storage.measurement_recorded")

    def test_missing_stale_and_unavailable_measurements_are_unknown_not_zero(self):
        self._record("servers-manager", "site-a1", 7, state="measured")
        self._record("servers-manager", "site-a2", None, state="unavailable")
        result = self.ledger.account_summary("acct_a")
        self.assertIsNone(result["usage"]["total_bytes"])
        self.assertEqual(result["usage"]["known_bytes"], 7)
        self.assertEqual(result["usage"]["unknown_resources"], 10)
        self.assertIsNone(result["available_bytes"])

    def test_expired_measurement_does_not_contribute_to_total_or_assigned_quota(self):
        self._record("servers-manager", "site-a1", 100, assigned=200)
        db = self.registry._connect()
        try:
            db.execute("UPDATE core_customer_storage_measurements SET measured_at=? WHERE resource_id=?",
                       ("2020-01-01T00:00:00+00:00", "site-a1"))
        finally:
            db.close()
        result = self.ledger.account_summary("acct_a")
        self.assertIsNone(result["usage"]["total_bytes"])
        self.assertEqual(result["usage"]["known_bytes"], 0)
        self.assertIsNone(result["assigned_quota_bytes"])

    def test_hosting_uses_site_sum_only_as_complete_fallback(self):
        self._record("servers-manager", "site-a1", 10, 100)
        self._record("servers-manager", "site-a2", 20, 100)
        self._record("servers-manager", "site-a3", 5, 50)
        # No hosting aggregate exists, so the two linked sites are used once.
        result = self.ledger.account_summary("acct_a")
        self.assertEqual(result["usage"]["known_bytes"], 35)
        self.assertEqual(result["usage"]["resource_count"], 10)
        self.assertEqual(result["usage"]["unknown_resources"], 8)

    def test_provider_cannot_measure_foreign_provider_or_domain(self):
        with self.assertRaises(CustomerStorageError) as foreign:
            self._record("servers-manager", "db-a1", 1)
        self.assertEqual(foreign.exception.code, "storage_resource_unavailable")
        with self.assertRaises(CustomerStorageError) as domain:
            self._record("servers-manager", "domain-a1", 1)
        self.assertEqual(domain.exception.code, "storage_resource_type_not_supported")

    def test_maily_mailbox_measurements_are_supported_scoped_and_zero_is_known(self):
        self._seed("acct_a", "mail-registry-a", "maily.mailbox", "maily")
        self._seed("acct_b", "mail-registry-b", "maily.mailbox", "maily")
        port = self.ledger.for_plugin("maily")

        # The plugin cannot claim an account; the Registry determines ownership.
        port.record(resource_id="mail-registry-a", usage_bytes=0, assigned_bytes=0)
        port.record(resource_id="mail-registry-b", usage_bytes=456, assigned_bytes=1000)
        with self.assertRaises(CustomerStorageError) as forged:
            self.ledger.for_plugin("sql-manager").record(
                resource_id="mail-registry-a", usage_bytes=999)
        self.assertEqual(forged.exception.code, "storage_resource_unavailable")

        db = self.registry._connect()
        try:
            readings = {
                row["account_id"]: (row["usage_bytes"], row["assigned_bytes"], row["state"])
                for row in db.execute("""SELECT account_id,usage_bytes,assigned_bytes,state
                    FROM core_customer_storage_measurements
                    WHERE resource_id IN ('mail-registry-a','mail-registry-b')""")
            }
        finally:
            db.close()
        self.assertEqual(readings["acct_a"], (0, 0, "measured"))
        self.assertEqual(readings["acct_b"], (456, 1000, "measured"))
        self.assertEqual(self.ledger.account_summary("acct_a")["usage"]["known_bytes"], 0)
        self.assertEqual(self.ledger.account_summary("acct_b")["usage"]["known_bytes"], 456)

    def test_unapproved_plugin_cannot_obtain_customer_storage_port(self):
        approved = {"maily": True}
        ledger = SQLiteCustomerStorage(
            self.path,
            service_is_active=lambda account, service, provider: True,
            plugin_is_active=lambda plugin: plugin in self.plugins,
            plugin_port_is_approved=lambda plugin, key: approved.get(plugin) is True,
            account_is_active=lambda account: account in {"acct_a", "acct_b"},
            audit=lambda *args: None)
        self.assertIsNotNone(ledger.for_plugin("maily"))
        with self.assertRaises(CustomerStorageError) as denied:
            ledger.for_plugin("sql-manager")
        self.assertEqual(denied.exception.code, "storage_port_not_approved")

    def test_unrecognized_existing_measurement_is_preserved(self):
        self._record("maily", "mail-a1", 19)
        # Simulate an older persisted measurement whose resource type is not
        # countable. The allowlist change must not delete or reinterpret it.
        db = self.registry._connect()
        try:
            db.execute("UPDATE core_resources SET resource_type=? WHERE id=?",
                       ("vendor.unknown", "mail-a1"))
            row = db.execute("""SELECT usage_bytes,state FROM
                core_customer_storage_measurements WHERE resource_id=?""",
                             ("mail-a1",)).fetchone()
            self.assertEqual((row["usage_bytes"], row["state"]), (19, "measured"))
        finally:
            db.close()
        self.ledger.account_summary("acct_a")
        db = self.registry._connect()
        try:
            row = db.execute("""SELECT usage_bytes,state FROM
                core_customer_storage_measurements WHERE resource_id=?""",
                             ("mail-a1",)).fetchone()
        finally:
            db.close()
        self.assertEqual((row["usage_bytes"], row["state"]), (19, "measured"))

    def test_disabled_provider_keeps_registered_usage_unknown_not_zero(self):
        self._record("maily", "mail-a1", 1234, assigned=2048)
        self.plugins.remove("maily")
        result = self.ledger.account_summary("acct_a")
        self.assertIsNone(result["usage"]["total_bytes"])
        self.assertEqual(result["usage"]["known_bytes"], 0)
        self.assertEqual(result["usage"]["unknown_resources"], 10)
        self.assertIsNone(result["assigned_quota_bytes"])

    def test_port_binds_during_composition_but_writes_require_active_plugin(self):
        active = {"sql-manager"}
        ledger = SQLiteCustomerStorage(
            self.path,
            service_is_active=lambda account, service, provider: True,
            plugin_is_active=lambda plugin: plugin in active,
            plugin_port_is_approved=lambda plugin, key: (
                plugin == "sql-manager" and key == "core.customer_storage"),
            account_is_active=lambda account: account in {"acct_a", "acct_b"},
            audit=lambda *args: None)
        active.clear()
        # Composition binds the scoped port before the candidate's runtime
        # active-state callback reports it as applied.
        port = ledger.for_plugin("sql-manager")
        with self.assertRaises(CustomerStorageError) as denied:
            port.record(resource_id="db-a1", usage_bytes=1)
        self.assertEqual(denied.exception.code, "storage_resource_unavailable")
        active.add("sql-manager")
        port.record(resource_id="db-a1", usage_bytes=1)
        self.assertEqual(self.ledger.account_summary("acct_a")["usage"]["known_bytes"], 1)

    def test_provider_port_is_host_allowlisted_and_does_not_accept_account_claim(self):
        with self.assertRaises(CustomerStorageError):
            self._not_approved_ledger().for_plugin("maily")
        port = self.ledger.for_plugin("maily")
        with self.assertRaises(TypeError):
            port.record(account_id="acct_b", resource_id="mail-a1", usage_bytes=1)
        with self.assertRaises(CustomerStorageError) as foreign:
            port.record(resource_id="db-a1", usage_bytes=1)
        self.assertEqual(foreign.exception.code, "storage_resource_unavailable")
        self.assertFalse(hasattr(port, "port_for"))
        with self.assertRaises(AttributeError):
            _ = port._ledger

    def test_hosting_measurement_is_bound_to_servers_manager_and_canonical_resource(self):
        calls = []
        ledger = SQLiteCustomerStorage(
            self.path,
            service_is_active=lambda account, service, provider: True,
            plugin_is_active=lambda plugin: plugin in self.plugins,
            plugin_port_is_approved=lambda plugin, key: key == "core.customer_storage",
            account_is_active=lambda account: account in {"acct_a", "acct_b"},
            hosting_measure=lambda account, resource: calls.append((account, resource)) or {
                "usage_bytes": 4096, "measured_at": "2026-11-28T12:00:00+00:00",
                "completeness": "complete", "error_code": None},
            audit=lambda *row: self.audit.append(row))
        port = ledger.for_plugin("servers-manager")
        result = port.measure(resource_id="hosting-a1")
        self.assertEqual(calls, [("acct_a", "hosting-a1")])
        self.assertEqual(result["resource_id"], "hosting-a1")
        self.assertEqual(result["usage_bytes"], 4096)
        self.assertEqual(result["completeness"], "complete")
        with self.assertRaises(CustomerStorageError):
            port.measure(resource_id="hosting-b1")
        with self.assertRaises(CustomerStorageError):
            ledger.for_plugin("sql-manager").measure(resource_id="hosting-a1")

    def test_partial_hosting_measurement_is_not_represented_as_zero(self):
        ledger = SQLiteCustomerStorage(
            self.path,
            service_is_active=lambda account, service, provider: True,
            plugin_is_active=lambda plugin: plugin in self.plugins,
            plugin_port_is_approved=lambda plugin, key: key == "core.customer_storage",
            account_is_active=lambda account: account in {"acct_a", "acct_b"},
            hosting_measure=lambda account, resource: {
                "usage_bytes": 1234, "measured_at": "2026-11-28T12:00:00+00:00",
                "completeness": "partial", "error_code": "entry_unavailable"},
            audit=lambda *row: self.audit.append(row))
        result = ledger.for_plugin("servers-manager").measure(resource_id="hosting-a1")
        self.assertEqual(result["usage_bytes"], 1234)
        self.assertEqual(result["completeness"], "partial")
        self.assertNotEqual(result["usage_bytes"], 0)

    def test_missing_filer_binding_fails_closed(self):
        port = self.ledger.for_plugin("servers-manager")
        with self.assertRaises(CustomerStorageError) as unavailable:
            port.measure(resource_id="hosting-a1")
        self.assertEqual(unavailable.exception.code, "storage_measurement_unavailable")

    def test_existing_provider_port_loses_authority_when_host_allowlist_is_revoked(self):
        approved = {"maily": True}
        ledger = SQLiteCustomerStorage(
            self.path,
            service_is_active=lambda account, service, provider: True,
            plugin_is_active=lambda plugin: plugin in self.plugins,
            plugin_port_is_approved=lambda plugin, key: approved.get(plugin) is True,
            account_is_active=lambda account: account in {"acct_a", "acct_b"},
            audit=lambda *args: None)
        port = ledger.for_plugin("maily")
        approved["maily"] = False
        with self.assertRaises(CustomerStorageError) as denied:
            port.record(resource_id="mail-a1", usage_bytes=5)
        self.assertEqual(denied.exception.code, "storage_port_not_approved")

    def _not_approved_ledger(self):
        return SQLiteCustomerStorage(
            self.path,
            service_is_active=lambda account, service, provider: True,
            plugin_is_active=lambda plugin: True,
            plugin_port_is_approved=lambda plugin, key: False,
            account_is_active=lambda account: True,
            audit=lambda *args: None)

    def test_gb_and_gib_are_distinct_and_validated(self):
        self.assertEqual(quota_bytes("50", "GB"), 50_000_000_000)
        self.assertEqual(quota_bytes("50", "GiB"), 53_687_091_200)
        with self.assertRaises(CustomerStorageError):
            quota_bytes("-1", "GB")
        with self.assertRaises(CustomerStorageError):
            quota_bytes("1", "TB")


if __name__ == "__main__":
    unittest.main()
