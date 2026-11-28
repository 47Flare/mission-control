"""Synthetic tests for Maily's explicit Core customer-storage provider path."""
import unittest
from types import SimpleNamespace

from core.contracts import ClientContext
from maily.migrations import MIGRATIONS
from maily.services.customer_storage_provider import record_mailbox_measurements
from maily_core_test_host import MemoryPluginStorage


class Resources:
    def __init__(self, service_by_account=None):
        self.service_by_account = service_by_account or {
            "account-a": "service-a", "account-b": "service-b"}
        self.registry = {}

    def resolve_service_id(self, _key, *, permission, context=None):
        return self.service_by_account.get(context.access_account_id)

    def own_services(self, *, permission=None, context=None):
        service = self.service_by_account.get(context.access_account_id)
        return (({"id": service, "service_key": "maily.email"},) if service else ())

    def get(self, resource_id, *, permission, context=None):
        resource = self.registry.get(resource_id)
        if resource is None or resource.account_id != context.access_account_id:
            return None
        return resource

    def register(self, account_id, service_id, resource_type, external_ref, metadata):
        resource_id = "res-refreshed-" + external_ref
        resource = SimpleNamespace(
            id=resource_id, type=resource_type, provider_id="maily",
            account_id=account_id, service_id=service_id, status="active",
            revision=1, metadata=metadata)
        self.registry[resource_id] = resource
        return resource


class Entitlements:
    def limits_for_service(self, _key, *, permission, context=None):
        return {"storage": {"value": 3 * 1024**3, "unit": "bytes"}}


class StoragePort:
    def __init__(self):
        self.records = []

    def record(self, **values):
        self.records.append(values)
        return {"status": "recorded", "state": values["state"]}


class CustomerStorageMeasurementTests(unittest.TestCase):
    def setUp(self):
        self.storage = MemoryPluginStorage()
        self.storage.migrate(MIGRATIONS)
        self.port = StoragePort()
        self.resources = Resources()
        self.services = SimpleNamespace(
            customer_storage=self.port,
            resource_context=self.resources,
            plugin_storage=self.storage,
            entitlements=Entitlements(),
        )
        self.context_a = ClientContext("account-a", "account-a", False)
        self.context_b = ClientContext("account-b", "account-b", False)
        self._associate("account-a", "service-a", "a.example", "remote-a",
                        "a@example.test", "res-a-mailbox")
        self._associate("account-b", "service-b", "b.example", "remote-b",
                        "b@example.test", "res-b-mailbox")

    def _associate(self, account, service, domain, remote_id, address, resource_id,
                   *, active=True, registry_active=True):
        with self.storage.transaction() as db:
            db.execute("""INSERT INTO maily_domain_service_links
                (domain,account_id,service_id,resource_id,resource_revision,
                 created_at,association_id,state,registry_state)
                VALUES(?,?,?, ?,1,'now',?,'active','active')""",
                (domain, account, service, "res-domain-" + account,
                 "domain-" + account))
            db.execute("""INSERT INTO maily_mailbox_service_links
                (association_id,domain,remote_id,address,account_id,service_id,
                 resource_id,resource_revision,created_at,state,registry_state)
                VALUES(?,?,?,?,?,?,?,1,'now',?,?)""",
                ("mailbox-" + account, domain, remote_id, address, account,
                 service, resource_id, "active" if active else "revoked",
                 "active" if registry_active else "revoked"))
        self.resources.registry["res-domain-" + account] = SimpleNamespace(
            id="res-domain-" + account, type="maily.domain", provider_id="maily",
            account_id=account, service_id=service, status="active", revision=1,
            metadata={"domain": domain})
        self.resources.registry[resource_id] = SimpleNamespace(
            id=resource_id, type="maily.mailbox", provider_id="maily",
            account_id=account, service_id=service, status="active", revision=1,
            metadata={"domain": domain})

    def test_zero_usage_is_measured_and_published_for_canonical_id_only(self):
        report = record_mailbox_measurements(
            services=self.services, context=self.context_a, service_id="service-a",
            inventory={"accounts": [{"id": "remote-a", "domain": "a.example",
                                     "address": "a@example.test", "quota": 512 * 1024**2,
                                     "usedQuota": 0},
                                    {"id": "remote-b", "domain": "b.example",
                                     "address": "b@example.test", "usedQuota": 99}]},
            measured_at="2026-11-28T12:00:00+00:00")
        self.assertEqual(report["status"], "measured")
        self.assertEqual(report["recorded"], 1)
        self.assertEqual(self.port.records, [{
            "resource_id": "res-a-mailbox", "usage_bytes": 0,
            "assigned_bytes": 512 * 1024**2, "state": "measured",
            "measured_at": "2026-11-28T12:00:00+00:00",
        }])

    def test_missing_usage_is_unknown_never_zero(self):
        report = record_mailbox_measurements(
            services=self.services, context=self.context_a, service_id="service-a",
            inventory={"accounts": [{"id": "remote-a", "domain": "a.example",
                                     "address": "a@example.test"}]},
            measured_at="2026-11-28T12:00:00+00:00")
        self.assertEqual(report["status"], "unknown")
        self.assertEqual(self.port.records[0]["state"], "unavailable")
        self.assertIsNone(self.port.records[0]["usage_bytes"])

    def test_account_b_resources_are_never_submitted_from_account_a_context(self):
        report = record_mailbox_measurements(
            services=self.services, context=self.context_a, service_id="service-a",
            inventory={"accounts": [{"id": "remote-a", "domain": "a.example",
                                     "address": "a@example.test", "usedQuota": 12},
                                    {"id": "remote-b", "domain": "b.example",
                                     "address": "b@example.test", "usedQuota": 34}]})
        self.assertEqual(report["recorded"], 1)
        self.assertEqual([item["resource_id"] for item in self.port.records],
                         ["res-a-mailbox"])

    def test_revoked_maily_association_is_not_measured(self):
        with self.storage.transaction() as db:
            db.execute("UPDATE maily_mailbox_service_links SET state='revoked' "
                       "WHERE account_id='account-a'")
        report = record_mailbox_measurements(
            services=self.services, context=self.context_a, service_id="service-a",
            inventory={"accounts": []})
        self.assertEqual(report["status"], "no_resources")
        self.assertEqual(self.port.records, [])

    def test_changed_service_is_fail_closed(self):
        self.resources.service_by_account["account-a"] = "replacement-service"
        report = record_mailbox_measurements(
            services=self.services, context=self.context_a, service_id="service-a",
            inventory={"accounts": [{"id": "remote-a", "domain": "a.example",
                                     "address": "a@example.test", "usedQuota": 12}]})
        self.assertEqual(report["status"], "unavailable")
        self.assertEqual(report["reason_code"], "email_service_association_changed")
        self.assertEqual(self.port.records, [])

    def test_stale_registry_id_is_refreshed_from_existing_association(self):
        self.resources.registry.pop("res-a-mailbox")
        report = record_mailbox_measurements(
            services=self.services, context=self.context_a, service_id="service-a",
            inventory={"accounts": [{"id": "remote-a", "domain": "a.example",
                                     "address": "a@example.test", "quota": 512,
                                     "usedQuota": 0}]})
        self.assertEqual(report["status"], "measured")
        self.assertEqual(report["registry_refreshed"], 1)
        self.assertEqual(self.port.records[0]["resource_id"],
                         "res-refreshed-mailbox-account-a")
        with self.storage.transaction() as db:
            current = db.execute(
                "SELECT resource_id FROM maily_mailbox_service_links "
                "WHERE account_id='account-a'").fetchone()[0]
        self.assertEqual(current, self.port.records[0]["resource_id"])

    def test_registry_never_records_a_resource_outside_the_selected_account(self):
        self.resources.registry["res-a-mailbox"] = SimpleNamespace(
            id="res-a-mailbox", type="maily.mailbox", provider_id="maily",
            account_id="account-b", service_id="service-a", status="active",
            revision=1, metadata={"domain": "a.example"})
        report = record_mailbox_measurements(
            services=self.services, context=self.context_a, service_id="service-a",
            inventory={"accounts": [{"id": "remote-a", "domain": "a.example",
                                     "address": "a@example.test", "usedQuota": 0}]})
        self.assertEqual(report["status"], "measured")
        self.assertEqual(self.port.records[0]["resource_id"],
                         "res-refreshed-mailbox-account-a")
        self.assertNotEqual(self.port.records[0]["resource_id"], "res-a-mailbox")
        self.assertEqual(self.resources.registry[
            self.port.records[0]["resource_id"]].account_id, "account-a")


if __name__ == "__main__":
    unittest.main()
