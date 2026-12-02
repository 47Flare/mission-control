from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from domain_watcher.assistant_actions import (
    DomainActionUnavailable, build_assistant_action_handlers,
)
from domain_watcher.contracts import Domain
from domain_watcher.monitor_admin import MonitorService
from domain_watcher.sqlite_store import SQLiteDomainWatcherStore


class _Resources:
    def __init__(self, rows):
        self.rows = dict(rows)
        self.reads = []

    def get(self, resource_id, *, permission, context=None):
        self.reads.append((resource_id, permission))
        row = self.rows.get(resource_id)
        if (row is None or (row.get("permission") != permission
                and permission not in row.get("permissions", ()))
                or context is None
                or row["resource"]["account_id"] != context.access_account_id):
            return None
        return SimpleNamespace(**row["resource"])

    def resolve_service_id(self, service_key, *, permission, context):
        return ("service-" + context.access_account_id[-1]
                if service_key == "domain-watcher.domains" else None)

    def discover(self, resource_type, *, permission, context, limit=100, service_id=None):
        visible = []
        for resource_id, row in self.rows.items():
            resource = row["resource"]
            if (resource["type"] == resource_type
                    and resource["account_id"] == context.access_account_id
                    and resource["service_id"] == service_id):
                item = self.get(resource_id, permission=permission, context=context)
                if item is not None:
                    visible.append(item)
        return tuple(visible[:limit])


class DomainWatcherAssistantActionsTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.store = SQLiteDomainWatcherStore(Path(self.temp.name) / "domains.sqlite3")
        now = datetime.now(timezone.utc)
        self.domain_a = Domain("domain-a", "a.example.test", "acct-a", False, True,
                                now, now, "customer_associated")
        self.domain_b = Domain("domain-b", "b.example.test", "acct-b", False, True,
                                now, now, "customer_associated")
        self.store.save_domain(self.domain_a)
        self.store.save_domain(self.domain_b)
        self.store.set_state("resource-domain:domain-a", {"resource_id": "res-a"})
        self.store.set_state("resource-domain:domain-b", {"resource_id": "res-b"})
        self.resources = _Resources({
            "res-a": {"permission": "domain-watcher:view", "resource": {
                "id": "res-a", "type": "domain", "account_id": "acct-a",
                "service_id": "service-a", "status": "active"},
                "permissions": ("domain-watcher:admin", "domain-watcher:manage")},
            "res-b": {"permission": "domain-watcher:view", "resource": {
                "id": "res-b", "type": "domain", "account_id": "acct-b",
                "service_id": "service-b", "status": "active"},
                "permissions": ("domain-watcher:admin", "domain-watcher:manage")},
            "res-edge-b": {"permission": "domain-watcher:view", "resource": {
                "id": "res-edge-b", "type": "domain", "account_id": "acct-b",
                "service_id": "service-b", "status": "active",
                "metadata": {"fqdn": "edge.example.test"}},
                "permissions": ("domain-watcher:admin", "domain-watcher:manage")},
        })
        self.client = SimpleNamespace(access_account_id="acct-a")
        self.services = SimpleNamespace(client_context=lambda: self.client)
        self.monitor_service = MonitorService(self.store)
        self.events = []
        self.handlers = build_assistant_action_handlers(
            repository=self.store, monitor_service=self.monitor_service,
            resources=self.resources, services=self.services,
            emit_event=lambda *args: self.events.append(args))

    def tearDown(self):
        self.temp.cleanup()

    def _invoke(self, action_id, parameters):
        return self.handlers[action_id](parameters, object(), self.client,
                                        parameters.get("domain_ref"),
                                        "test-idempotency-key-001")

    def test_domain_list_is_selected_account_only_and_registry_revalidated(self):
        result = self._invoke("domains.list", {"limit": 50})
        self.assertEqual([row["name"] for row in result["domains"]], ["a.example.test"])
        self.assertEqual(self.resources.reads, [("res-a", "domain-watcher:view")])

    def test_domain_get_requires_live_registry_binding(self):
        result = self._invoke("domain.get", {"domain_ref": "res-a"})
        self.assertEqual(result["name"], "a.example.test")
        with self.assertRaises(DomainActionUnavailable):
            self._invoke("domain.get", {"domain_ref": "res-b"})

    def test_domain_get_rejects_mismatched_envelope_and_parameter_refs(self):
        with self.assertRaises(DomainActionUnavailable):
            self.handlers["domain.get"](
                {"domain_ref": "res-a"}, object(), self.client,
                "res-b", "test-idempotency-key-001")

    def test_selected_account_switch_replaces_visible_domain_binding(self):
        self.client = SimpleNamespace(access_account_id="acct-b")
        result = self._invoke("domains.list", {"limit": 50})
        self.assertEqual([row["name"] for row in result["domains"]],
                         ["b.example.test", "edge.example.test"])
        self.assertIn(("res-b", "domain-watcher:view"), self.resources.reads)
        self.assertIn(("res-edge-b", "domain-watcher:view"), self.resources.reads)

    def test_account_edge_domain_is_read_from_registry_without_owner_db_mutation(self):
        self.client = SimpleNamespace(access_account_id="acct-b")
        before = self.store.get_domain("domain-a")
        result = self._invoke("domains.list", {"limit": 50})
        self.assertIn({"domain_ref": "res-edge-b", "name": "edge.example.test",
                       "status": "associated"}, result["domains"])
        detail = self.handlers["domain.get"](
            {"domain_ref": "res-edge-b"}, object(), self.client,
            "res-edge-b", "test-idempotency-key-001")
        self.assertEqual(detail, {"domain_ref": "res-edge-b",
                                  "name": "edge.example.test",
                                  "status": "associated"})
        self.assertEqual(self.store.get_domain("domain-a"), before)

    def test_registry_transfer_or_service_rebinding_invalidates_old_context(self):
        self.resources.rows["res-a"]["resource"].update(
            account_id="acct-b", service_id="service-b")
        with self.assertRaises(DomainActionUnavailable):
            self._invoke("domain.get", {"domain_ref": "res-a"})
        self.resources.rows["res-a"]["resource"].update(
            account_id="acct-a", service_id="service-b")
        with self.assertRaises(DomainActionUnavailable):
            self._invoke("domain.get", {"domain_ref": "res-a"})

    def test_monitor_create_uses_domain_derived_url_and_rechecks_manage(self):
        result = self._invoke("monitor.create", {
            "domain_ref": "res-a", "interval_seconds": 300,
        })
        monitor = self.store.list_monitors()[0]
        self.assertEqual(monitor.url, "https://a.example.test")
        self.assertEqual(monitor.interval_seconds, 300)
        self.assertTrue(result["created"])
        self.assertEqual(self.events[0][0], "domain_watcher.monitor.created")
        self.assertNotIn("url", result)

    def test_monitor_create_denied_when_manage_permission_is_revoked(self):
        self.resources.rows["res-a"]["permissions"] = ()
        with self.assertRaises(DomainActionUnavailable):
            self._invoke("monitor.create", {"domain_ref": "res-a"})
        self.assertEqual(self.store.list_monitors(), ())

    def test_monitor_read_is_domain_scoped(self):
        self.store.save_domain(self.domain_a)
        self.store.save_domain(self.domain_b)
        self.monitor_service.create("domain-a", "https://a.example.test")
        self.monitor_service.create("domain-b", "https://b.example.test")
        result = self._invoke("monitors.list", {})
        self.assertEqual([row["domain_ref"] for row in result["monitors"]], ["res-a"])
        self.assertEqual(result["monitors"][0]["last_state"], "unknown")

    def test_domain_association_uses_core_capability_without_selectors(self):
        calls = []
        self.client = SimpleNamespace(access_account_id="acct-a")

        class Capability:
            def apply(self, *args, **kwargs):
                calls.append((args, kwargs))
                return {"status": "associated"}

        result = self.handlers["domain.associate_account"](
            {"domain_ref": "res-a"}, object(), self.client,
            "res-a", "test-idempotency-key-001",
            resource_account_edge_command=Capability())
        self.assertEqual(result, {"status": "associated"})
        self.assertEqual(calls, [((), {})])
        self.assertEqual(self.resources.reads[-1],
                         ("res-a", "domain-watcher:admin"))
        self.assertEqual(self.events, [])

    def test_domain_association_fails_closed_without_live_admin_or_core_capability(self):
        calls = []
        self.client = SimpleNamespace(access_account_id="acct-a")
        self.resources.rows["res-a"]["permissions"] = ()
        with self.assertRaises(DomainActionUnavailable):
            self.handlers["domain.associate_account"](
                {"domain_ref": "res-a"}, object(), self.client,
                "res-a", "test-idempotency-key-001",
                resource_account_edge_command=SimpleNamespace(
                    apply=lambda: calls.append(True)))
        self.assertEqual(calls, [])
        self.resources.rows["res-a"]["permissions"] = (
            "domain-watcher:admin", "domain-watcher:manage")
        with self.assertRaises(DomainActionUnavailable):
            self.handlers["domain.associate_account"](
                {"domain_ref": "res-a"}, object(), self.client,
                "res-a", "test-idempotency-key-001")
        self.assertEqual(calls, [])

    def test_action_context_must_be_live_and_match_action(self):
        self.services.client_context = lambda: None
        with self.assertRaises(DomainActionUnavailable):
            self.handlers["domains.list"]({}, object(), self.client,
                                          None, "test-idempotency-key-001")


if __name__ == "__main__":
    unittest.main()
