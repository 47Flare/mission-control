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

    def get(self, resource_id, *, permission):
        self.reads.append((resource_id, permission))
        row = self.rows.get(resource_id)
        if row is None or row.get("permission") != permission:
            return None
        return SimpleNamespace(**row["resource"])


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
                "service_id": "service-a", "status": "active"}},
            "res-b": {"permission": "domain-watcher:view", "resource": {
                "id": "res-b", "type": "domain", "account_id": "acct-b",
                "service_id": "service-b", "status": "active"}},
        })
        self.allowed_permissions = {"domain-watcher:view", "domain-watcher:manage"}
        self.allowed_services = {"service-a"}
        self.context = SimpleNamespace(
            plugin_id="domain-watcher", action_id="domain-watcher.domains.list",
            client=SimpleNamespace(access_account_id="acct-a"),
            service_id="service-a", resource_refs=(("domain", "res-a"),),
            identity=SimpleNamespace(role="client"),
            authorize_permission=lambda permission, service_id: (
                permission in self.allowed_permissions and service_id in self.allowed_services))
        self.services = SimpleNamespace(assistant_action_context=self.context)
        self.monitor_service = MonitorService(self.store)
        self.events = []
        self.handlers = build_assistant_action_handlers(
            repository=self.store, monitor_service=self.monitor_service,
            resources=self.resources, services=self.services,
            emit_event=lambda *args: self.events.append(args))

    def tearDown(self):
        self.temp.cleanup()

    def _invoke(self, action_id, parameters):
        self.context.action_id = "domain-watcher." + action_id
        return self.handlers[action_id](parameters, object(), self.context.client,
                                        None, "test-idempotency-key-001")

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
        self.context.action_id = "domain-watcher.domain.get"
        with self.assertRaises(DomainActionUnavailable):
            self.handlers["domain.get"](
                {"domain_ref": "res-a"}, object(), self.context.client,
                "res-b", "test-idempotency-key-001")

    def test_selected_account_switch_replaces_visible_domain_binding(self):
        self.context.client = SimpleNamespace(access_account_id="acct-b")
        self.context.service_id = "service-b"
        self.context.resource_refs = (("domain", "res-b"),)
        self.allowed_services = {"service-b"}
        result = self._invoke("domains.list", {"limit": 50})
        self.assertEqual([row["name"] for row in result["domains"]], ["b.example.test"])
        self.assertEqual(self.resources.reads[-1], ("res-b", "domain-watcher:view"))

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
        self.allowed_permissions.remove("domain-watcher:manage")
        with self.assertRaises(DomainActionUnavailable):
            self._invoke("monitor.create", {"domain_ref": "res-a"})
        self.assertEqual(self.store.list_monitors(), ())

    def test_monitor_read_is_domain_scoped(self):
        self.store.save_domain(self.domain_a)
        self.store.save_domain(self.domain_b)
        self.monitor_service.create("domain-a", "https://a.example.test")
        self.monitor_service.create("domain-b", "https://b.example.test")
        self.context.resource_refs = (("domain", "res-a"),)
        result = self._invoke("monitors.list", {})
        self.assertEqual([row["domain_ref"] for row in result["monitors"]], ["res-a"])
        self.assertEqual(result["monitors"][0]["last_state"], "unknown")

    def test_action_context_must_be_live_and_match_action(self):
        self.context.action_id = "domain-watcher.domain.get"
        with self.assertRaises(DomainActionUnavailable):
            self.handlers["domains.list"]({}, object(), self.context.client,
                                          None, "test-idempotency-key-001")


if __name__ == "__main__":
    unittest.main()
