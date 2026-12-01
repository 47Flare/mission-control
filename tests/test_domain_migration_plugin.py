from datetime import datetime, timezone
from types import SimpleNamespace
import tempfile
from pathlib import Path
import unittest

from flask import Flask

from core.contracts import CoreConfig
from domain_watcher.plugin import DomainWatcherPlugin
from domain_watcher.sqlite_store import SQLiteDomainWatcherStore
from domain_watcher.contracts import Domain
from domain_watcher_fakes import AccountDirectory, Controls, DNS, Events, Transport
from test_domain_migration_adapter import OPERATION_ID, FakeMigrationPort


class TestClock:
    def now(self): return datetime(2026, 12, 1, tzinfo=timezone.utc)


class Audit:
    def emit(self, *_args, **_kwargs): return None
    def emit_log(self, *_args, **_kwargs): return True


def build_plugin(repository, identity, migration_port):
    bundle = {"repository": repository, "monitor_repository": repository,
        "clock": TestClock(), "dns": DNS(), "transport": Transport(),
        "observability": Controls(), "account_directory": AccountDirectory()}
    services = SimpleNamespace(plugin_ports={"domain-watcher": bundle},
        identity=SimpleNamespace(current_identity=lambda: identity), audit=Audit(),
        authorization=object())
    services.plugin_ports["core.domain_migration"] = migration_port
    stage = SimpleNamespace(blueprints=[], menus=[], permissions=[])
    context = SimpleNamespace(name="domain-watcher", services=services,
        resources=None, config=CoreConfig().for_plugin("domain-watcher"),
        add_blueprint=lambda bp, **options: stage.blueprints.append((bp, {
            key: value for key, value in options.items()
            if key not in {"permission", "policies"}}, options.get("permission"),
            options.get("policies", {}))),
        add_permission=stage.permissions.append,
        add_menu_item=stage.menus.append)
    plugin = DomainWatcherPlugin()
    plugin.register(context)
    app = Flask("domain-migration-test")
    app.secret_key = "synthetic-test-secret"
    blueprint, options, _, _ = stage.blueprints[0]
    app.register_blueprint(blueprint, **options)
    return plugin, context, stage, app


class DomainMigrationPluginTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SQLiteDomainWatcherStore(Path(self.temp.name) / "plugin.sqlite3")
        self.identity = SimpleNamespace(authenticated=True, role="superadmin",
            account_id=None, subject_id="synthetic-admin")
        self.port = FakeMigrationPort()
        self.plugin, self.context, self.stage, self.app = build_plugin(
            self.store, self.identity, self.port)
        self.client = self.app.test_client()

    def tearDown(self): self.temp.cleanup()

    def test_freeze_endpoint_acknowledges_and_rejects_domain_mutations(self):
        frozen = self.client.post("/domain-watcher/admin/migration/freeze",
            json={"operation_id": OPERATION_ID})
        self.assertEqual(frozen.status_code, 200)
        self.assertEqual(frozen.json["writer"], {"state": "frozen",
                                                   "operation_id": OPERATION_ID})
        self.assertEqual(self.port.acknowledgements, [(OPERATION_ID, "frozen")])
        blocked = self.client.post("/domain-watcher/admin/domains",
            json={"domain": "blocked.example.test"})
        self.assertEqual(blocked.status_code, 423)
        self.assertEqual(blocked.json["error"], "domain_migration_writer_frozen")

    def test_worker_monitoring_remains_available_during_ownership_freeze(self):
        self.store.save_domain(__import__("domain_watcher.contracts", fromlist=["Domain"]).Domain(
            "domain-a", "monitor.example.test", "acct-a", False, True,
            datetime(2026, 12, 1, tzinfo=timezone.utc), datetime(2026, 12, 1, tzinfo=timezone.utc),
            "customer_associated"))
        from domain_watcher.contracts import Monitor
        self.store.save_monitor(Monitor("monitor-a", "domain-a",
            "https://monitor.example.test/", 60, 10, 200, 399, True))
        self.client.post("/domain-watcher/admin/migration/freeze",
            json={"operation_id": OPERATION_ID})
        response = self.client.post("/domain-watcher/admin/monitor/run-once")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self.store.results("monitor-a")), 1)

    def test_unfreeze_route_requires_confirmation_and_acknowledges_before_resume(self):
        self.client.post("/domain-watcher/admin/migration/freeze",
            json={"operation_id": OPERATION_ID})
        invalid = self.client.post("/domain-watcher/admin/migration/unfreeze",
            json={"operation_id": OPERATION_ID, "confirmation": "wrong"})
        self.assertEqual(invalid.status_code, 409)
        self.assertEqual(self.store.get_state("domain-migration:writer-state")["state"], "frozen")
        response = self.client.post("/domain-watcher/admin/migration/unfreeze",
            json={"operation_id": OPERATION_ID,
                  "confirmation": "UNFREEZE_DOMAIN_WRITER"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.port.acknowledgements,
            [(OPERATION_ID, "frozen"), (OPERATION_ID, "unfrozen")])
        self.assertEqual(response.json["writer"]["state"], "unfrozen")

    def test_dry_run_requires_frozen_operation_and_never_reports_parity(self):
        response = self.client.post("/domain-watcher/admin/migration/dry-run",
            json={"operation_id": OPERATION_ID, "snapshot_id": "dms_" + "b" * 32})
        self.assertEqual(response.status_code, 409)
        self.client.post("/domain-watcher/admin/migration/freeze",
            json={"operation_id": OPERATION_ID})
        result = self.client.post("/domain-watcher/admin/migration/dry-run",
            json={"operation_id": OPERATION_ID, "snapshot_id": "dms_" + "b" * 32})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json["parity"], "planned_only_not_reported")
        self.assertFalse(result.json["cutover_authorized"])
        self.assertEqual(self.port.parity_calls, [])

    def test_only_superadmin_can_use_migration_routes(self):
        self.context.services.identity.current_identity = lambda: SimpleNamespace(
            authenticated=True, role="client", account_id="acct-a", subject_id="client-a")
        response = self.client.get("/domain-watcher/admin/migration/status")
        self.assertEqual(response.status_code, 403)
        policies = self.stage.blueprints[0][3]
        self.assertEqual(policies["migration_freeze"], {"POST": "domain-watcher:admin"})
        self.assertEqual(policies["migration_dry_run"], {"POST": "domain-watcher:admin"})

    def test_missing_host_port_does_not_break_normal_plugin_registration(self):
        self.context.services.plugin_ports.pop("core.domain_migration")
        new_plugin = DomainWatcherPlugin()
        new_plugin.register(self.context)
        self.assertIsNone(new_plugin._migration_adapter)

    def test_domainer_home_supports_admin_search_and_account_filter(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        self.store.save_domain(Domain("domain-a", "alpha.example.test", "acct1", False,
            True, now, now, "customer_associated"))
        self.store.save_domain(Domain("domain-b", "beta.example.test", "acct2", False,
            True, now, now, "customer_associated"))
        directory = self.context.services.plugin_ports["domain-watcher"]["account_directory"]
        directory.set_service("acct1", "domain-watcher", "svc-a")
        directory.set_service("acct2", "domain-watcher", "svc-b")
        response = self.client.get("/domain-watcher/?q=alpha&account_id=acct1&visibility=all")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("Domainer — Domínios", body)
        self.assertIn("alpha.example.test", body)
        self.assertNotIn("beta.example.test", body)
        self.assertIn('name="account_id"', body)
        self.assertIn('class="dock"', body)

    def test_client_home_never_shows_another_account_domain(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        self.store.save_domain(Domain("domain-a", "alpha.example.test", "acct-a", False,
            True, now, now, "customer_associated"))
        self.store.save_domain(Domain("domain-b", "beta.example.test", "acct-b", False,
            True, now, now, "customer_associated"))
        self.context.services.identity.current_identity = lambda: SimpleNamespace(
            authenticated=True, role="client", account_id=None, subject_id="synthetic-client")
        self.context.services.client_context = lambda: SimpleNamespace(access_account_id="acct-a")
        response = self.client.get("/domain-watcher/?visibility=all")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("alpha.example.test", body)
        self.assertNotIn("beta.example.test", body)


if __name__ == "__main__": unittest.main()
