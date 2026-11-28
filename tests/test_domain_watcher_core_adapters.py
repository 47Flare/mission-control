import unittest
from types import SimpleNamespace

from domain_watcher.core_adapters import CoreAccountDirectoryAdapter, SERVICE_KEY


class CoreAccountAdapterTests(unittest.TestCase):
    def setUp(self):
        self.identity = SimpleNamespace(authenticated=True, role="superadmin")
        self.identity_service = SimpleNamespace(current_identity=lambda: self.identity)
        self.contexts = {"acct-1": SimpleNamespace(access_account_id="acct-1")}
        self.resolved = []

        class Resources:
            def __init__(self, outer): self.outer = outer
            def resolve_service_id(self, key, *, permission=None, context=None):
                self.outer.resolved.append((key, permission, context))
                if key != SERVICE_KEY: return None
                if context is not None: return "svc-domainer-acct-1"
                return "svc-domainer-client" if permission == "domain-watcher:manage" else None

        self.directory = SimpleNamespace(list_active=lambda: ({"id": "acct-1", "name": "Demo"},))
        self.adapter = CoreAccountDirectoryAdapter(
            identity=self.identity_service,
            client_context=lambda: SimpleNamespace(access_account_id="acct-1"),
            account_directory=self.directory,
            account_context=lambda account_id: self.contexts.get(account_id),
            resources=Resources(self))

    def test_superadmin_account_validation_and_service_lookup_use_core_context(self):
        self.assertTrue(self.adapter.exists("acct-1"))
        self.assertFalse(self.adapter.exists("acct-404"))
        self.assertEqual(self.adapter.service_id("acct-1", "domain-watcher"),
                         "svc-domainer-acct-1")
        key, permission, context = self.resolved[-1]
        self.assertEqual(key, SERVICE_KEY)
        self.assertIsNone(permission)
        self.assertEqual(context.access_account_id, "acct-1")

    def test_client_service_lookup_uses_only_selected_account_and_declared_permission(self):
        self.identity.role = "client"
        self.assertEqual(self.adapter.service_id("acct-1", "domain-watcher"),
                         "svc-domainer-client")
        self.assertIsNone(self.adapter.service_id("acct-2", "domain-watcher"))
        self.assertEqual(self.resolved[-1][1], "domain-watcher:manage")
        self.assertIsNone(self.adapter.service_id("acct-1", "servers"))

    def test_account_directory_never_falls_back_to_local_account_data(self):
        self.assertEqual(self.adapter.list_active(), ({"id": "acct-1", "name": "Demo"},))

    def test_plugin_composes_official_storage_and_account_ports_without_private_bundle(self):
        from contextlib import contextmanager
        import sqlite3
        import tempfile
        from pathlib import Path
        from core.contracts import CoreConfig
        from core.plugins import PluginContext
        from domain_watcher.plugin import DomainWatcherPlugin

        class ScopedStorage:
            def __init__(self, path): self.path = path
            def connect(self):
                db = sqlite3.connect(self.path, isolation_level=None)
                db.row_factory = sqlite3.Row
                return db
            @contextmanager
            def transaction(self, mode="IMMEDIATE"):
                db = self.connect()
                try:
                    db.execute("BEGIN " + mode)
                    yield db
                    db.commit()
                except Exception:
                    db.rollback()
                    raise
                finally:
                    db.close()
            def migrate(self, migrations):
                db = self.connect()
                try:
                    db.execute("BEGIN EXCLUSIVE")
                    current = db.execute("PRAGMA user_version").fetchone()[0]
                    for version in range(current + 1, max(migrations) + 1):
                        migrations[version](db)
                        db.execute(f"PRAGMA user_version={version}")
                    db.commit()
                except Exception:
                    db.rollback()
                    raise
                finally:
                    db.close()

        with tempfile.TemporaryDirectory() as tmp:
            storage = ScopedStorage(str(Path(tmp) / "host-scoped.sqlite"))
            resources = SimpleNamespace(resolve_service_id=lambda *_args, **_kwargs: "svc-1")
            permissions = []
            stage = SimpleNamespace(blueprints=[], menus=[], permissions=[], assistant_actions={})
            dns = SimpleNamespace(txt_records=lambda _name: (), resolve=lambda _host: ())
            observability = SimpleNamespace(check_controls=lambda: True)
            services = SimpleNamespace(
                plugin_ports={"core.plugin_storage": storage, "domain-watcher": {
                    "dns": dns, "observability": observability},
                    "core.account_context": lambda _account_id: None,
                    "core.account_directory": SimpleNamespace(
                        list_active=lambda: ({"id": "acct-1", "name": "Demo"},))},
                identity=self.identity_service,
                client_context=lambda: SimpleNamespace(access_account_id="acct-1"),
                authorization=object(),
                audit=SimpleNamespace(emit=lambda *_args, **_kwargs: None,
                                      emit_log=lambda *_args, **_kwargs: True),
                resources=resources)
            context = PluginContext("domain-watcher", services, CoreConfig(), stage)
            registered_tasks = []
            context.register_periodic_task = lambda task_id, callback: registered_tasks.append(
                (task_id, callback))
            plugin = DomainWatcherPlugin()
            plugin.register(context)
            self.assertEqual([task_id for task_id, _ in registered_tasks], ["probe"])
            self.assertEqual(plugin._repositories_to_initialize[0].path, None)
            plugin.initialize(context)
            self.assertIs(registered_tasks[0][1].__self__, plugin)
            db = storage.connect()
            try:
                tables = {row[0] for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
            finally:
                db.close()
            self.assertTrue({"domains", "monitors", "event_outbox"} <= tables)
            self.assertEqual(permissions, [])
            plugin.shutdown(context)


if __name__ == "__main__":
    unittest.main()
