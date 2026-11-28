from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from flask import Flask, g

from core.audit_center import CoreAuditCenter, register_audit_center_routes
from core.contracts import (AuthorizationDecision, ClientContext, CoreServices, Identity,
                            PluginManifest)
from core.local_auth import LocalAuthStore
from core.plugin_audit import PluginAuditSink, install_request_correlation
from core.plugins import PluginManager, PluginSource


class PluginAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "standalone.sqlite3"
        self.store = LocalAuthStore(self.database)
        self.store.initialize_schema()
        self.identity = Identity("synthetic-user", "account-a", "client", True)
        self.context = ClientContext("account-a", "account-a")
        self.identity_service = SimpleNamespace(current_identity=lambda: self.identity)
        self.client_context = lambda: self.context

    def _sink(self, plugin_id="sql-manager"):
        return PluginAuditSink(plugin_id=plugin_id, sink=self.store,
                               identity=self.identity_service,
                               client_context=self.client_context)

    def test_plugin_manager_binds_audit_source_and_persists_hashes(self):
        services = CoreServices(
            identity=self.identity_service,
            authorization=SimpleNamespace(authorize=lambda _request: None),
            audit=self.store, client_context=self.client_context)
        app = Flask(__name__)
        manager = PluginManager(app, services, trusted_plugins=("sql-manager",),
                                csrf_protector=object())
        source = PluginSource(
            manifest=PluginManifest(name="sql-manager", version="1.0.0", entrypoint="x:y"),
            loader=lambda: None)
        scoped = manager._scoped_services(source)
        with self.assertRaises(AttributeError):
            _ = scoped._base
        with self.assertRaises(AttributeError):
            _ = scoped.audit._sink
        with app.test_request_context("/"):
            g.core_correlation_id = "a" * 32
            scoped.audit.emit("database.read", {
                "category": "authorization", "result": "allowed", "severity": "info",
                "reason_code": "allowed",
                "metadata": {"resource_type": "database", "operation": "view"},
            }, context=self.context)
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute(
                "SELECT event,actor_ref,result,stream,source_plugin,category,severity,"
                "account_ref,correlation_id,reason_code,metadata_json "
                "FROM standalone_auth_audit ORDER BY audit_id DESC LIMIT 1").fetchone()
        self.assertEqual(row[0], "sql-manager.database.read")
        self.assertEqual(row[1], hashlib.sha256(b"synthetic-user").hexdigest())
        self.assertEqual(row[2:8], ("allowed", "audit", "sql-manager", "authorization", "info",
                                    hashlib.sha256(b"account-a").hexdigest()[:24]))
        self.assertEqual(row[8:10], ("a" * 32, "allowed"))
        self.assertEqual(json.loads(row[10]), {"operation": "view", "resource_type": "database"})

    def test_plugin_sdk_event_reaches_admin_audit_center_end_to_end(self):
        services = CoreServices(
            identity=self.identity_service,
            authorization=SimpleNamespace(
                authorize=lambda _request: AuthorizationDecision(True)),
            audit=self.store, client_context=self.client_context)
        app = Flask("plugin-audit-e2e", template_folder=str(
            Path(__file__).parents[1] / "templates"))
        manager = PluginManager(app, services, trusted_plugins=("sql-manager",),
                                csrf_protector=SimpleNamespace(
                                    validate_current_request=lambda: True))

        class SyntheticPlugin:
            def register(self, context):
                from flask import Blueprint
                blueprint = Blueprint("synthetic_audit_plugin", __name__)

                @blueprint.get("/synthetic-audit")
                def emit_event():
                    context.services.audit.emit("sdk_probe", {
                        "category": "operations", "result": "recorded",
                        "severity": "info",
                        "metadata": {"resource_type": "database", "operation": "view"},
                    }, context=self.context)
                    return "recorded"

                self.context = ClientContext("account-a", "account-a")
                context.add_blueprint(blueprint, permission="sql-manager:view")

            def initialize(self, _context):
                pass

            def shutdown(self, _context):
                pass

        manifest = PluginManifest(
            name="sql-manager", version="1.0.0", entrypoint="synthetic:create_plugin",
            permissions=("sql-manager:view",))
        manager.discover([PluginSource(manifest=manifest, loader=SyntheticPlugin)])
        manager.activate(enabled={"sql-manager"})
        install_request_correlation(app)
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("CREATE TABLE core_accounts(id TEXT PRIMARY KEY,name TEXT NOT NULL)")
            db.execute("INSERT INTO core_accounts VALUES('account-a','Synthetic A')")
            db.commit()

        def connect():
            db = sqlite3.connect(self.database)
            db.row_factory = sqlite3.Row
            return db

        center = CoreAuditCenter(
            instance_root=self.root, administration_store=SimpleNamespace(_connect=connect),
            plugin_ids_provider=lambda: ("sql-manager",), retention_days=365,
            log_retention_days=30, ensure_indexes=False)
        app.extensions["47flare.standalone.root"] = True
        app.extensions["47flare.plugin_manager"] = SimpleNamespace(services=services)
        register_audit_center_routes(
            app, center, SimpleNamespace(_connect=connect),
            csrf=SimpleNamespace(token=lambda: "synthetic-csrf-token"))

        response = app.test_client().get("/synthetic-audit")
        self.assertEqual(response.status_code, 200)
        correlation_id = response.headers["X-Correlation-ID"]
        result = center.query({"plugin": "sql-manager", "correlation": correlation_id})
        self.assertEqual(len(result["events"]), 1)
        event = result["events"][0]
        self.assertEqual(event["event"], "sql-manager.sdk_probe")
        self.assertEqual(event["account_label"], "Synthetic A")

        self.identity = Identity("synthetic-admin", None, "superadmin", True)
        self.client_context = lambda: None
        page = app.test_client().get(
            "/dashboard/admin/logs-audit?plugin=sql-manager&correlation=" + correlation_id)
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"sql-manager.sdk_probe", page.data)

    def test_rejects_forged_source_account_actor_and_unknown_metadata(self):
        sink = self._sink()
        with self.assertRaises(ValueError):
            sink.emit("test", {"plugin_id": "other-plugin"})
        with self.assertRaises(ValueError):
            sink.emit("test", {"category": "operations"},
                      context=ClientContext("account-b", "account-b"))
        with self.assertRaises(ValueError):
            sink.emit("test", {"metadata": {"password": "must-not-persist"}})
        with self.assertRaises(ValueError):
            sink.emit("test", {"metadata": {"operation": "https://private.example/token"}})
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM standalone_auth_audit").fetchone()[0], 0)

    def test_superadmin_account_attribution_requires_host_resolved_context(self):
        admin_identity = SimpleNamespace(current_identity=lambda: Identity(
            "synthetic-admin", None, "superadmin", True))
        allowed_context = ClientContext("account-a", "account-a", delegated=True)
        sink = PluginAuditSink(
            plugin_id="servers-manager", sink=self.store, identity=admin_identity,
            client_context=lambda: None,
            account_context_resolver=lambda account_id: (
                allowed_context if account_id == "account-a" else None))
        sink.emit("hosting.read", {"category": "registry", "result": "allowed"},
                  context=allowed_context)
        with self.assertRaises(ValueError):
            sink.emit("hosting.read", {"category": "registry", "result": "allowed"},
                      context=ClientContext("account-b", "account-b", delegated=True))
        with closing(sqlite3.connect(self.database)) as db:
            account_ref = db.execute(
                "SELECT account_ref FROM standalone_auth_audit").fetchone()[0]
        self.assertEqual(account_ref, hashlib.sha256(b"account-a").hexdigest()[:24])

    def test_technical_log_is_separate_and_best_effort_api_is_distinct(self):
        sink = self._sink()
        self.assertTrue(sink.emit_log("provider.timeout", {
            "category": "operations", "result": "unavailable", "severity": "warning",
            "metadata": {"duration_ms": 2500, "service": "sql-manager.sql"},
        }))
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT stream,severity FROM standalone_auth_audit").fetchone()
        self.assertEqual(row, ("log", "warning"))

    def test_request_correlation_is_core_generated(self):
        app = Flask(__name__)
        install_request_correlation(app)

        @app.get("/probe")
        def probe():
            return "ok"

        response = app.test_client().get("/probe", headers={"X-Correlation-ID": "caller-value"})
        self.assertEqual(response.status_code, 200)
        self.assertRegex(response.headers["X-Correlation-ID"], r"^[a-f0-9]{32}$")
        self.assertNotEqual(response.headers["X-Correlation-ID"], "caller-value")

    def test_schema_v1_migrates_additively(self):
        old = self.root / "old.sqlite3"
        with closing(sqlite3.connect(old)) as db:
            db.execute("CREATE TABLE standalone_auth_audit(audit_id INTEGER PRIMARY KEY,"
                       "occurred_at TEXT NOT NULL,event TEXT NOT NULL,actor_ref TEXT NOT NULL,"
                       "result TEXT NOT NULL)")
            db.execute("INSERT INTO standalone_auth_audit VALUES(1,'2026-11-28T00:00:00+00:00',"
                       "'auth.login','actor','success')")
            db.execute("PRAGMA user_version=1")
            db.commit()
        LocalAuthStore(old).initialize_schema()
        with closing(sqlite3.connect(old)) as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(standalone_auth_audit)")}
            version = db.execute("PRAGMA user_version").fetchone()[0]
            preserved = db.execute("SELECT stream,source_plugin FROM standalone_auth_audit "
                                    "WHERE audit_id=1").fetchone()
        self.assertTrue({"stream", "source_plugin", "severity", "account_ref",
                         "correlation_id", "metadata_json"}.issubset(columns))
        self.assertEqual(version, 2)
        self.assertEqual(preserved, ("audit", None))

    def test_center_displays_plugin_event_and_filters_stream_severity(self):
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("CREATE TABLE core_accounts(id TEXT PRIMARY KEY,name TEXT NOT NULL)")
            db.execute("INSERT INTO core_accounts VALUES('account-a','Synthetic A')")
            db.commit()
        request_app = Flask("plugin-audit-event")
        with request_app.test_request_context("/"):
            g.core_correlation_id = "b" * 32
            self._sink().emit("database.changed", {
                "category": "operations", "result": "created", "severity": "warning",
                "reason_code": "issued", "metadata": {"resource_type": "database", "count": 1},
            }, context=self.context)
        def connect():
            db = sqlite3.connect(self.database)
            db.row_factory = sqlite3.Row
            return db
        center = CoreAuditCenter(
            instance_root=self.root, administration_store=SimpleNamespace(_connect=connect),
            plugin_ids_provider=lambda: (), retention_days=365, log_retention_days=30,
            ensure_indexes=False)
        event = center.query({"plugin": "sql-manager", "severity": "warning"})["events"][0]
        self.assertEqual(event["source"], "plugin")
        self.assertEqual(event["event"], "sql-manager.database.changed")
        self.assertEqual(event["account_label"], "Synthetic A")
        self.assertEqual(dict(event["details"])["Quantidade"], "1")
        self.assertEqual(center.query({"stream": "log"})["events"], ())
        filtered = center.query({"account": "account-a", "correlation": "b" * 32})
        self.assertEqual(len(filtered["events"]), 1)
        app = Flask(__name__, template_folder=str(Path(__file__).parents[1] / "templates"))
        app.extensions["47flare.standalone.root"] = True
        app.extensions["47flare.plugin_manager"] = SimpleNamespace(services=SimpleNamespace(
            identity=SimpleNamespace(current_identity=lambda: Identity("admin", None, "superadmin", True)),
            authorization=SimpleNamespace(authorize=lambda _request: AuthorizationDecision(True))))
        register_audit_center_routes(app, center, SimpleNamespace(_connect=connect),
                                     csrf=SimpleNamespace(token=lambda: "synthetic-csrf-token"))
        response = app.test_client().get(
            "/dashboard/admin/logs-audit?plugin=sql-manager&stream=audit&severity=warning")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"sql-manager.database.changed", response.data)
        self.assertIn("Auditoria".encode(), response.data)
        self.assertIn(b'class="dock"', response.data)
        self.assertIn(b'class="command-search"', response.data)

    def test_audit_and_technical_event_retention_are_independent(self):
        now = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
        with closing(sqlite3.connect(self.database)) as db:
            db.executemany(
                "INSERT INTO standalone_auth_audit(occurred_at,event,actor_ref,result,stream) "
                "VALUES(?,?,?,?,?)", [
                    ("2025-01-01T00:00:00+00:00", "sql-manager.old.audit", "a" * 64,
                     "recorded", "audit"),
                    ("2026-10-01T00:00:00+00:00", "sql-manager.old.log", "a" * 64,
                     "recorded", "log"),
                    ("2026-11-20T00:00:00+00:00", "sql-manager.recent.audit", "a" * 64,
                     "recorded", "audit"),
                ])
            db.commit()
        center = CoreAuditCenter(
            instance_root=self.root, administration_store=SimpleNamespace(
                _connect=lambda: self._connect_row_factory()),
            plugin_ids_provider=lambda: (), retention_days=365, log_retention_days=30,
            clock=lambda: now, ensure_indexes=False)
        removed = center.prune_expired(batch_size=10)
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute(
                "SELECT event FROM standalone_auth_audit WHERE event LIKE 'sql-manager.%' "
                "ORDER BY event").fetchall()
        self.assertEqual(removed, 2)
        self.assertEqual(rows, [("sql-manager.recent.audit",)])

    def _connect_row_factory(self):
        db = sqlite3.connect(self.database)
        db.row_factory = sqlite3.Row
        return db


if __name__ == "__main__":
    unittest.main()
