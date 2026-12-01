from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from flask import Flask

from core.audit_center import CoreAuditCenter, register_audit_center_routes
from core.contracts import AuthorizationDecision, Identity


def _digest(value):
    return hashlib.sha256(value.encode()).hexdigest()[:24]


class _Store:
    def __init__(self, path):
        self.path = path

    def _connect(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        return db


class AuditCenterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.now = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
        self.core = self.root / "standalone.sqlite3"
        with closing(sqlite3.connect(self.core)) as db:
            db.executescript("""
                CREATE TABLE core_accounts(id TEXT PRIMARY KEY,name TEXT NOT NULL);
                CREATE TABLE core_admin_audit(id INTEGER PRIMARY KEY,occurred_at TEXT,
                    actor_id TEXT,event TEXT,entity_type TEXT,entity_id TEXT);
                CREATE TABLE standalone_auth_audit(audit_id INTEGER PRIMARY KEY,
                    occurred_at TEXT,event TEXT,actor_ref TEXT,result TEXT);
                INSERT INTO core_accounts VALUES('acct-a','Synthetic Account A');
            """)
        with closing(sqlite3.connect(self.root / "resource-authorizations.sqlite3")) as db:
            db.execute("""CREATE TABLE resource_authorization_audit(
                audit_id INTEGER PRIMARY KEY,occurred_at TEXT,actor_hash TEXT,account_hash TEXT,
                plugin_id TEXT,service_key TEXT,resource_type TEXT,resource_hash TEXT,
                operation TEXT,permission TEXT,result TEXT,reason TEXT)""")
            db.execute("INSERT INTO resource_authorization_audit VALUES(1,?,?,?,?,?,?,?,?,?,?,?)", (
                "2026-11-28T10:00:00+00:00", _digest("actor"), _digest("acct-a"),
                "sql-manager", "sql-manager.sql", "database", _digest("db-a"), "view",
                "sql-manager:view", "denied", "authorization_state_unavailable"))
            db.commit()
        with closing(sqlite3.connect(self.root / "resource-registry.sqlite3")) as db:
            db.execute("""CREATE TABLE core_resource_audit(id INTEGER PRIMARY KEY,
                occurred_at TEXT,actor_plugin TEXT,account_id TEXT,event TEXT,entity_id TEXT,
                permission TEXT,result_count INTEGER)""")
        with closing(sqlite3.connect(self.root / "application-gateway.sqlite3")) as db:
            db.execute("""CREATE TABLE gateway_auth_audit(id INTEGER PRIMARY KEY,
                occurred_at TEXT,gateway_id TEXT,target_id TEXT,subject_hash TEXT,
                account_hash TEXT,result TEXT,reason TEXT,method TEXT)""")
        with closing(sqlite3.connect(self.root / "plugin-state.sqlite")) as db:
            db.execute("""CREATE TABLE plugin_state_events(event_id INTEGER PRIMARY KEY,
                plugin_id TEXT,action TEXT,actor_id TEXT,request_id TEXT,created_at TEXT,
                result TEXT,applied_enabled INTEGER,error_code TEXT)""")
            db.execute("""INSERT INTO plugin_state_events VALUES(
                1,'sql-manager','enable','actor','req-123',
                '2026-11-28T09:00:00+00:00','applied',1,NULL)""")
            db.commit()
        self.center = CoreAuditCenter(
            instance_root=self.root, administration_store=_Store(self.core),
            plugin_ids_provider=lambda: ("sql-manager", "servers-manager"),
            clock=lambda: self.now, retention_days=365)

    def test_resource_authorization_reason_is_visible_without_raw_ids(self):
        result = self.center.query({"plugin": "sql-manager", "category": "authorization"})
        self.assertEqual(len(result["events"]), 1)
        event = result["events"][0]
        self.assertEqual(event["event"], "resource_authorization.revalidate")
        self.assertEqual(event["result"], "denied")
        details = dict(event["details"])
        self.assertEqual(details["Motivo"], "authorization_state_unavailable")
        self.assertEqual(details["Serviço"], "sql-manager.sql")
        self.assertEqual(details["Hash do recurso"], "sha256/24:" + _digest("db-a"))
        rendered = repr(event)
        for raw in ("acct-a", "db-a", "actor"):
            self.assertNotIn(raw, rendered)
        self.assertEqual(event["account_label"], "Synthetic Account A")
        self.assertIsNone(event["correlation_id"])

    def test_generic_revalidation_denial_is_classified_and_visible(self):
        with closing(sqlite3.connect(self.root / "resource-authorizations.sqlite3")) as db:
            db.execute("UPDATE resource_authorization_audit "
                       "SET reason='authorization_revalidation_denied' WHERE audit_id=1")
            db.commit()
        result = self.center.query({"plugin": "sql-manager", "category": "authorization"})
        self.assertEqual(len(result["events"]), 1)
        event = result["events"][0]
        self.assertEqual(event["event"], "resource_authorization.revalidate")
        self.assertEqual(event["result"], "denied")
        self.assertEqual(dict(event["details"])["Motivo"],
                         "authorization_revalidation_denied")

    def test_oauth_consent_reason_codes_are_visible_but_unknown_values_are_hidden(self):
        reason_codes = (
            "csrf_missing", "csrf_mismatch", "account_selection_empty",
            "account_selection_unavailable",
        )
        with closing(sqlite3.connect(self.core)) as db:
            db.execute("ALTER TABLE standalone_auth_audit ADD COLUMN reason_code TEXT")
            db.execute("ALTER TABLE standalone_auth_audit ADD COLUMN category TEXT")
            for index, reason in enumerate(reason_codes, start=1):
                db.execute(
                    "INSERT INTO standalone_auth_audit"
                    "(occurred_at,event,actor_ref,result,reason_code,category) "
                    "VALUES(?,?,?,?,?,?)",
                    (f"2026-11-28T10:00:0{index}+00:00", "oauth.consent",
                     "hashed-actor", "denied", reason, "authentication"),
                )
            db.execute(
                "INSERT INTO standalone_auth_audit"
                "(occurred_at,event,actor_ref,result,reason_code,category) "
                "VALUES(?,?,?,?,?,?)",
                ("2026-11-28T10:00:05+00:00", "oauth.consent", "hashed-actor",
                 "denied", "raw-csrf-value-must-not-appear", "authentication"),
            )
            db.commit()

        result = self.center.query({"category": "authentication"})
        events = [event for event in result["events"] if event["event"] == "oauth.consent"]
        reasons = [dict(event["details"]).get("Motivo") for event in events]
        for reason in reason_codes:
            self.assertIn(reason, reasons)
        self.assertNotIn("raw-csrf-value-must-not-appear", reasons)

    def test_oauth_diagnostic_is_durable_queryable_and_value_free(self):
        flow_id = "a" * 32
        metadata = {
            "oauth_stage": "http_response_built",
            "status_code": 302,
            "redirect_target": "loopback_callback",
            "redirect_path": "callback",
            "query_keys": "code,iss,state",
            "state_present": "true",
            "state_matches": "true",
            "issuer_present": "true",
            "issuer_matches": "true",
            "code_present": "true",
            "error_present": "false",
        }
        with closing(sqlite3.connect(self.core)) as db:
            for name, declaration in (
                    ("stream", "TEXT"), ("source_plugin", "TEXT"),
                    ("category", "TEXT"), ("severity", "TEXT"),
                    ("account_ref", "TEXT"), ("correlation_id", "TEXT"),
                    ("reason_code", "TEXT"), ("metadata_json", "TEXT")):
                db.execute(f"ALTER TABLE standalone_auth_audit ADD COLUMN {name} {declaration}")
            db.execute(
                "INSERT INTO standalone_auth_audit"
                "(occurred_at,event,actor_ref,result,stream,source_plugin,category,severity,"
                "correlation_id,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("2026-11-28T11:59:00+00:00", "auth.oauth_http_response_built",
                 "hashed-actor", "built", "audit", "mission-control-mcp",
                 "authentication", "info", flow_id, __import__("json").dumps(metadata)))
            db.commit()

        result = self.center.query({"correlation": flow_id})
        self.assertEqual(len(result["events"]), 1)
        event = result["events"][0]
        self.assertEqual(event["correlation_id"], flow_id)
        self.assertEqual(event["plugin_id"], "mission-control-mcp")
        details = dict(event["details"])
        self.assertEqual(details["Etapa OAuth"], "http_response_built")
        self.assertEqual(details["Código HTTP"], "302")
        self.assertEqual(details["Destino do redirect"], "loopback_callback")
        self.assertEqual(details["Parâmetros presentes"], "code,iss,state")
        for value in ("oauth-code-secret", "oauth-state-secret", "token-secret"):
            self.assertNotIn(value, repr(event))

    def test_account_filter_and_plugin_state_correlation(self):
        filtered = self.center.query({"account": "acct-a", "plugin": "sql-manager"})
        self.assertEqual(len(filtered["events"]), 1)
        by_correlation = self.center.query({"correlation": "req-123"})
        self.assertEqual(len(by_correlation["events"]), 1)
        self.assertEqual(by_correlation["events"][0]["category"], "plugin_lifecycle")
        self.assertEqual(by_correlation["events"][0]["correlation_id"], "req-123")

    def test_read_query_does_not_modify_audit_records(self):
        with closing(sqlite3.connect(self.root / "resource-authorizations.sqlite3")) as db:
            before = db.execute("SELECT COUNT(*) FROM resource_authorization_audit").fetchone()[0]
        self.center.query({})
        with closing(sqlite3.connect(self.root / "resource-authorizations.sqlite3")) as db:
            after = db.execute("SELECT COUNT(*) FROM resource_authorization_audit").fetchone()[0]
        self.assertEqual(before, after)

    def test_non_serving_composition_does_not_create_indexes(self):
        with closing(sqlite3.connect(self.core)) as db:
            db.execute("DROP INDEX IF EXISTS audit_center_core_admin_audit_time")
            db.commit()
        CoreAuditCenter(instance_root=self.root, administration_store=_Store(self.core),
                        plugin_ids_provider=lambda: (), clock=lambda: self.now,
                        ensure_indexes=False)
        with closing(sqlite3.connect(self.core)) as db:
            exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name=?",
                                ("audit_center_core_admin_audit_time",)).fetchone()
        self.assertIsNone(exists)

    def test_historical_plugin_event_is_visible_when_plugin_is_disabled(self):
        self.center.plugin_ids_provider = lambda: ()
        result = self.center.query({})
        event = next(item for item in result["events"]
                     if item["event"] == "plugin.state.enable")
        self.assertEqual(event["plugin_id"], "sql-manager")
        self.assertEqual(event["source"], "Core")
        self.assertEqual(result["source_status"]["plugin_state_events"], "available")
        self.assertIn("sql-manager", result["available_plugins"])
        filtered = self.center.query({"plugin": "sql-manager"})
        self.assertTrue(any(item["event"] == "plugin.state.enable"
                            for item in filtered["events"]))

    def test_pagination_is_bounded_and_ordered(self):
        with closing(sqlite3.connect(self.core)) as db:
            db.executemany("INSERT INTO core_admin_audit VALUES(?,?,?,?,?,?)", [
                (i, f"2026-11-27T{i % 24:02d}:00:00+00:00", "actor", "account.updated",
                 "account", "acct-a") for i in range(1, 61)])
            db.commit()
        first = self.center.query({"page": "1"})
        second = self.center.query({"page": "2"})
        self.assertEqual(len(first["events"]), 50)
        self.assertTrue(first["has_next"])
        self.assertEqual(len(second["events"]), 12)
        self.assertFalse(second["has_next"])
        last = self.center.query({"page": "20"})
        self.assertFalse(last["has_next"])

    def test_worker_retention_is_bounded_to_expired_core_audit(self):
        with closing(sqlite3.connect(self.core)) as db:
            db.executemany("INSERT INTO core_admin_audit VALUES(?,?,?,?,?,?)", [
                (100, "2024-01-01T00:00:00+00:00", "actor", "account.created", "account", "acct-a"),
                (101, "2026-11-27T00:00:00+00:00", "actor", "account.updated", "account", "acct-a"),
            ])
            db.commit()
        removed = self.center.prune_expired(batch_size=1)
        self.assertLessEqual(removed, 3)
        with closing(sqlite3.connect(self.core)) as db:
            rows = db.execute("SELECT id FROM core_admin_audit WHERE id IN (100,101)").fetchall()
        self.assertEqual(rows, [(101,)])

    def test_retention_prunes_old_plugin_state_events_but_keeps_state(self):
        with closing(sqlite3.connect(self.root / "plugin-state.sqlite")) as db:
            db.execute("""CREATE TABLE plugin_desired_state(
                plugin_id TEXT PRIMARY KEY,enabled INTEGER,revision INTEGER,updated_at TEXT)""")
            db.execute("INSERT INTO plugin_desired_state VALUES('sql-manager',1,3,'2026-11-28')")
            db.executemany("INSERT INTO plugin_state_events VALUES(?,?,?,?,?,?,?,?,?)", [
                (2,"sql-manager","enable","actor","old-request","2024-01-01T00:00:00+00:00","applied",1,None),
                (3,"sql-manager","disable","actor","recent-request","2026-11-27T00:00:00+00:00","applied",0,None),
            ])
            db.commit()
        self.center.prune_expired(batch_size=10)
        with closing(sqlite3.connect(self.root / "plugin-state.sqlite")) as db:
            events = db.execute("SELECT event_id FROM plugin_state_events ORDER BY event_id").fetchall()
            desired = db.execute("SELECT enabled,revision FROM plugin_desired_state").fetchone()
        self.assertEqual(events, [(1,), (3,)])
        self.assertEqual(desired, (1, 3))

    def test_dashboard_query_is_superadmin_only_and_no_store(self):
        app = Flask(__name__, template_folder=str(Path(__file__).parents[1] / "templates"))
        app.extensions["47flare.standalone.root"] = True
        identity = {"value": Identity("admin-id", None, "superadmin", True)}
        authz = SimpleNamespace(authorize=lambda _request: AuthorizationDecision(True))
        services = SimpleNamespace(identity=SimpleNamespace(
            current_identity=lambda: identity["value"]), authorization=authz)
        app.extensions["47flare.plugin_manager"] = SimpleNamespace(services=services)
        register_audit_center_routes(app, self.center, _Store(self.core))
        client = app.test_client()
        response = client.get("/dashboard/admin/logs-audit?plugin=sql-manager")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn(b"authorization_state_unavailable", response.data)
        self.assertIn(b"Eventos de auditoria", response.data)
        self.assertIn(b'data-label="Data e hora (UTC)"', response.data)
        self.assertIn(b"@media(max-width:640px)", response.data)
        self.assertIn(b".dock .mark img{width:68px;height:68px", response.data)
        identity["value"] = Identity("client-id", "acct-a", "client", True)
        denied = client.get("/dashboard/admin/logs-audit")
        self.assertEqual(denied.status_code, 403)


if __name__ == "__main__":
    unittest.main()
