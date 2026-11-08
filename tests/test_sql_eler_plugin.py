from pathlib import Path
import importlib
import sys
import tempfile
import unittest
from unittest.mock import Mock
from flask import Flask

from plugins.sql_eler import load_plugin
from plugins.sql_eler.audit import CoreAuditAdapter
from plugins.sql_eler.authorization import CoreAuthorizationAdapter
from plugins.sql_eler.config import PluginConfig, build_provider
from plugins.sql_eler.database_provider import (
    MariaDBAdapterFactory, MariaDBCredentials, ProviderConfigurationError,
    ProviderUnavailable,
)
from plugins.sql_eler.database_read_service import AuthorizationRequired
from plugins.sql_eler.queries import ReadPageRequest
from plugins.sql_eler.sql_read_adapter import FakeReadOnlySqlAdapter, InvalidIdentifier


DB_A = "a" * 32
DB_B = "b" * 32


class FakeCoreAPI:
    api_version = "1.1"

    def __init__(self):
        self.allowed = True
        self.active_database = DB_A
        self.audit_events = []
        self.resolves = []

    def resolve_database_access(self, database_id):
        self.resolves.append(database_id)
        if not self.allowed or database_id != self.active_database:
            return None
        return {
            "actor_id": "actor-synthetic",
            "account_id": "account-owner",
            "hosting_id": "hosting-synthetic",
            "database_id": database_id,
            "access_client_id": "account-delegate",
            "delegated": True,
            "server_id": "server-lab",
            "schema_name": "synthetic_schema",
            "superadmin": False,
        }

    def authorize_database_access(self, context):
        return self.allowed and context.resource_id == self.active_database

    def record_database_audit(self, event):
        self.audit_events.append(dict(event))


def fake_factory(_context):
    return FakeReadOnlySqlAdapter({"synthetic_rows": {
        "columns": [{"name": "id", "type": "INTEGER", "primary_key": True}],
        "rows": [{"id": 7}],
    }})


class PluginIndependenceTests(unittest.TestCase):
    def test_manifest_and_enabled_synthetic_plugin_load_without_route_registration(self):
        app = Flask(__name__)
        core = FakeCoreAPI()
        routes_before = {str(rule) for rule in app.url_map.iter_rules()}
        plugin = load_plugin(core, PluginConfig(enabled=True, provider="synthetic"),
                             synthetic_factory=fake_factory)
        self.assertTrue(plugin.enabled)
        self.assertEqual(plugin.manifest["id"], "org.47flare.database-manager")
        self.assertEqual(plugin.manifest["version"], "1.0.0")
        self.assertIn("databases.view", {p["id"] for p in plugin.manifest["permissions"]})
        self.assertEqual(plugin.manifest["menus"][0]["permission"], "databases.view")
        self.assertEqual(plugin.manifest["configuration"]["provider"]["default"], "disabled")
        self.assertEqual(plugin.manifest["dependencies"]["other_plugins"], [])
        self.assertEqual({str(rule) for rule in app.url_map.iter_rules()}, routes_before)
        context = plugin.authorization.resolve(DB_A)
        self.assertTrue(context.delegated)
        self.assertEqual(plugin.service.list_tables(context), ("synthetic_rows",))
        self.assertEqual(plugin.service.read_page(context, "synthetic_rows"), ({"id": 7},))
        self.assertEqual([event["result"] for event in core.audit_events], ["success", "success"])
        self.assertTrue(all("sql" not in event and "rows" not in event
                            and "credentials" not in event for event in core.audit_events))

        with self.assertRaises(ValueError):
            plugin.create_lab_blueprint(lambda: context, enabled=False)
        blueprint = plugin.create_lab_blueprint(lambda: context, enabled=True)
        app.config["FLAREBO_LAB"] = "1"
        app.register_blueprint(blueprint, url_prefix="/lab/sql")
        response = app.test_client().get("/lab/sql/tables")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["tables"], ["synthetic_rows"])
        asset = app.test_client().get("/lab/sql/assets/lab_database_browser.js")
        self.assertEqual(asset.status_code, 200)
        response.close()
        asset.close()

    def test_disabled_by_default_and_provider_absent(self):
        before = "pymysql" in sys.modules
        plugin = load_plugin()
        self.assertFalse(plugin.enabled)
        self.assertIsNone(plugin.service)
        self.assertEqual(plugin.manifest["routes"]["automatic_registration"], False)
        self.assertEqual("pymysql" in sys.modules, before)
        provider = build_provider(PluginConfig())
        with self.assertRaises(ProviderUnavailable):
            provider.open(object())
        with self.assertRaises(ProviderUnavailable):
            build_provider(PluginConfig(enabled=True, provider="synthetic")).open(object())
        with self.assertRaises(ProviderConfigurationError):
            build_provider(PluginConfig(enabled=True, provider="mariadb", mariadb_enabled=True))

    def test_mariadb_unavailable_and_tls_failure_are_controlled(self):
        core = FakeCoreAPI()
        config = PluginConfig(enabled=True, provider="mariadb", mariadb_enabled=True)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            credentials = root / "credentials.cnf"
            ca = root / "ca.crt"
            credentials.write_text(
                "[client]\nhost=db.invalid\nport=3306\nuser=reader\npassword=synthetic-only\n",
                encoding="utf-8",
            )
            ca.write_text("synthetic-ca", encoding="utf-8")
            kwargs_seen = {}

            def tls_failure(**kwargs):
                kwargs_seen.update(kwargs)
                raise OSError("synthetic connection failure")

            plugin = load_plugin(
                core, config, credential_files={"server-lab": credentials},
                ca_files={"server-lab": ca}, permission_check=lambda *_a, **_k: True,
                connector=tls_failure,
            )
            context = plugin.authorization.resolve(DB_A)
            with self.assertRaises(ProviderUnavailable):
                plugin.provider.open(context)
            self.assertIs(kwargs_seen["ssl_disabled"], False)
            self.assertIs(kwargs_seen["ssl_verify_cert"], True)
            self.assertIs(kwargs_seen["ssl_verify_identity"], True)
            self.assertEqual(kwargs_seen["ssl_ca"], str(ca))

    def test_missing_driver_fails_closed_without_connection(self):
        from unittest.mock import patch
        credentials = MariaDBCredentials("db.invalid", 3306, "reader", "synthetic", "/ca")
        factory = MariaDBAdapterFactory(lambda _server: credentials)
        context = type("Context", (), {"server_id": "lab", "sql_database": "schema_lab"})()
        real_import = __import__

        def without_pymysql(name, *args, **kwargs):
            if name == "pymysql":
                raise ImportError("synthetic missing driver")
            return real_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=without_pymysql):
            with self.assertRaises(ProviderUnavailable):
                factory(context)

    def test_delegated_access_is_revalidated_and_revocation_discards_results(self):
        core = FakeCoreAPI()
        opened = []

        def revoke_after_read(_context):
            adapter = fake_factory(_context)
            original = adapter.list_tables

            def list_tables():
                result = original()
                core.allowed = False
                opened.append(True)
                return result

            adapter.list_tables = list_tables
            return adapter

        plugin = load_plugin(core, PluginConfig(enabled=True, provider="synthetic"),
                             synthetic_factory=revoke_after_read)
        context = plugin.authorization.resolve(DB_A)
        with self.assertRaises(AuthorizationRequired) as caught:
            plugin.service.list_tables(context)
        self.assertEqual(type(caught.exception).__name__, "AuthorizationRevoked")
        self.assertEqual(opened, [True])
        self.assertEqual(core.audit_events[-1]["result"], "revoked")
        self.assertTrue(all("rows" not in event and "sql" not in event
                            for event in core.audit_events))
        with self.assertRaises(AuthorizationRequired):
            plugin.authorization.resolve(DB_B)

    def test_core_api_version_and_context_fail_closed(self):
        core = FakeCoreAPI()
        adapter = CoreAuthorizationAdapter(core)
        context = adapter.resolve(DB_A)
        self.assertTrue(adapter(context))
        core.active_database = DB_B
        self.assertFalse(adapter(context))
        core.api_version = "2.0"
        with self.assertRaises(ValueError):
            load_plugin(core, PluginConfig(enabled=True, provider="synthetic"),
                        synthetic_factory=fake_factory)

    def test_account_and_database_isolation_are_owned_by_core_contract(self):
        class TwoTenantCore(FakeCoreAPI):
            def __init__(self):
                super().__init__()
                self.current_account = "account-a"
                self.records = {
                    DB_A: ("account-a", "hosting-a", "schema_a"),
                    DB_B: ("account-b", "hosting-b", "schema_b"),
                }

            def resolve_database_access(self, database_id):
                record = self.records.get(database_id)
                if record is None or record[0] != self.current_account:
                    return None
                owner, hosting, schema = record
                return {
                    "actor_id": "actor-" + owner,
                    "account_id": owner,
                    "hosting_id": hosting,
                    "database_id": database_id,
                    "access_client_id": owner,
                    "delegated": False,
                    "server_id": "server-lab",
                    "schema_name": schema,
                    "superadmin": False,
                }

            def authorize_database_access(self, context):
                record = self.records.get(context.resource_id)
                return bool(record and record[0] == self.current_account
                            and context.account_id == record[0]
                            and context.hosting_id == record[1]
                            and context.schema_name == record[2])

        core = TwoTenantCore()
        adapter = CoreAuthorizationAdapter(core)
        account_a = adapter.resolve(DB_A)
        with self.assertRaises(Exception):
            adapter.resolve(DB_B)
        core.current_account = "account-b"
        account_b = adapter.resolve(DB_B)
        self.assertEqual(account_a.schema_name, "schema_a")
        self.assertEqual(account_b.schema_name, "schema_b")
        self.assertFalse(adapter(account_a))

    def test_structured_request_rejects_sql_and_bad_identifiers(self):
        valid = ReadPageRequest("synthetic_rows", ("id",), 0, 1)
        self.assertEqual(valid.limit, 1)
        with self.assertRaises(InvalidIdentifier):
            ReadPageRequest("rows;DROP_TABLE", ("id",))
        with self.assertRaises(InvalidIdentifier):
            ReadPageRequest("rows", ["id"])

    def test_audit_allowlist_drops_sql_credentials_and_result_payloads(self):
        sink = Mock()
        audit = CoreAuditAdapter(sink)
        audit({"actor_id": "actor", "account_id": "account", "hosting_id": "hosting",
               "database_id": DB_A, "operation": "read_page", "result": "success",
               "sql": "sensitive", "password": "synthetic", "rows": [{"id": 1}]})
        event = sink.call_args.args[0]
        self.assertEqual(set(event), {
            "module", "actor_id", "account_id", "hosting_id", "database_id",
            "operation", "result", "occurred_at",
        })
        self.assertEqual(event["module"], "database_manager")
        self.assertNotIn("sensitive", repr(event))
        with self.assertRaises(ValueError):
            audit({"actor_id": "actor", "account_id": "account", "hosting_id": "hosting",
                   "database_id": DB_A, "operation": "execute_sql", "result": "success"})

    def test_package_import_has_no_core_plugin_or_network_side_effects(self):
        root = Path(__file__).resolve().parents[1]
        package_parent = str(root / "plugins")
        sys.path.insert(0, package_parent)
        before = set(sys.modules)
        try:
            importlib.invalidate_caches()
            package = importlib.import_module("sql_eler")
        finally:
            sys.path.remove(package_parent)
        self.assertTrue(callable(package.load_plugin))
        imported = set(sys.modules) - before
        forbidden = {"auth", "clients", "databases", "file_manager",
                     "email_manager", "agent", "pymysql", "flask"}
        self.assertFalse(imported & forbidden)
        self.assertFalse(any(name.startswith("plugins.")
                             and not name.startswith("plugins.sql_eler")
                             for name in imported))


if __name__ == "__main__":
    unittest.main()
