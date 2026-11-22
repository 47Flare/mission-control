from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from core.contracts import AuthorizationDecision, ClientContext, Identity
from core.sql_manager_port import SqlManagerHostPort, SqlManagerPortDenied


class _Identity:
    def __init__(self, role="client"):
        self.role = role

    def current_identity(self):
        return Identity("synthetic-user", None, self.role)


class _Authorization:
    def __init__(self):
        self.allowed = True
        self.requests = []

    def authorize(self, request):
        self.requests.append(request)
        return AuthorizationDecision(self.allowed)


class _Entitlements:
    def __init__(self):
        self.available = True
        self.calls = []

    def for_plugin(self, plugin_id, permissions):
        if plugin_id != "sql-manager" or "sql-manager:view" not in permissions:
            raise ValueError("scope_invalid")
        return self

    def limits_for_service(self, service_key, *, permission, context=None):
        self.calls.append((service_key, permission, context))
        if not self.available:
            raise PermissionError("revoked")
        return MappingProxyType({
            "databases": MappingProxyType({"unit": "count", "value": 3}),
            "sql_users": MappingProxyType({"unit": "count", "value": 3}),
        })


class _Adapter:
    def __init__(self, config):
        self.config = config


@dataclass(frozen=True)
class _MariaDBConfig:
    server_id: str
    host: str
    port: int
    username: str
    password: str = field(repr=False)
    ca_file: str = ""
    database_prefix: str = ""
    sql_user_prefix: str = ""
    sql_user_host: str = ""
    max_databases: int | None = None
    max_sql_users: int | None = None
    protected_databases: tuple[str, ...] = ()
    connect_timeout: int = 5
    read_timeout: int = 10
    write_timeout: int = 10
    max_concurrent: int = 4
    ssh: object | None = None


class _AdapterProvider:
    def __init__(self, resolver):
        self.resolver = resolver

    def for_server(self, account_id, server_id):
        ids = self.resolver.server_ids_for_account(account_id)
        if server_id not in ids:
            raise SqlManagerPortDenied("sql_server_not_authorized")
        return _Adapter(self.resolver.for_server(account_id, server_id))


class _Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, fields))


class SqlManagerHostPortTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sql-manager-port-")
        self.root = Path(self.temp.name)
        self.password = self.root / "sql-admin.secret"
        self.ca = self.root / "lab-ca.pem"
        self.password.write_text("synthetic-secret-not-for-output", encoding="utf-8")
        self.ca.write_text("synthetic CA", encoding="utf-8")
        self.payload = {
            "format": 1,
            "servers": {"lab-mariadb": {
                "host": "10.50.0.103", "port": 3306,
                "username": "sqlm_lab_admin",
                "password_file": str(self.password), "ca_file": str(self.ca),
            }},
            "accounts": {"acct-test-a": {
                "server_ids": ["lab-mariadb"],
                "database_prefix": "atlas_a_", "sql_user_prefix": "atlas_user_a_",
                "sql_user_host": "10.50.0.100", "max_databases": 3,
                "max_sql_users": 3, "protected_databases": [],
            }, "acct-test-b": {
                "server_ids": ["lab-mariadb"],
                "database_prefix": "atlas_b_", "sql_user_prefix": "atlas_user_b_",
                "sql_user_host": "10.50.0.100", "max_databases": 3,
                "max_sql_users": 3, "protected_databases": [],
            }},
        }
        self.config = self.root / "sql-manager-servers.json"
        self.write_config()
        self.identity = _Identity()
        self.authorization = _Authorization()
        self.entitlements = _Entitlements()
        self.active = True
        self.audit = _Audit()
        self.provider_factories = []
        self.gateway_readiness_calls = []

        def gateway_readiness(**values):
            self.gateway_readiness_calls.append(values)
            return True

        def make_provider(resolver):
            self.provider_factories.append(resolver)
            return _AdapterProvider(resolver)

        self.context = ClientContext("acct-test-a", "acct-test-a")
        self.port = SqlManagerHostPort(
            self.root, identity=self.identity,
            authorization=self.authorization,
            client_context=lambda: self.context,
            account_context_resolver=lambda account_id: ClientContext(
                account_id, account_id, delegated=True),
            service_id_resolver=lambda account_id, service_key, plugin_id:
                "svc-sql-test" if account_id.startswith("acct-test-") else None,
            service_is_active=lambda account_id, service_id, plugin_id: self.active,
            service_entitlements=self.entitlements,
            audit=self.audit,
            adapter_provider_factory=make_provider,
            mariadb_config_factory=_MariaDBConfig,
            gateway_target_ready=gateway_readiness)
        self.scoped = self.port.for_plugin(
            "sql-manager",
            ("sql-manager:view", "sql-manager:manage", "sql-manager:delete",
             "sql-manager:admin", "sql-manager:sql-write"),
            ("sql-manager.sql",))

    def test_plugin_scoping_defers_adapter_import_until_first_authorized_use(self):
        self.assertEqual(self.provider_factories, [])
        self.assertEqual(self.scoped.server_ids_for_account("acct-test-a"),
                         ("lab-mariadb",))
        self.assertEqual(self.provider_factories, [])
        self.scoped.for_server("acct-test-a", "lab-mariadb")
        self.assertEqual(len(self.provider_factories), 1)

    def tearDown(self):
        self.temp.cleanup()

    def write_config(self):
        self.config.write_text(json.dumps(self.payload), encoding="utf-8")

    def test_authorized_account_resolves_only_its_server_and_private_adapter(self):
        self.assertEqual(self.scoped.server_ids_for_account("acct-test-a"),
                         ("lab-mariadb",))
        adapter = self.scoped.for_server("acct-test-a", "lab-mariadb")
        self.assertEqual(adapter.config.server_id, "lab-mariadb")
        self.assertEqual(adapter.config.database_prefix, "atlas_a_")
        self.assertEqual(adapter.config.password, "synthetic-secret-not-for-output")
        self.assertNotIn(adapter.config.password, repr(adapter.config))
        self.assertTrue(self.audit.events)

    def test_client_cannot_resolve_another_account_even_with_known_id(self):
        with self.assertRaises(SqlManagerPortDenied):
            self.scoped.server_ids_for_account("acct-test-b")
        with self.assertRaises(SqlManagerPortDenied):
            self.scoped.for_server("acct-test-a", "unknown-server")

    def test_revocation_and_missing_package_entitlements_fail_closed_immediately(self):
        self.assertEqual(self.scoped.server_ids_for_account("acct-test-a"),
                         ("lab-mariadb",))
        self.active = False
        with self.assertRaises(SqlManagerPortDenied):
            self.scoped.for_server("acct-test-a", "lab-mariadb")
        self.active = True
        self.entitlements.available = False
        with self.assertRaises(SqlManagerPortDenied):
            self.scoped.server_ids_for_account("acct-test-a")

    def test_gateway_readiness_rechecks_account_server_entitlement_and_resource_callback(self):
        self.assertTrue(self.scoped.application_gateway_target_ready(
            target_id="sql-manager.database", account_id="acct-test-a",
            server_id="lab-mariadb", resource_id="db-resource-a"))
        self.assertEqual(self.gateway_readiness_calls[-1], {
            "target_id": "sql-manager.database", "account_id": "acct-test-a",
            "server_id": "lab-mariadb", "resource_id": "db-resource-a",
            "permission": "sql-manager:view"})
        self.assertTrue(self.scoped.application_gateway_target_ready(
            target_id="sql-manager.database.write", account_id="acct-test-a",
            server_id="lab-mariadb", resource_id="db-resource-a",
            permission="sql-manager:sql-write"))
        self.assertEqual(self.gateway_readiness_calls[-1]["permission"],
                         "sql-manager:sql-write")
        self.assertFalse(self.scoped.application_gateway_target_ready(
            target_id="sql-manager.database.write", account_id="acct-test-a",
            server_id="lab-mariadb", resource_id="db-resource-a",
            permission="sql-manager:admin"))

        self.active = False
        self.assertFalse(self.scoped.application_gateway_target_ready(
            target_id="sql-manager.database", account_id="acct-test-a",
            server_id="lab-mariadb", resource_id="db-resource-a"))
        self.active = True
        self.assertFalse(self.scoped.application_gateway_target_ready(
            target_id="sql-manager.database", account_id="acct-test-b",
            server_id="lab-mariadb", resource_id="db-resource-a"))

        self.scoped._host._gateway_target_ready = lambda **_values: False
        self.assertFalse(self.scoped.application_gateway_target_ready(
            target_id="sql-manager.database", account_id="acct-test-a",
            server_id="lab-mariadb", resource_id="db-resource-a"))

        self.scoped._host._gateway_target_ready = None
        self.assertFalse(self.scoped.application_gateway_target_ready(
            target_id="sql-manager.database", account_id="acct-test-a",
            server_id="lab-mariadb", resource_id="db-resource-a"))

    def test_superadmin_uses_delegated_account_context_and_still_checks_authorization(self):
        self.identity.role = "superadmin"
        self.context = None
        self.assertEqual(self.scoped.server_ids_for_account("acct-test-a"),
                         ("lab-mariadb",))
        self.assertTrue(self.authorization.requests[-1].client.delegated)
        self.authorization.allowed = False
        with self.assertRaises(SqlManagerPortDenied):
            self.scoped.server_ids_for_account("acct-test-a")

    def test_missing_config_public_endpoint_or_overlapping_account_namespace_denies(self):
        self.payload["servers"]["lab-mariadb"]["host"] = "8.8.8.8"
        self.write_config()
        with self.assertRaises(SqlManagerPortDenied):
            self.scoped.for_server("acct-test-a", "lab-mariadb")
        self.payload["servers"]["lab-mariadb"]["host"] = "10.50.0.103"
        self.payload["accounts"]["acct-test-b"]["database_prefix"] = "atlas_a_child_"
        self.write_config()
        with self.assertRaises(SqlManagerPortDenied):
            self.scoped.server_ids_for_account("acct-test-a")

    def test_wrong_plugin_or_missing_capability_cannot_receive_port(self):
        with self.assertRaises(ValueError):
            self.port.for_plugin("another-plugin", ("sql-manager:view",),
                                 ("sql-manager.sql",))
        with self.assertRaises(ValueError):
            self.port.for_plugin("sql-manager", ("sql-manager:view",), ())


if __name__ == "__main__":
    unittest.main()
