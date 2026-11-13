import sys
import types
from concurrent.futures import ThreadPoolExecutor
import threading
import time
import unittest

from flare_sql_manager.mariadb import (MariaDBAdapter, MariaDBConfig,
                                       MariaDBAdapterProvider, MariaDBError,
                                       PyMySQLTransport)


class FakeCursor:
    def __init__(self, connection):
        self.connection = connection
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def execute(self, sql, params=None):
        self.connection.statements.append((sql, params))
        if sql == "SELECT 1":
            self.rows = [(1,)]
        elif "FROM information_schema.SCHEMATA" in sql and sql.startswith("SELECT SCHEMA_NAME"):
            if "WHERE SCHEMA_NAME=%s" in sql:
                name = params[0]
                self.rows = [(name,)] if name in self.connection.state else []
            elif "WHERE LEFT" in sql:
                prefix = params[0]
                self.rows = [(name,) for name in sorted(self.connection.state) if name.startswith(prefix)]
        elif "FROM information_schema.TABLES" in sql:
            name = params[0]
            self.rows = [(1, self.connection.state.get(name, 0))]
        elif sql.startswith("CREATE DATABASE "):
            name = sql.split("`", 2)[1]
            self.connection.state[name] = 0
            self.rows = []
        elif sql.startswith("DROP DATABASE "):
            name = sql.split("`", 2)[1]
            self.connection.state.pop(name, None)
            self.rows = []
        else:
            raise AssertionError(f"unexpected query: {sql}")

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)


class FakeConnection:
    def __init__(self, state):
        self.state = state
        self.statements = []
        self.closed = False

    def cursor(self):
        return FakeCursor(self)

    def close(self):
        self.closed = True


class FakeTransport:
    def __init__(self):
        self.state = {"acctadb_existing": 2048, "other_tenant": 99}
        self.connections = []

    def open(self, config):
        connection = FakeConnection(self.state)
        self.connections.append(connection)
        return connection


def config(**overrides):
    values = dict(server_id="srv-lab", host="db.lab.example", port=3306,
                  username="sql_manager", password="synthetic-only",
                  ca_file="C:/lab/ca.pem", database_prefix="acctadb_",
                  protected_databases=("acctadb_system",))
    values.update(overrides)
    return MariaDBConfig(**values)


class MariaDBAdapterTests(unittest.TestCase):
    def setUp(self):
        self.transport = FakeTransport()
        self.adapter = MariaDBAdapter(config(), self.transport)

    def test_connectivity_and_metadata_queries(self):
        self.assertEqual(self.adapter.test_connection(), {"status": "ok", "server_id": "srv-lab"})
        metadata = self.adapter.get_database_metadata("acctadb_existing")
        self.assertEqual(metadata["bytes_used"], 2048)
        self.assertTrue(metadata["usage_measurable"])
        self.assertTrue(self.transport.connections[-1].closed)

    def test_listing_returns_only_database_prefix_scope(self):
        items = self.adapter.list_databases()
        self.assertEqual([item["name"] for item in items], ["acctadb_existing"])
        self.assertNotIn("other_tenant", {item["name"] for item in items})

    def test_create_and_confirmed_delete(self):
        created = self.adapter.create_database("acctadb_new")
        self.assertEqual(created["server_id"], "srv-lab")
        with self.assertRaises(MariaDBError) as failure:
            self.adapter.delete_database("acctadb_new", confirm_name="wrong")
        self.assertEqual(failure.exception.code, "explicit_name_confirmation_required")
        self.assertIn("acctadb_new", self.transport.state)
        self.adapter.delete_database("acctadb_new", confirm_name="acctadb_new")
        self.assertNotIn("acctadb_new", self.transport.state)

    def test_protected_and_foreign_databases_are_refused(self):
        with self.assertRaises(MariaDBError):
            self.adapter.delete_database("acctadb_system", confirm_name="acctadb_system")
        with self.assertRaises(MariaDBError):
            self.adapter.create_database("other_tenant")
        with self.assertRaises(ValueError):
            self.adapter.get_database_metadata("bad; DROP DATABASE x")

    def test_config_requires_tls_and_non_root_management_user(self):
        self.assertNotIn("synthetic-only", repr(config()))
        with self.assertRaisesRegex(ValueError, "least_privileged"):
            config(username="root")
        with self.assertRaisesRegex(ValueError, "tls_ca"):
            config(ca_file="")

    def test_transport_errors_do_not_echo_credentials(self):
        class FailingTransport:
            def open(self, _config):
                raise RuntimeError("synthetic-only")

        with self.assertRaises(MariaDBError) as failure:
            MariaDBAdapter(config(), FailingTransport()).test_connection()
        self.assertEqual(str(failure.exception), "sql_operation_failed")
        self.assertNotIn("synthetic-only", str(failure.exception))

    def test_provider_shares_concurrency_limit_across_request_adapters(self):
        class TrackingConnection(FakeConnection):
            def __init__(self, state, tracker):
                super().__init__(state)
                self.tracker = tracker

            def close(self):
                with self.tracker[0]:
                    self.tracker[1][0] -= 1

        class TrackingTransport:
            def __init__(self, tracker):
                self.tracker = tracker

            def open(self, _config):
                with self.tracker[0]:
                    self.tracker[1][0] += 1
                    self.tracker[1][1] = max(self.tracker[1][1], self.tracker[1][0])
                time.sleep(0.04)
                return TrackingConnection({}, self.tracker)

        tracker = [threading.Lock(), [0, 0]]
        transport = TrackingTransport(tracker)
        provider = MariaDBAdapterProvider(lambda _account: config(max_concurrent=1),
                                          lambda: transport)
        adapters = [provider.for_account("acct-a"), provider.for_account("acct-a")]
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda adapter: adapter.test_connection(), adapters))
        self.assertEqual(tracker[1][1], 1)

    def test_transport_requests_mandatory_certificate_and_identity_validation(self):
        observed = {}

        def connect(**kwargs):
            observed.update(kwargs)
            return object()

        previous = sys.modules.get("pymysql")
        sys.modules["pymysql"] = types.SimpleNamespace(connect=connect)
        try:
            PyMySQLTransport().open(config())
        finally:
            if previous is None:
                sys.modules.pop("pymysql", None)
            else:
                sys.modules["pymysql"] = previous
        self.assertTrue(observed["ssl_verify_cert"])
        self.assertTrue(observed["ssl_verify_identity"])
        self.assertEqual(observed["ssl_ca"], "C:/lab/ca.pem")
        self.assertEqual(observed["connect_timeout"], 5)
        self.assertEqual(observed["read_timeout"], 10)
        self.assertEqual(observed["write_timeout"], 10)
        self.assertNotIn("database", observed)


if __name__ == "__main__":
    unittest.main()
