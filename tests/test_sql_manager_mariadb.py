import sys
import types
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import threading
import time
import unittest

from flare_sql_manager.mariadb import (MariaDBAdapter, MariaDBConfig,
                                       MariaDBAdapterProvider, MariaDBError,
                                       PyMySQLTransport)
from flare_sql_manager.signon_broker import CredentialBroker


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
        elif sql.startswith("SELECT GET_LOCK"):
            name, timeout = params
            lock = self.connection.transport.locks.setdefault(name, threading.Lock())
            acquired = lock.acquire(timeout=timeout)
            if acquired:
                self.connection.held_locks[name] = lock
            self.rows = [(1 if acquired else 0,)]
        elif sql.startswith("SELECT RELEASE_LOCK"):
            lock = self.connection.held_locks.pop(params[0], None)
            if lock:
                lock.release()
            self.rows = [(1 if lock else 0,)]
        elif "COUNT(*)" in sql and "information_schema.SCHEMATA" in sql:
            prefix = params[0]
            self.rows = [(sum(name.startswith(prefix) for name in self.connection.state),)]
        elif "COUNT(DISTINCT User)" in sql and "mysql.user" in sql:
            prefix, _same_prefix, host, _reserved_length, reserved_prefix = params
            self.rows = [(len({user for user, user_host in self.connection.transport.users
                               if user.startswith(prefix) and user_host == host
                               and not user.casefold().startswith(reserved_prefix.casefold())}),)]
        elif sql.startswith("SELECT User, Host FROM mysql.user"):
            prefix, _same_prefix, host, _reserved_length, reserved_prefix = params
            self.rows = sorted((user, user_host) for user, user_host in self.connection.transport.users
                               if user.startswith(prefix) and user_host == host
                               and not user.casefold().startswith(reserved_prefix.casefold()))
        elif sql.startswith("SELECT 1 FROM mysql.user"):
            self.rows = [(1,)] if params in self.connection.transport.users else []
        elif sql.startswith("SELECT ID FROM information_schema.PROCESSLIST WHERE USER=%s"):
            self.rows = [(process_id,) for process_id, user in
                         self.connection.transport.processlist.items()
                         if user == params[0]]
        elif sql.startswith("KILL CONNECTION "):
            process_id = int(sql.rsplit(" ", 1)[1])
            self.connection.transport.processlist.pop(process_id, None)
            self.rows = []
        elif sql.startswith("SHOW GRANTS FOR "):
            account = sql.split("`")
            username, host = account[1], account[3]
            user = self.connection.transport.users[(username, host)]
            self.rows = [(f"GRANT USAGE ON *.* TO `{username}`@`{host}`",)]
            for database, privileges in user["privileges"].items():
                self.rows.append((f"GRANT {', '.join(sorted(privileges))} ON `{database}`.* "
                                  f"TO `{username}`@`{host}`",))
        elif sql.startswith("SELECT Select_priv,") and "FROM mysql.user" in sql:
            username, host = params
            if (username, host) in self.connection.transport.users:
                self.rows = [("N",) * (sql.split("SELECT ", 1)[1].split(" FROM", 1)[0].count(",") + 1)]
            else:
                self.rows = []
        elif sql.startswith("SELECT 1 FROM mysql.") and "_priv" in sql:
            self.rows = []
        elif sql.startswith("SELECT Db, Grant_priv,") and "FROM mysql.db" in sql:
            username, host = params
            user = self.connection.transport.users.get((username, host))
            self.rows = []
            if user:
                for database, privileges in user["privileges"].items():
                    self.rows.append((database.replace("_", "\\_"), "N") + tuple(
                        "Y" if privilege in privileges else "N"
                        for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE",
                                          "CREATE", "DROP", "REFERENCES", "INDEX",
                                          "ALTER", "SHOW VIEW", "TRIGGER")))
        elif sql.startswith("SELECT 1 FROM information_schema.SCHEMATA"):
            self.rows = [(1,)] if params[0] in self.connection.state else []
        elif sql.startswith("SELECT PRIVILEGE_TYPE FROM information_schema.USER_PRIVILEGES"):
            self.rows = []
        elif sql.startswith("SELECT PRIVILEGE_TYPE, IS_GRANTABLE FROM information_schema.SCHEMA_PRIVILEGES"):
            grantee, database = params
            user, host = self.connection.transport.parse_grantee(grantee)
            privileges = self.connection.transport.users[(user, host)]["privileges"].get(database, set())
            self.rows = [(privilege, "NO") for privilege in sorted(privileges)]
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
        elif sql.startswith("CREATE USER "):
            username, host, password = params
            self.connection.transport.users[(username, host)] = {
                "password": password, "privileges": {}, "locked": False}
            self.rows = []
        elif sql.startswith("DROP USER "):
            username, host = params
            self.connection.transport.users.pop((username, host), None)
            self.rows = []
        elif sql.startswith("ALTER USER "):
            username, host, *extra = params
            if sql.endswith(" ACCOUNT LOCK"):
                self.connection.transport.users[(username, host)]["locked"] = True
            else:
                self.connection.transport.users[(username, host)]["password"] = extra[0]
            self.rows = []
        elif sql.startswith("GRANT "):
            username, host = params
            privileges = set(sql.split(" GRANT ", 1)[-1].split(" ON ", 1)[0].removeprefix("GRANT ").split(", "))
            database = (sql.split("`", 2)[1].replace("\\_", "_")
                        .replace("\\%", "%").replace("\\\\", "\\"))
            self.connection.transport.users[(username, host)]["privileges"].setdefault(database, set()).update(privileges)
            self.rows = []
        elif sql.startswith("REVOKE ALL PRIVILEGES ON "):
            username, host = params
            database = (sql.split("`", 2)[1].replace("\\_", "_")
                        .replace("\\%", "%").replace("\\\\", "\\"))
            self.connection.transport.users[(username, host)]["privileges"].pop(database, None)
            self.rows = []
        elif sql.startswith("REVOKE "):
            username, host = params
            privilege = sql.split(" ", 2)[1]
            database = (sql.split("`", 2)[1].replace("\\_", "_")
                        .replace("\\%", "%").replace("\\\\", "\\"))
            self.connection.transport.users[(username, host)]["privileges"].get(
                database, set()).discard(privilege)
            self.rows = []
        else:
            raise AssertionError(f"unexpected query: {sql}")

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)


class FakeConnection:
    def __init__(self, transport):
        self.transport = transport
        self.state = transport.state
        self.statements = []
        self.closed = False
        self.held_locks = {}

    def cursor(self):
        return FakeCursor(self)

    def close(self):
        for lock in self.held_locks.values():
            lock.release()
        self.held_locks.clear()
        self.closed = True


class FakeTransport:
    def __init__(self):
        self.state = {"acctadb_existing": 2048, "other_tenant": 99}
        self.users = {}
        self.locks = {}
        self.connections = []
        self.processlist = {}

    def open(self, config):
        connection = FakeConnection(self)
        self.connections.append(connection)
        return connection

    @staticmethod
    def parse_grantee(value):
        username, host = value[1:].split("'@'", 1)
        return username, host[:-1]


def config(**overrides):
    values = dict(server_id="srv-lab", host="db.lab.example", port=3306,
                  username="sql_manager", password="synthetic-only",
                  ca_file="C:/lab/ca.pem", database_prefix="acctadb_",
                  sql_user_prefix="acctausr_", sql_user_host="localhost",
                  max_databases=4, max_sql_users=4,
                  protected_databases=("acctadb_system",))
    values.update(overrides)
    return MariaDBConfig(**values)


class MariaDBAdapterTests(unittest.TestCase):
    def setUp(self):
        self.transport = FakeTransport()
        self.adapter = MariaDBAdapter(config(), self.transport, account_id="acct-a")

    def test_connectivity_and_metadata_queries(self):
        self.assertEqual(self.adapter.test_connection(), {
            "status": "ok", "server_id": "srv-lab",
            "tls_version": None, "tls_cipher": None,
        })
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

    def test_database_quota_is_enforced_before_ddl(self):
        limited = MariaDBAdapter(config(max_databases=1), self.transport,
                                 account_id="acct-a")
        with self.assertRaisesRegex(MariaDBError, "database_quota_reached"):
            limited.create_database("acctadb_new")
        self.assertNotIn("acctadb_new", self.transport.state)

    def test_sql_user_lifecycle_grants_and_prefix_isolation(self):
        adapter = self.adapter
        created = adapter.create_sql_user("acctausr_web", "synthetic-password-value")
        self.assertEqual(created["status"], "created")
        self.assertEqual(adapter.list_sql_users(), [
            {"username": "acctausr_web", "host": "localhost"}])
        granted = adapter.grant_database_access("acctausr_web", "acctadb_existing", ["SELECT", "INSERT"])
        self.assertEqual(set(granted["privileges"]), {"SELECT", "INSERT"})
        self.assertEqual(set(adapter.get_sql_user_privileges("acctausr_web", "acctadb_existing")["privileges"]),
                         {"SELECT", "INSERT"})
        adapter.set_database_privileges("acctausr_web", "acctadb_existing", ["SELECT"])
        self.assertEqual(adapter.get_sql_user_privileges("acctausr_web", "acctadb_existing")["privileges"],
                         ["SELECT"])
        adapter.revoke_database_access("acctausr_web", "acctadb_existing")
        self.assertEqual(adapter.get_sql_user_privileges("acctausr_web", "acctadb_existing")["privileges"], [])
        adapter.rotate_sql_password("acctausr_web", "rotated-synthetic-password")
        self.assertEqual(self.transport.users[("acctausr_web", "localhost")]["password"],
                         "rotated-synthetic-password")
        with self.assertRaisesRegex(MariaDBError, "sql_user_not_authorized"):
            adapter.delete_sql_user("acctbusr_foreign")
        self.assertIn(("acctausr_web", "localhost"), self.transport.users)
        adapter.delete_sql_user("acctausr_web")
        self.assertNotIn(("acctausr_web", "localhost"), self.transport.users)

    def test_signon_reserved_users_are_hidden_and_not_client_managed(self):
        temporary = "acctausr_pma" + "a" * 20
        limited = MariaDBAdapter(config(max_sql_users=1), self.transport,
                                 account_id="acct-a")
        limited.create_signon_user(temporary, "synthetic-temporary-password-value")
        limited.create_sql_user("acctausr_web", "synthetic-client-password-value")
        self.assertEqual(limited.list_sql_users(), [
            {"username": "acctausr_web", "host": "localhost"}])
        with self.assertRaisesRegex(MariaDBError, "sql_user_quota_reached"):
            limited.create_sql_user("acctausr_second", "synthetic-another-password")
        with self.assertRaisesRegex(MariaDBError, "temporary_sql_user_reserved"):
            limited.create_sql_user("acctausr_pma" + "b" * 20,
                                         "synthetic-client-password-value")
        with self.assertRaisesRegex(MariaDBError, "temporary_sql_user_reserved"):
            limited.delete_sql_user(temporary)
        with self.assertRaisesRegex(MariaDBError, "temporary_sql_user_reserved"):
            limited.rotate_sql_password(temporary, "synthetic-replacement-password")
        with self.assertRaisesRegex(MariaDBError, "temporary_sql_user_reserved"):
            limited.get_sql_user_privileges(temporary, "acctadb_existing")
        with self.assertRaisesRegex(MariaDBError, "temporary_sql_user_reserved"):
            limited.set_database_privileges(temporary, "acctadb_existing", ["SELECT"])
        with self.assertRaisesRegex(MariaDBError, "temporary_sql_user_required"):
            limited.set_signon_database_privileges("acctausr_web", "acctadb_existing", ["SELECT"])
        with self.assertRaisesRegex(MariaDBError, "temporary_sql_privilege_not_allowed"):
            limited.set_signon_database_privileges(temporary, "acctadb_existing", ["DROP"])
        limited.set_signon_database_privileges(temporary, "acctadb_existing", ["SELECT"])
        limited.set_signon_write_database_privileges(
            temporary, "acctadb_existing", ["SELECT", "CREATE", "INSERT", "UPDATE", "DELETE"])
        self.assertEqual(self.transport.users[(temporary, "localhost")]["privileges"][
            "acctadb_existing"], {"SELECT", "CREATE", "INSERT", "UPDATE", "DELETE"})
        with self.assertRaisesRegex(ValueError, "privilege_not_allowed"):
            limited.set_signon_write_database_privileges(
                temporary, "acctadb_existing", ["FILE"])
        self.assertEqual(self.transport.users[(temporary, "localhost")]["privileges"], {
            "acctadb_existing": {"SELECT", "CREATE", "INSERT", "UPDATE", "DELETE"},
        })
        self.assertIn((temporary, "localhost"), self.transport.users)

    def test_user_quota_and_policy_reject_global_privileges_and_other_hosts(self):
        limited = MariaDBAdapter(config(max_sql_users=1), self.transport,
                                 account_id="acct-a")
        limited.create_sql_user("acctausr_first", "synthetic-password-1")
        with self.assertRaisesRegex(MariaDBError, "sql_user_quota_reached"):
            limited.create_sql_user("acctausr_second", "synthetic-password-2")
        with self.assertRaisesRegex(ValueError, "privilege_not_allowed"):
            from flare_sql_manager.policy import validate_privileges
            validate_privileges(["ALL PRIVILEGES"])
        with self.assertRaisesRegex(ValueError, "sql_user_host_invalid"):
            config(sql_user_host="%")

    def test_account_specific_prefix_prevents_cross_account_user_edits(self):
        transport = FakeTransport()
        def account_config(account_id):
            if account_id == "account-a":
                return config(database_prefix="acctadb_a_", sql_user_prefix="acctausr_a_")
            return config(database_prefix="acctadb_b_", sql_user_prefix="acctausr_b_")
        provider = MariaDBAdapterProvider(account_config, lambda: transport)
        adapter_a = provider.for_account("account-a")
        adapter_b = provider.for_account("account-b")
        adapter_a.create_sql_user("acctausr_a_app", "synthetic-account-password")
        self.assertEqual(adapter_a.list_sql_users(), [
            {"username": "acctausr_a_app", "host": "localhost"}])
        self.assertEqual(adapter_b.list_sql_users(), [])
        with self.assertRaisesRegex(MariaDBError, "sql_user_not_authorized"):
            adapter_b.delete_sql_user("acctausr_a_app")
        self.assertIn(("acctausr_a_app", "localhost"), transport.users)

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
            def __init__(self, transport, tracker):
                super().__init__(transport)
                self.tracker = tracker

            def close(self):
                with self.tracker[0]:
                    self.tracker[1][0] -= 1

        class TrackingTransport:
            def __init__(self, tracker):
                self.tracker = tracker
                self.state, self.users, self.locks = {}, {}, {}

            def open(self, _config):
                with self.tracker[0]:
                    self.tracker[1][0] += 1
                    self.tracker[1][1] = max(self.tracker[1][1], self.tracker[1][0])
                time.sleep(0.04)
                return TrackingConnection(self, self.tracker)

        tracker = [threading.Lock(), [0, 0]]
        transport = TrackingTransport(tracker)
        provider = MariaDBAdapterProvider(lambda _account: config(max_concurrent=1),
                                          lambda: transport)
        adapters = [provider.for_account("acct-a"), provider.for_account("acct-a")]
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda adapter: adapter.test_connection(), adapters))
        self.assertEqual(tracker[1][1], 1)

    def test_concurrent_database_creates_cannot_exceed_quota(self):
        transport = FakeTransport()
        provider = MariaDBAdapterProvider(
            lambda _account: config(max_databases=2), lambda: transport)
        adapters = [provider.for_account("acct-a"), provider.for_account("acct-a")]
        names = ["acctadb_concurrent1", "acctadb_concurrent2"]

        def create(pair):
            adapter, name = pair
            try:
                adapter.create_database(name)
                return "created"
            except MariaDBError as exc:
                return exc.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(create, zip(adapters, names)))
        self.assertEqual(results.count("created"), 1, results)
        self.assertEqual(sum(name.startswith("acctadb_") for name in transport.state), 2)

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

    def test_invalid_sql_credentials_return_sanitized_auth_error(self):
        def connect(**_kwargs):
            raise RuntimeError(1045, "Access denied for synthetic password")

        previous = sys.modules.get("pymysql")
        sys.modules["pymysql"] = types.SimpleNamespace(connect=connect)
        try:
            with self.assertRaises(MariaDBError) as failure:
                PyMySQLTransport().open(config())
        finally:
            if previous is None:
                sys.modules.pop("pymysql", None)
            else:
                sys.modules["pymysql"] = previous
        self.assertEqual(failure.exception.code, "sql_authentication_failed")
        self.assertNotIn("synthetic", str(failure.exception))


class SignonBrokerMariaDBAdapterIntegrationTests(unittest.TestCase):
    def test_broker_can_grant_and_revoke_reserved_user_through_real_adapter(self):
        now = datetime.now(timezone.utc)
        transport = FakeTransport()
        transport.state["acctadb_demo"] = 0
        adapter = MariaDBAdapter(
            config(), transport, account_id="account-a")
        adapter.create_sql_user("acctausr_demo", "synthetic-source-password")
        adapter.grant_database_access("acctausr_demo", "acctadb_demo", ["SELECT"])

        class LeaseStorage:
            def __init__(self):
                self.rows = {}

            def create_pending(self, lease):
                self.rows[lease["lease_id"]] = dict(lease)

            def activate(self, lease_id):
                self.rows[lease_id]["state"] = "active"

            def set_state(self, lease_id, state):
                self.rows[lease_id]["state"] = state

            def get(self, lease_id):
                row = self.rows.get(lease_id)
                return dict(row) if row else None

            def active_for_session(self, session_ref):
                return tuple(dict(row) for row in self.rows.values()
                             if row["gateway_session_ref"] == session_ref
                             and row["state"] in {"pending", "active", "revoking"})

            def expired(self, current, limit):
                return tuple(dict(row) for row in self.rows.values()
                             if row["state"] in {"pending", "active", "revoking"}
                             and row["expires_at"] <= current)[:limit]

        class Provider:
            def for_server(self, account_id, server_id):
                if account_id != "account-a" or server_id != "srv-lab":
                    raise PermissionError("not owned")
                return adapter

        token = "R" * 48
        claims = {
            "plugin_id": "sql-manager", "service_key": "sql-manager.sql",
            "service_id": "service-a", "subject_id": "user-a",
            "account_id": "account-a", "resource_id": "resource-a",
            "resource_type": "database", "permission": "sql-manager:view",
            "gateway_session_ref": "S" * 48,
            "broker_claims_expires_at": (now + timedelta(seconds=5)).isoformat(),
            "gateway_session_expires_at": (now + timedelta(minutes=5)).isoformat(),
        }
        broker = CredentialBroker(
            receipt_redeemer=lambda receipt: claims if receipt == token else None,
            database_resolver=lambda account, resource, service: {
                "account_id": account, "resource_id": resource, "service_id": service,
                "resource_type": "database", "status": "active",
                "database_name": "acctadb_demo", "server_id": "srv-lab",
            },
            sql_provider=Provider(), storage=LeaseStorage(),
            audit=type("Audit", (), {"emit": lambda _self, _event, _fields: None})(),
            clock=lambda: now, lease_seconds=60, phpmyadmin_host="localhost",
        )

        lease = broker.issue(token, "acctausr_demo")
        temporary = lease["username"]
        self.assertRegex(temporary, r"^acctausr_pma[0-9a-f]{20}$")
        self.assertEqual(transport.users[(temporary, "localhost")]["privileges"], {
            "acctadb_demo": {"SELECT"},
        })
        self.assertNotIn(temporary, {row["username"] for row in adapter.list_sql_users()})
        with self.assertRaisesRegex(MariaDBError, "temporary_sql_user_reserved"):
            adapter.get_sql_user_privileges(temporary, "acctadb_demo")
        transport.processlist.update({101: temporary, 202: "unrelated_user"})
        self.assertTrue(broker.revoke_lease(lease["lease_id"]))
        self.assertNotIn((temporary, "localhost"), transport.users)
        self.assertEqual(transport.processlist, {202: "unrelated_user"})
        revoke_statements = transport.connections[-1].statements
        lock_index = next(index for index, (sql, _params) in enumerate(revoke_statements)
                          if sql.endswith(" ACCOUNT LOCK"))
        kill_index = next(index for index, (sql, _params) in enumerate(revoke_statements)
                          if sql.startswith("KILL CONNECTION "))
        self.assertLess(lock_index, kill_index)


if __name__ == "__main__":
    unittest.main()
