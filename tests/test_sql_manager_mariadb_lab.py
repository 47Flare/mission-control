"""Real DDL suite; only runs against an acknowledged loopback disposable server."""

import os
import secrets
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor

from flare_sql_manager.errors import MariaDBError
from flare_sql_manager.mariadb import MariaDBAdapter, MariaDBConfig


class MariaDBDisposableLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("SQL_MANAGER_LAB_ACK") != "discardable-loopback-only":
            raise unittest.SkipTest("no explicitly acknowledged disposable MariaDB lab configured")
        host = os.environ.get("SQL_MANAGER_LAB_HOST", "")
        if host not in {"localhost", "127.0.0.1", "::1"}:
            raise unittest.SkipTest("real destructive lab tests are restricted to loopback MariaDB")
        required = ("SQL_MANAGER_LAB_USER", "SQL_MANAGER_LAB_PASSWORD", "SQL_MANAGER_LAB_CA")
        if any(not os.environ.get(key) for key in required):
            raise unittest.SkipTest("disposable MariaDB lab credentials or TLS CA are not configured")
        cls.host = host
        cls.config = MariaDBConfig(
            server_id="loopback-disposable-lab", service_id="svc-loopback-lab", host=host,
            port=int(os.environ.get("SQL_MANAGER_LAB_PORT", "3306")),
            username=os.environ["SQL_MANAGER_LAB_USER"],
            password=os.environ["SQL_MANAGER_LAB_PASSWORD"],
            ca_file=os.environ["SQL_MANAGER_LAB_CA"],
            database_prefix="codex_lab_",
            sql_user_prefix="codex_lab_user_",
            sql_user_host="localhost",
            max_databases=20,
            max_sql_users=20,
        )
        cls.adapter = MariaDBAdapter(cls.config, account_id="disposable-loopback-lab")

    def adapter_for(self, account, db_prefix, user_prefix, *, max_databases=20,
                    max_sql_users=20):
        return MariaDBAdapter(MariaDBConfig(
            server_id=self.config.server_id, service_id=self.config.service_id, host=self.config.host,
            port=self.config.port, username=self.config.username,
            password=self.config.password, ca_file=self.config.ca_file,
            database_prefix=db_prefix, sql_user_prefix=user_prefix,
            sql_user_host="localhost", max_databases=max_databases,
            max_sql_users=max_sql_users,
        ), account_id=account)

    def test_real_tls_crud_grants_password_rotation_and_deletion(self):
        name = "codex_lab_" + uuid.uuid4().hex[:16]
        username = "codex_lab_user_" + uuid.uuid4().hex[:12]
        password = secrets.token_urlsafe(24)
        rotated = secrets.token_urlsafe(24)
        sibling_name = name.replace("_", "X")
        created_user = created_database = False
        created_sibling = False
        result = self.adapter.test_connection()
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["tls_version"].startswith("TLS"), result)
        self.assertTrue(result["tls_cipher"], result)
        try:
            created = self.adapter.create_database(name)
            created_database = True
            self._create_sibling_database(sibling_name)
            created_sibling = True
            self.assertEqual(created["name"], name)
            self.assertIn(name, {item["name"] for item in self.adapter.list_databases()})
            self.assertEqual(self.adapter.get_database_metadata(name)["server_id"],
                             "loopback-disposable-lab")
            self.adapter.create_sql_user(username, password)
            created_user = True
            self.adapter.grant_database_access(username, name, ["SELECT", "INSERT"])
            self._assert_grant_table_privileges(username, name, {"SELECT", "INSERT"})
            self.assertEqual(set(self.adapter.get_sql_user_privileges(username, name)["privileges"]),
                             {"SELECT", "INSERT"})
            self._assert_client_scope(username, password, name)
            self._assert_client_cannot_use(username, password, sibling_name)

            self.adapter.rotate_sql_password(username, rotated)
            self._assert_client_scope(username, rotated, name)
            self.adapter.set_database_privileges(username, name, ["SELECT"])
            self.assertEqual(self.adapter.get_sql_user_privileges(username, name)["privileges"],
                             ["SELECT"])
            self.adapter.revoke_database_access(username, name)
            self.assertEqual(self.adapter.get_sql_user_privileges(username, name)["privileges"], [])
            with self.assertRaises(Exception):
                self._assert_client_scope(username, rotated, name)
        finally:
            try:
                if created_user:
                    self.adapter.delete_sql_user(username)
            finally:
                try:
                    if created_database:
                        self.adapter.delete_database(name, confirm_name=name)
                finally:
                    if created_sibling:
                        self._drop_sibling_database(sibling_name)
        with self.assertRaises(MariaDBError):
            self.adapter.get_database_metadata(name)

    def test_real_database_and_user_quotas_are_atomic_under_concurrency(self):
        db_adapter = self.adapter_for("quota-db", "codex_lab_qdb_", "codex_lab_qu_",
                                      max_databases=1)
        user_adapter = self.adapter_for("quota-user", "codex_lab_qudb_", "codex_lab_quser_",
                                        max_sql_users=1)
        db_names = ["codex_lab_qdb_" + uuid.uuid4().hex[:12] for _ in range(2)]
        usernames = ["codex_lab_quser_" + uuid.uuid4().hex[:10] for _ in range(2)]

        def invoke(adapter, function, value):
            try:
                function(value)
                return "created"
            except MariaDBError as exc:
                return exc.code

        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                db_results = list(pool.map(lambda name: invoke(
                    db_adapter, db_adapter.create_database, name), db_names))
            self.assertEqual(db_results.count("created"), 1, db_results)
            with ThreadPoolExecutor(max_workers=2) as pool:
                user_results = list(pool.map(lambda name: invoke(
                    user_adapter, lambda value: user_adapter.create_sql_user(
                        value, secrets.token_urlsafe(24)), name), usernames))
            self.assertEqual(user_results.count("created"), 1, user_results)
        finally:
            for username in usernames:
                try:
                    user_adapter.delete_sql_user(username)
                except MariaDBError:
                    pass
            for name in db_names:
                try:
                    db_adapter.delete_database(name, confirm_name=name)
                except MariaDBError:
                    pass

    def test_account_prefix_isolation_and_recovery_after_post_create_failure(self):
        adapter_a = self.adapter_for("account-a", "codex_lab_a_", "codex_lab_user_a_")
        adapter_b = self.adapter_for("account-b", "codex_lab_b_", "codex_lab_user_b_")
        db_a = "codex_lab_a_" + uuid.uuid4().hex[:12]
        user_a = "codex_lab_user_a_" + uuid.uuid4().hex[:10]
        adapter_a.create_database(db_a)
        adapter_a.create_sql_user(user_a, secrets.token_urlsafe(24))
        try:
            self.assertEqual(adapter_b.list_databases(), [])
            self.assertEqual(adapter_b.list_sql_users(), [])
            with self.assertRaises(MariaDBError):
                adapter_b.delete_sql_user(user_a)
            with self.assertRaises(MariaDBError):
                adapter_b.delete_database(db_a, confirm_name=db_a)
            self.assertIn(user_a, {item["username"] for item in adapter_a.list_sql_users()})
        finally:
            adapter_a.delete_sql_user(user_a)
            adapter_a.delete_database(db_a, confirm_name=db_a)

        recovery_name = "codex_lab_" + uuid.uuid4().hex[:12]

        class FailOnceAfterCreate(MariaDBAdapter):
            failed = False

            def get_database_metadata(self, name):
                if not self.failed:
                    self.failed = True
                    raise RuntimeError("synthetic lost response after committed DDL")
                return super().get_database_metadata(name)

        recovery = FailOnceAfterCreate(self.config, account_id="recovery-lab")
        with self.assertRaisesRegex(RuntimeError, "lost response"):
            recovery.create_database(recovery_name)
        try:
            # Reconcile by reading before any retry; the committed database is visible.
            self.assertIn(recovery_name, {item["name"] for item in self.adapter.list_databases()})
            self.assertEqual(recovery.get_database_metadata(recovery_name)["name"], recovery_name)
        finally:
            recovery.delete_database(recovery_name, confirm_name=recovery_name)

    def _assert_client_scope(self, username, password, database):
        import pymysql
        connection = pymysql.connect(
            host=self.host, port=self.config.port, user=username, password=password,
            connect_timeout=3, read_timeout=5, write_timeout=5,
            ssl_ca=self.config.ca_file, ssl_verify_cert=True, ssl_verify_identity=True,
            autocommit=True,
        )
        try:
            with connection.cursor() as cursor:
                cursor.execute(f"USE `{database}`")
                cursor.execute("SELECT 1")
                self.assertEqual(cursor.fetchone(), (1,))
        finally:
            connection.close()

    def _assert_client_cannot_use(self, username, password, database):
        import pymysql
        connection = pymysql.connect(
            host=self.host, port=self.config.port, user=username, password=password,
            connect_timeout=3, read_timeout=5, write_timeout=5,
            ssl_ca=self.config.ca_file, ssl_verify_cert=True, ssl_verify_identity=True,
            autocommit=True,
        )
        try:
            with connection.cursor() as cursor:
                with self.assertRaises(pymysql.err.OperationalError):
                    cursor.execute(f"USE `{database}`")
        finally:
            connection.close()

    def _create_sibling_database(self, database):
        import pymysql
        connection = pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root",
                                     autocommit=True)
        try:
            with connection.cursor() as cursor:
                cursor.execute(f"CREATE DATABASE `{database}`")
        finally:
            connection.close()

    def _drop_sibling_database(self, database):
        import pymysql
        connection = pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root",
                                     autocommit=True)
        try:
            with connection.cursor() as cursor:
                cursor.execute(f"DROP DATABASE IF EXISTS `{database}`")
        finally:
            connection.close()

    def _assert_admin_sees_schema_grants(self, username, database, expected):
        import pymysql
        connection = pymysql.connect(
            unix_socket="/run/mysqld/mysqld.sock", user="root", autocommit=True,
        )
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT GRANTEE, PRIVILEGE_TYPE FROM information_schema.SCHEMA_PRIVILEGES "
                    "WHERE TABLE_SCHEMA=%s", (database,))
                rows = cursor.fetchall()
            matching = {(row[0], row[1]) for row in rows
                        if row[0] == f"'{username}'@'localhost'"}
            self.assertEqual({row[1] for row in matching}, expected, rows)
        finally:
            connection.close()

    def _assert_grant_table_privileges(self, username, database, expected):
        import pymysql
        connection = pymysql.connect(
            unix_socket="/run/mysqld/mysqld.sock", user="root", autocommit=True,
        )
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT Select_priv, Insert_priv, Update_priv, Delete_priv, "
                    "Create_priv, Drop_priv, References_priv, Index_priv, Alter_priv, "
                    "Show_view_priv, Trigger_priv FROM mysql.db WHERE User=%s AND Host=%s "
                    "AND Db=%s", (username, "localhost", database.replace("_", "\\_")))
                row = cursor.fetchone()
            columns = ("SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP",
                       "REFERENCES", "INDEX", "ALTER", "SHOW VIEW", "TRIGGER")
            actual = {privilege for privilege, value in zip(columns, row or ())
                      if str(value).upper() == "Y"}
            self.assertEqual(actual, expected, row)
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
