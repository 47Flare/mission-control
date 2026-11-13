"""Opt-in destructive checks; target must be a loopback disposable MariaDB."""

import os
import secrets
import unittest
import uuid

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
        cls.adapter = MariaDBAdapter(MariaDBConfig(
            server_id="loopback-disposable-lab", host=host,
            port=int(os.environ.get("SQL_MANAGER_LAB_PORT", "3306")),
            username=os.environ["SQL_MANAGER_LAB_USER"],
            password=os.environ["SQL_MANAGER_LAB_PASSWORD"],
            ca_file=os.environ["SQL_MANAGER_LAB_CA"],
            database_prefix="codex_lab_",
            sql_user_prefix="codex_lab_user_",
            sql_user_host="localhost",
            max_databases=10,
            max_sql_users=10,
        ), account_id="disposable-loopback-lab")

    def test_real_connection_create_metadata_list_and_drop(self):
        name = "codex_lab_" + uuid.uuid4().hex[:16]
        username = "codex_lab_user_" + uuid.uuid4().hex[:12]
        password = secrets.token_urlsafe(24)
        self.adapter.test_connection()
        created_user = False
        try:
            created = self.adapter.create_database(name)
            self.assertEqual(created["name"], name)
            listed = {item["name"] for item in self.adapter.list_databases()}
            self.assertIn(name, listed)
            metadata = self.adapter.get_database_metadata(name)
            self.assertEqual(metadata["server_id"], "loopback-disposable-lab")
            self.adapter.create_sql_user(username, password)
            created_user = True
            self.adapter.grant_database_access(username, name, ["SELECT"])
            self.assertEqual(self.adapter.get_sql_user_privileges(username, name)["privileges"], ["SELECT"])
            self.adapter.rotate_sql_password(username, secrets.token_urlsafe(24))
            self.adapter.revoke_database_access(username, name)
            self.assertEqual(self.adapter.get_sql_user_privileges(username, name)["privileges"], [])
        finally:
            try:
                if created_user:
                    self.adapter.delete_sql_user(username)
            finally:
                try:
                    self.adapter.delete_database(name, confirm_name=name)
                except Exception:
                    # Leave failure visible only as test failure; adapter exception
                    # text is sanitized and carries no connection secrets.
                    if name in {item["name"] for item in self.adapter.list_databases()}:
                        raise


if __name__ == "__main__":
    unittest.main()
