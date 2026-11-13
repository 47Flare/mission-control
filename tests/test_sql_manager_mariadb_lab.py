"""Opt-in destructive checks; target must be a loopback disposable MariaDB."""

import os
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
        ))

    def test_real_connection_create_metadata_list_and_drop(self):
        name = "codex_lab_" + uuid.uuid4().hex[:16]
        self.adapter.test_connection()
        try:
            created = self.adapter.create_database(name)
            self.assertEqual(created["name"], name)
            listed = {item["name"] for item in self.adapter.list_databases()}
            self.assertIn(name, listed)
            metadata = self.adapter.get_database_metadata(name)
            self.assertEqual(metadata["server_id"], "loopback-disposable-lab")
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
