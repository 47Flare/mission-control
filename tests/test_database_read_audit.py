import json
import sqlite3
import tempfile
import unittest
from contextlib import contextmanager

from database_read_audit import CoreDatabaseReadAudit


@contextmanager
def _sqlite_connection(path):
    db = sqlite3.connect(path)
    try:
        yield db
        db.commit()
    finally:
        db.close()


class _CoreClients:
    def __init__(self, path):
        self.path = path

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path)
        try:
            yield db
            db.commit()
        finally:
            db.close()


class DatabaseReadAuditTests(unittest.TestCase):
    def test_writes_only_operation_context_and_result_to_existing_audit_table(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = f"{directory}/audit.sqlite"
            with _sqlite_connection(database_path) as db:
                db.execute("""CREATE TABLE database_audit(
                    id INTEGER PRIMARY KEY, at TEXT, actor TEXT, action TEXT,
                    database_id TEXT, hosting_id TEXT, detail TEXT)""")
            audit = CoreDatabaseReadAudit(_CoreClients(database_path), clock=lambda: "synthetic-time")
            audit({
                "actor_id": "synthetic-actor", "account_id": "synthetic-account",
                "hosting_id": "synthetic-hosting", "database_id": "a" * 32,
                "operation": "read_page", "result": "success",
            })
            with _sqlite_connection(database_path) as db:
                row = db.execute("SELECT at,actor,action,database_id,hosting_id,detail "
                                 "FROM database_audit").fetchone()
            self.assertEqual(row[:5], (
                "synthetic-time", "synthetic-actor", "sql_read_read_page_success",
                "a" * 32, "synthetic-hosting"))
            self.assertEqual(json.loads(row[5]), {
                "account_id": "synthetic-account", "result": "success",
            })
            self.assertNotIn("rows", row[5])
            self.assertNotIn("password", row[5])
            self.assertNotIn("sql", row[5])

    def test_rejects_unexpected_fields_operations_and_results(self):
        audit = CoreDatabaseReadAudit(_CoreClients(":memory:"))
        base = {
            "actor_id": "actor", "account_id": "account", "hosting_id": "hosting",
            "database_id": "db", "operation": "list_tables", "result": "success",
        }
        for changes in ({"sql": "SELECT"}, {"operation": "execute"},
                        {"result": "success-with-data"}):
            event = dict(base, **changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                audit(event)


if __name__ == "__main__":
    unittest.main()
