"""Synthetic connection-factory safety checks for G57 Dashboard preferences."""
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from flask import Flask


@contextmanager
def _sqlite_connection(path):
    db = sqlite3.connect(path)
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


class G57PreferencesConnectionSafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory(prefix="g57-preferences-connection-")
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def _open(factory, database_path):
        app = Flask(__name__)
        app.config["CLIENTS_DB"] = database_path
        with app.app_context():
            with factory() as db:
                return db.execute("PRAGMA database_list").fetchone()[2]

    def test_missing_or_invalid_clients_db_fails_closed_without_creating_file(self):
        from core.legacy_modules.dashboard_preferences_store import (
            flask_clients_connection_factory)

        missing_path = self.root / "must-not-be-created.sqlite3"
        directory_path = self.root / "not-a-database"
        directory_path.mkdir()
        cases = (
            ("missing config", None, "missing"),
            ("empty config", "", "invalid"),
            ("non-string config", 17, "invalid"),
            ("nonexistent file", str(missing_path), "invalid"),
            ("directory path", str(directory_path), "invalid"),
        )

        for label, configured_path, kind in cases:
            with self.subTest(case=label):
                app = Flask(__name__)
                if kind == "missing":
                    app.config.pop("CLIENTS_DB", None)
                else:
                    app.config["CLIENTS_DB"] = configured_path
                with app.app_context():
                    with self.assertRaisesRegex(
                            RuntimeError, "^dashboard_preferences_unavailable$"):
                        with flask_clients_connection_factory():
                            self.fail("invalid database configuration was accepted")

        self.assertFalse(missing_path.exists())

    def test_store_construction_and_opening_do_not_create_schema(self):
        from core.legacy_modules.dashboard_preferences_store import (
            SQLiteDashboardPreferencesStore, flask_clients_connection_factory)

        database_path = self.root / "existing-empty.sqlite3"
        with _sqlite_connection(database_path):
            pass

        calls = []

        def counted_factory():
            calls.append("opened")
            return flask_clients_connection_factory()

        SQLiteDashboardPreferencesStore(counted_factory)
        self.assertEqual(calls, [], "constructing the store must not open a database")

        opened_path = self._open(flask_clients_connection_factory, str(database_path))
        self.assertEqual(Path(opened_path), database_path)
        with _sqlite_connection(database_path) as db:
            tables = db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        self.assertEqual(tables, [], "opening the connection must not initialize schema")

    def test_body_exception_rolls_back_and_connection_is_closed(self):
        from core.legacy_modules import dashboard_preferences_store as module

        database_path = self.root / "rollback.sqlite3"
        with _sqlite_connection(database_path) as db:
            db.execute("CREATE TABLE synthetic_probe (value TEXT NOT NULL)")

        real_connect = sqlite3.connect
        captured = []

        def capture_connection(*args, **kwargs):
            connection = real_connect(*args, **kwargs)
            captured.append(connection)
            return connection

        app = Flask(__name__)
        app.config["CLIENTS_DB"] = str(database_path)
        with patch.object(module.sqlite3, "connect", side_effect=capture_connection):
            with app.app_context():
                with self.assertRaisesRegex(RuntimeError, "synthetic body failure"):
                    with module.flask_clients_connection_factory() as db:
                        db.execute("INSERT INTO synthetic_probe VALUES(?)", ("uncommitted",))
                        raise RuntimeError("synthetic body failure")

        self.assertEqual(len(captured), 1)
        with self.assertRaises(sqlite3.ProgrammingError):
            captured[0].execute("SELECT 1")

        db = real_connect(database_path)
        try:
            count = db.execute("SELECT COUNT(*) FROM synthetic_probe").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(count, 0, "an exception from the caller must roll back the body")


if __name__ == "__main__":
    unittest.main(verbosity=2)
