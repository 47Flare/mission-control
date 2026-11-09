"""Synthetic tests for the configured SQLite connection factory."""
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from flask import Flask

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class DashboardPreferencesConnectionTests(unittest.TestCase):
    def setUp(self):
        from core.legacy_modules.dashboard_preferences_store import (
            SQLiteDashboardPreferencesStore,
            flask_clients_connection_factory)

        self.temp = tempfile.TemporaryDirectory(prefix="dashboard-db-connection-")
        self.root = Path(self.temp.name)
        self.first_path = self.root / "first.sqlite3"
        self.second_path = self.root / "second.sqlite3"
        for db_path, marker in ((self.first_path, "first"), (self.second_path, "second")):
            db = sqlite3.connect(db_path)
            try:
                db.execute("CREATE TABLE marker (value TEXT NOT NULL)")
                db.execute("INSERT INTO marker VALUES (?)", (marker,))
                db.commit()
            finally:
                db.close()
        self.app = Flask("dashboard-connection-test")
        self.app.config["CLIENTS_DB"] = str(self.first_path)
        self.factory = flask_clients_connection_factory
        self.store = SQLiteDashboardPreferencesStore(self.factory)

    def tearDown(self):
        self.temp.cleanup()

    def test_connection_pragmas_row_factory_and_configured_path(self):
        with self.app.app_context(), self.factory() as db:
            self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            self.assertEqual(db.execute("PRAGMA busy_timeout").fetchone()[0], 10000)
            self.assertIsInstance(db.execute("SELECT value FROM marker").fetchone(), sqlite3.Row)
            self.assertEqual(db.execute("SELECT value FROM marker").fetchone()["value"], "first")

        self.app.config["CLIENTS_DB"] = str(self.second_path)
        with self.app.app_context(), self.factory() as db:
            self.assertEqual(db.execute("SELECT value FROM marker").fetchone()[0], "second")

    def test_context_commits_and_rolls_back_and_closes_connection(self):
        with self.app.app_context(), self.factory() as db:
            db.execute("CREATE TABLE writes (value TEXT NOT NULL)")
            db.execute("INSERT INTO writes VALUES ('committed')")
        with self.app.app_context(), self.factory() as db:
            self.assertEqual(db.execute("SELECT value FROM writes").fetchone()[0], "committed")

        with self.app.app_context(), self.assertRaisesRegex(ValueError, "fixture failure"):
            with self.factory() as db:
                db.execute("INSERT INTO writes VALUES ('rolled back')")
                raise ValueError("fixture failure")
        with self.app.app_context(), self.factory() as db:
            values = [row[0] for row in db.execute("SELECT value FROM writes")]
        self.assertEqual(values, ["committed"])

        captured = []
        real_connect = sqlite3.connect

        def tracking_connect(*args, **kwargs):
            connection = real_connect(*args, **kwargs)
            captured.append(connection)
            return connection

        with self.app.app_context(), patch(
                "core.legacy_modules.dashboard_preferences_store.sqlite3.connect",
                side_effect=tracking_connect):
            with self.factory() as db:
                db.execute("SELECT 1")
        with self.assertRaises(sqlite3.ProgrammingError):
            captured[0].execute("SELECT 1")

    def test_invalid_configuration_fails_closed_without_creating_database(self):
        from core.legacy_modules.dashboard_preferences_store import (
            SQLiteDashboardPreferencesStore,
            flask_clients_connection_factory)

        with self.assertRaisesRegex(RuntimeError, "dashboard_preferences_unavailable"):
            with flask_clients_connection_factory():
                pass

        for invalid in (None, "", "  ", 17):
            self.app.config["CLIENTS_DB"] = invalid
            with self.app.app_context(), self.assertRaisesRegex(
                    RuntimeError, "dashboard_preferences_unavailable"):
                with flask_clients_connection_factory():
                    pass

        missing = self.root / "must-not-be-created.sqlite3"
        directory = self.root / "directory"
        directory.mkdir()
        for invalid_path in (missing, directory):
            self.app.config["CLIENTS_DB"] = str(invalid_path)
            with self.app.app_context(), self.assertRaisesRegex(
                    RuntimeError, "dashboard_preferences_unavailable"):
                with flask_clients_connection_factory():
                    pass
        self.assertFalse(missing.exists())

        self.app.config.pop("CLIENTS_DB")
        with self.app.app_context():
            self.assertFalse(self.store.available())

    def test_factory_and_store_construction_do_not_create_or_migrate_schema(self):
        from core.legacy_modules.dashboard_preferences_store import (
            SQLiteDashboardPreferencesStore,
            flask_clients_connection_factory)

        empty_path = self.root / "empty-existing.sqlite3"
        db = sqlite3.connect(empty_path)
        db.close()
        self.app.config["CLIENTS_DB"] = str(empty_path)
        store = SQLiteDashboardPreferencesStore(flask_clients_connection_factory)
        with self.app.app_context(), flask_clients_connection_factory():
            pass
        db = sqlite3.connect(empty_path)
        try:
            tables = db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        finally:
            db.close()
        self.assertEqual(tables, [])
        self.assertIsInstance(store, SQLiteDashboardPreferencesStore)


if __name__ == "__main__":
    unittest.main(verbosity=2)
