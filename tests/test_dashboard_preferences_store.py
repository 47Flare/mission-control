"""SQLite-only contract tests for the Dashboard preference store."""
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


def _connection_factory(path):
    @contextmanager
    def connect():
        db = sqlite3.connect(path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
    return connect


class DashboardPreferencesStoreTests(unittest.TestCase):
    def setUp(self):
        from core.contracts import DashboardPreferenceScope
        from core.legacy_modules.dashboard_preferences_store import (
            SQLiteDashboardPreferencesStore)

        self.temp = tempfile.TemporaryDirectory(prefix="dashboard-prefs-store-")
        self.db_path = str(Path(self.temp.name) / "synthetic.sqlite3")
        self.store = SQLiteDashboardPreferencesStore(_connection_factory(self.db_path))
        self.scope = DashboardPreferenceScope("user-1", "client-a", "client-a")

    def tearDown(self):
        self.temp.cleanup()

    def _create_schema(self):
        with _connection_factory(self.db_path)() as db:
            db.executescript("""
                CREATE TABLE dashboard_pin_preferences (
                    principal TEXT NOT NULL, context_id TEXT NOT NULL,
                    access_id TEXT NOT NULL,
                    PRIMARY KEY(principal, context_id, access_id));
                CREATE TABLE dashboard_pins (
                    principal TEXT NOT NULL, context_id TEXT NOT NULL,
                    access_id TEXT NOT NULL, tool_path TEXT NOT NULL,
                    position INTEGER NOT NULL,
                    PRIMARY KEY(principal, context_id, access_id, tool_path));
            """)

    def test_absent_schema_is_reported_without_creating_tables(self):
        self.assertFalse(self.store.available())
        self.assertIsNone(self.store.read(self.scope))
        with self.assertRaisesRegex(RuntimeError, "unavailable"):
            self.store.update(self.scope, "/dashboard/hosting", "pin",
                              ["/dashboard/hosting"], ["/dashboard/hosting"])
        with _connection_factory(self.db_path)() as db:
            names = db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        self.assertEqual(names, [])

    def test_defaults_explicit_empty_pin_unpin_and_visible_path_rules(self):
        self._create_schema()
        visible = ["/dashboard/hosting", "/dashboard/php", "/dashboard/email"]
        self.assertTrue(self.store.available())
        initial = self.store.read(self.scope)
        self.assertFalse(initial.configured)
        self.assertEqual(initial.pinned_paths, ())

        after_default_unpin = self.store.update(
            self.scope, visible[0], "unpin", visible, visible[:2])
        self.assertTrue(after_default_unpin.configured)
        self.assertEqual(after_default_unpin.pinned_paths, (visible[1],))
        empty = self.store.update(
            self.scope, visible[1], "unpin", visible, visible[:2])
        self.assertEqual(empty.pinned_paths, ())
        persisted_empty = self.store.read(self.scope)
        self.assertTrue(persisted_empty.configured)
        self.assertEqual(persisted_empty.pinned_paths, ())

        pinned = self.store.update(self.scope, visible[1], "pin", visible, visible[:2])
        self.assertEqual(pinned.pinned_paths, (visible[1],))
        duplicate = self.store.update(
            self.scope, visible[1], "pin", visible, visible[:2])
        self.assertEqual(duplicate.pinned_paths, (visible[1],))
        unpinned = self.store.update(
            self.scope, visible[1], "unpin", visible, visible[:2])
        self.assertEqual(unpinned.pinned_paths, ())

        with self.assertRaises(PermissionError):
            self.store.update(self.scope, "/dashboard/clients", "pin", visible, visible[:2])
        with self.assertRaises(ValueError):
            self.store.update(self.scope, visible[0], "toggle", visible, visible[:2])

        other_scope = type(self.scope)("user-1", "client-b", "client-b")
        other = self.store.read(other_scope)
        self.assertFalse(other.configured)
        self.assertEqual(other.pinned_paths, ())

    def test_concurrent_duplicate_pins_are_idempotent(self):
        self._create_schema()
        errors = []
        barrier = threading.Barrier(2)

        def pin_once():
            store = type(self.store)(_connection_factory(self.db_path))
            try:
                barrier.wait()
                store.update(self.scope, "/dashboard/hosting", "pin",
                             ["/dashboard/hosting"], ["/dashboard/hosting"])
            except Exception as error:
                errors.append(error)

        threads = [threading.Thread(target=pin_once) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        state = self.store.read(self.scope)
        self.assertTrue(state.configured)
        self.assertEqual(state.pinned_paths, ("/dashboard/hosting",))


if __name__ == "__main__":
    unittest.main(verbosity=2)
