"""Compare the proposed Core DB factory with clients.connect on synthetic SQLite."""
import os
import sqlite3
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class G57ConnectionParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel
        cls.f = test_panel

    def setUp(self):
        self.f.prepare()
        self.app = self.f.app
        self.clients = self.f.clients
        with self.app.app_context(), self.clients.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS g57_connection_probe (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS g57_connection_parent (
                    id INTEGER PRIMARY KEY
                );
                CREATE TABLE IF NOT EXISTS g57_connection_child (
                    id INTEGER PRIMARY KEY,
                    parent_id INTEGER NOT NULL REFERENCES g57_connection_parent(id)
                );
                DELETE FROM g57_connection_probe;
                DELETE FROM g57_connection_child;
                DELETE FROM g57_connection_parent;
                INSERT INTO g57_connection_parent(id) VALUES(1);
                INSERT INTO g57_connection_probe(key,value) VALUES('baseline','synthetic');
            """)

    def _core_factory(self):
        from core.legacy_modules import dashboard_preferences_store as module
        factory = getattr(module, "flask_clients_connection_factory", None)
        if not callable(factory):
            self.skipTest(
                "G57 base does not yet contain flask_clients_connection_factory; "
                "rerun after Nexus integration")
        return factory

    @staticmethod
    def _observe(factory):
        connection = None
        with factory() as db:
            connection = db
            path = str(Path(db.execute("PRAGMA database_list").fetchone()[2]).resolve())
            row = db.execute(
                "SELECT key,value FROM g57_connection_probe WHERE key='baseline'").fetchone()
            observation = {
                "path": path,
                "row_factory": db.row_factory,
                "foreign_keys": db.execute("PRAGMA foreign_keys").fetchone()[0],
                "busy_timeout": db.execute("PRAGMA busy_timeout").fetchone()[0],
                "baseline": tuple(row),
                "schema": tuple(item[0] for item in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name NOT LIKE 'sqlite_%' ORDER BY name")),
            }
        return connection, observation

    def test_clients_connect_baseline_contract(self):
        with self.app.app_context():
            connection, observed = self._observe(self.clients.connect)
            self.assertEqual(observed["path"], str(Path(
                self.app.config["CLIENTS_DB"]).resolve()))
            self.assertIs(observed["row_factory"], sqlite3.Row)
            self.assertEqual(observed["foreign_keys"], 1)
            self.assertEqual(observed["busy_timeout"], 10000)
            self.assertEqual(observed["baseline"], ("baseline", "synthetic"))
            with self.assertRaises(sqlite3.ProgrammingError):
                connection.execute("SELECT 1")

    def test_core_factory_matches_path_settings_transactions_and_existing_data(self):
        core_factory = self._core_factory()
        with self.app.app_context():
            legacy_connection, legacy = self._observe(self.clients.connect)
            core_connection, core = self._observe(core_factory)
            self.assertEqual(core["path"], str(Path(
                self.app.config["CLIENTS_DB"]).resolve()))
            self.assertEqual(core["path"], legacy["path"])
            self.assertIs(core["row_factory"], legacy["row_factory"])
            self.assertIs(core["row_factory"], sqlite3.Row)
            self.assertEqual(core["foreign_keys"], legacy["foreign_keys"])
            self.assertEqual(core["foreign_keys"], 1)
            self.assertEqual(core["busy_timeout"], legacy["busy_timeout"])
            self.assertEqual(core["busy_timeout"], 10000)
            self.assertEqual(core["baseline"], legacy["baseline"])
            self.assertEqual(core["schema"], legacy["schema"])
            for connection in (legacy_connection, core_connection):
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")

            # The existing synthetic SQLite foreign-key schema is active for
            # both factories; opening the Core connection did not replace it.
            with self.assertRaises(sqlite3.IntegrityError):
                with core_factory() as db:
                    db.execute("INSERT INTO g57_connection_child(id,parent_id) VALUES(1,999)")

            # A successful context commits, and the other factory sees it.
            core_commit_connection = None
            with core_factory() as db:
                core_commit_connection = db
                db.execute("INSERT INTO g57_connection_probe VALUES('core-commit','kept')")
            with self.assertRaises(sqlite3.ProgrammingError):
                core_commit_connection.execute("SELECT 1")
            with self.clients.connect() as db:
                self.assertEqual(db.execute(
                    "SELECT value FROM g57_connection_probe WHERE key='core-commit'"
                ).fetchone()[0], "kept")

            # An exception rolls back; the context manager still closes the
            # connection and no uncommitted marker is visible through legacy.
            rolled_back = None
            with self.assertRaisesRegex(RuntimeError, "synthetic rollback"):
                with core_factory() as db:
                    rolled_back = db
                    db.execute("INSERT INTO g57_connection_probe VALUES('core-rollback','lost')")
                    raise RuntimeError("synthetic rollback")
            with self.assertRaises(sqlite3.ProgrammingError):
                rolled_back.execute("SELECT 1")
            with self.clients.connect() as db:
                self.assertIsNone(db.execute(
                    "SELECT 1 FROM g57_connection_probe WHERE key='core-rollback'"
                ).fetchone())

            # Legacy writes likewise commit and roll back under its own API.
            legacy_commit_connection = None
            with self.clients.connect() as db:
                legacy_commit_connection = db
                db.execute("INSERT INTO g57_connection_probe VALUES('legacy-commit','kept')")
            with self.assertRaises(sqlite3.ProgrammingError):
                legacy_commit_connection.execute("SELECT 1")
            legacy_rollback_connection = None
            with self.assertRaisesRegex(RuntimeError, "synthetic rollback"):
                with self.clients.connect() as db:
                    legacy_rollback_connection = db
                    db.execute("INSERT INTO g57_connection_probe VALUES('legacy-rollback','lost')")
                    raise RuntimeError("synthetic rollback")
            with self.assertRaises(sqlite3.ProgrammingError):
                legacy_rollback_connection.execute("SELECT 1")
            with core_factory() as db:
                self.assertEqual(db.execute(
                    "SELECT value FROM g57_connection_probe WHERE key='legacy-commit'"
                ).fetchone()[0], "kept")
                self.assertIsNone(db.execute(
                    "SELECT 1 FROM g57_connection_probe WHERE key='legacy-rollback'"
                ).fetchone())


if __name__ == "__main__":
    unittest.main(verbosity=2)
