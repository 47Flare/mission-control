"""Synthetic SQLite and adapter checks for G56 Dashboard preferences."""
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Thread
import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from flask import Flask
from werkzeug.exceptions import Forbidden


def _connection_factory(path, *, fail_on=None):
    """Return a transaction-aware factory for a disposable SQLite file."""
    @contextmanager
    def connect():
        db = sqlite3.connect(path, timeout=10)
        db.row_factory = sqlite3.Row
        target = _FaultingConnection(db, fail_on) if fail_on else db
        try:
            yield target
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
    return connect


class _FaultingConnection:
    """Inject one synthetic storage failure while retaining SQLite rollback."""
    def __init__(self, connection, fail_on):
        self.connection = connection
        self.fail_on = fail_on
        self.failed = False

    def execute(self, sql, parameters=()):
        if not self.failed and self.fail_on(sql):
            self.failed = True
            raise sqlite3.OperationalError("synthetic storage failure")
        return self.connection.execute(sql, parameters)

    def executemany(self, sql, parameters):
        if not self.failed and self.fail_on(sql):
            self.failed = True
            raise sqlite3.OperationalError("synthetic storage failure")
        return self.connection.executemany(sql, parameters)


def _create_schema(path):
    with _connection_factory(path)() as db:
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


class _TrackingStore:
    """Count calls while forwarding all storage behavior to the real store."""
    def __init__(self, store):
        self.store = store
        self.update_calls = 0

    def available(self):
        return self.store.available()

    def read(self, scope):
        return self.store.read(scope)

    def update(self, *args, **kwargs):
        self.update_calls += 1
        return self.store.update(*args, **kwargs)


class G56PreferencesConcurrencyTests(unittest.TestCase):
    def setUp(self):
        from core.contracts import DashboardPreferenceScope
        from core.legacy_modules.dashboard_preferences_store import (
            SQLiteDashboardPreferencesStore)

        self.temp = TemporaryDirectory(prefix="g56-preferences-")
        self.db_path = str(Path(self.temp.name) / "synthetic.sqlite3")
        _create_schema(self.db_path)
        self.store = SQLiteDashboardPreferencesStore(
            _connection_factory(self.db_path))
        self.scope = DashboardPreferenceScope("user-synthetic", "owner-a", "access-a")
        self.visible = ("/dashboard/client/hosting", "/dashboard/client/tickets")

    def tearDown(self):
        self.temp.cleanup()

    def _counts(self):
        with _connection_factory(self.db_path)() as db:
            return (
                db.execute("SELECT COUNT(*) FROM dashboard_pin_preferences").fetchone()[0],
                db.execute("SELECT COUNT(*) FROM dashboard_pins").fetchone()[0],
            )

    def test_concurrent_duplicate_pin_is_idempotent_across_store_connections(self):
        barrier = Barrier(2)
        errors = []

        def pin_once():
            from core.legacy_modules.dashboard_preferences_store import (
                SQLiteDashboardPreferencesStore)
            store = SQLiteDashboardPreferencesStore(_connection_factory(self.db_path))
            try:
                barrier.wait(timeout=5)
                store.update(self.scope, self.visible[0], "pin", self.visible,
                             self.visible[:1])
            except Exception as error:  # collected from worker threads for assertion
                errors.append(error)

        threads = [Thread(target=pin_once), Thread(target=pin_once)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        state = self.store.read(self.scope)
        self.assertTrue(state.configured)
        self.assertEqual(state.pinned_paths, (self.visible[0],))
        self.assertEqual(self._counts(), (1, 1))

    def test_storage_failure_rolls_back_marker_and_default_pins(self):
        from core.legacy_modules.dashboard_preferences_store import (
            SQLiteDashboardPreferencesStore)

        failing_store = SQLiteDashboardPreferencesStore(_connection_factory(
            self.db_path, fail_on=lambda sql: sql.lstrip().upper().startswith(
                "INSERT INTO DASHBOARD_PINS")))
        with self.assertRaisesRegex(sqlite3.OperationalError,
                                    "synthetic storage failure"):
            failing_store.update(self.scope, self.visible[1], "pin", self.visible,
                                 self.visible)

        self.assertEqual(self._counts(), (0, 0))
        state = self.store.read(self.scope)
        self.assertFalse(state.configured)
        self.assertEqual(state.pinned_paths, ())

    def _adapter_context(self, context_provider, identity=None):
        from core.contracts import Identity
        from core.legacy_modules.dashboard_preferences import (
            LegacyDashboardPreferences)

        identity = identity or Identity("synthetic-subject", "owner-a", "client")
        app = Flask(__name__)
        current = SimpleNamespace(current_identity=lambda: identity)
        app.extensions["47flare.plugin_manager"] = SimpleNamespace(
            services=SimpleNamespace(identity=current))
        adapter = LegacyDashboardPreferences(store=self.store)
        clients_patches = (
            patch("clients.current_user", return_value={"id": "user-synthetic"}),
            patch("clients.current_account_context", side_effect=context_provider),
        )
        return app, identity, adapter, clients_patches

    def test_context_revocation_between_read_and_update_blocks_storage_write(self):
        state = {"context": {
            "user_id": "user-synthetic",
            "client": {"id": "owner-a"},
            "access_client_id": "access-a",
        }}

        def current_context(required=True):
            return state["context"]

        app, identity, adapter, clients_patches = self._adapter_context(current_context)
        tracked_store = _TrackingStore(self.store)
        adapter.store = tracked_store
        with clients_patches[0], clients_patches[1], app.app_context():
            before = adapter.read(identity, [{"path": path} for path in self.visible])
            self.assertEqual(before.pinned_paths, self.visible)
            state["context"] = None  # synthetic membership/delegation revocation
            after = adapter.read(identity, [{"path": path} for path in self.visible])
            self.assertEqual(after.pinned_paths, ())
            calls_before_denied_write = tracked_store.update_calls
            with self.assertRaises(Forbidden):
                adapter.update(identity, self.visible[0], "pin",
                               [{"path": path} for path in self.visible])

        self.assertEqual(tracked_store.update_calls, calls_before_denied_write)
        self.assertEqual(self._counts(), (0, 0))

    def test_missing_account_returns_empty_read_and_never_writes(self):
        from core.contracts import Identity

        state = {"context": None}

        def current_context(required=True):
            return state["context"]

        identity = Identity("synthetic-subject", None, "client")
        app, identity, adapter, clients_patches = self._adapter_context(
            current_context, identity=identity)
        tracked_store = _TrackingStore(self.store)
        adapter.store = tracked_store
        with clients_patches[0], clients_patches[1], app.app_context():
            empty = adapter.read(identity,
                [{"path": path} for path in self.visible])
            self.assertEqual(empty.pinned_paths, ())
            with self.assertRaises(Forbidden):
                adapter.update(identity, self.visible[0], "pin",
                    [{"path": path} for path in self.visible])

        self.assertEqual(tracked_store.update_calls, 0)
        self.assertEqual(self._counts(), (0, 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
