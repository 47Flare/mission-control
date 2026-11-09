"""Synthetic unit tests for host-owned plugin desired state."""
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path

from core.plugin_state import (PluginStateConflict, PluginStateValidationError,
                               SQLitePluginStateStore, desired_enabled_plugins)


CATALOG = {"base": (), "reports": ("base",), "unused": ()}


class PluginStateStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "synthetic-plugin-state.sqlite3"
        self.store = SQLitePluginStateStore(self.path)
        self.assertFalse(self.path.exists())
        self.store.initialize_schema()

    def request(self, plugin, enabled, revision, key, *, default_enabled=(), plugin_version="1.2.3"):
        return self.store.request_state(plugin_id=plugin, enabled=enabled,
                                        expected_revision=revision, idempotency_key=key,
                                        actor_id="synthetic-superadmin",
                                        request_id="request-synthetic-1",
                                        dependencies=CATALOG, default_enabled=default_enabled,
                                        plugin_version=plugin_version)

    def test_explicit_path_and_schema_initialization(self):
        with self.assertRaises(ValueError):
            SQLitePluginStateStore(":memory:")
        self.assertEqual(self.store.get("base").revision, 0)

    def test_dependency_validation_and_desired_state_transaction(self):
        with self.assertRaises(PluginStateValidationError):
            self.request("reports", True, 0, "enable-reports-too-early")
        enabled = self.request("base", True, 0, "enable-base")
        self.assertTrue(enabled.changed)
        self.assertEqual(enabled.state.revision, 1)
        self.assertEqual(self.request("reports", True, 0, "enable-reports").state.revision, 1)
        with self.assertRaises(PluginStateValidationError):
            self.request("base", False, 1, "disable-base-too-early")
        self.assertEqual([event["action"] for event in self.store.history()], ["enable", "enable"])

    def test_revision_conflict_is_atomic_and_idempotency_is_safe(self):
        first = self.request("base", True, 0, "same-key")
        repeated = self.request("base", True, 0, "same-key")
        self.assertFalse(repeated.changed)
        self.assertEqual(repeated.event_id, first.event_id)
        with self.assertRaises(PluginStateConflict):
            self.store.request_state(plugin_id="base", enabled=False, expected_revision=1,
                                     idempotency_key="same-key", actor_id="synthetic-superadmin",
                                     request_id="request-synthetic-1", dependencies=CATALOG)
        self.request("base", False, 1, "disable-base")
        replay_after_later_change = self.request("base", True, 0, "same-key")
        self.assertTrue(replay_after_later_change.state.enabled)
        self.assertEqual(replay_after_later_change.state.revision, 1)
        with self.assertRaises(PluginStateConflict):
            self.request("base", True, 1, "stale-key")
        self.assertEqual(self.store.get("base").revision, 2)
        self.assertEqual(len(self.store.history()), 2)

    def test_competing_compare_and_set_has_one_winner(self):
        barrier = threading.Barrier(3)
        outcomes = []

        def worker(key):
            barrier.wait()
            try:
                outcomes.append(self.request("base", True, 0, key).changed)
            except PluginStateConflict:
                outcomes.append("conflict")

        threads = [threading.Thread(target=worker, args=(key,))
                   for key in ("concurrent-a", "concurrent-b")]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join()
        self.assertCountEqual(outcomes, [True, "conflict"])
        self.assertEqual(len(self.store.history()), 1)

    def test_composition_snapshot_marks_applied_only_when_current(self):
        first = self.store.snapshot(list(CATALOG), default_enabled={"base"})
        self.assertEqual(dict(first.desired), {"base": True, "reports": False, "unused": False})
        self.assertTrue(self.store.record_applied_snapshot(
            first, {"base": "enabled", "reports": "disabled", "unused": "missing"},
            "compose-synthetic-1"))
        self.request("base", True, 0, "enable-base")
        stale = self.store.record_applied_snapshot(
            first, {"base": "enabled", "reports": "disabled", "unused": "missing"},
            "compose-stale")
        self.assertFalse(stale)
        self.assertEqual(self.store.applied("base")["revision"], 0)
        snapshot = self.store.snapshot(list(CATALOG))
        self.assertEqual(desired_enabled_plugins(self.store, list(CATALOG)), frozenset({"base"}))
        self.assertTrue(self.store.record_applied_snapshot(
            snapshot, {"base": "enabled", "reports": "disabled", "unused": "missing"},
            "compose-synthetic-2"))
        self.assertTrue(self.store.applied("base")["enabled"])

    def test_history_is_sanitized_and_limits_are_bounded(self):
        self.request("base", True, 0, "enable-base")
        event = self.store.history()[0]
        self.assertEqual(set(event), {"event_id", "plugin_id", "action", "previous_enabled",
                                      "enabled", "revision", "actor_id", "request_id", "created_at",
                                      "plugin_version", "result", "applied_enabled", "error_code"})
        self.assertEqual(event["plugin_version"], "1.2.3")
        self.assertEqual(event["result"], "pending")
        self.assertIsNone(event["applied_enabled"])
        with self.assertRaises(ValueError):
            self.store.history(limit=501)

    def test_history_filters_by_plugin_before_applying_limit(self):
        self.request("base", True, 0, "history-base-enable")
        self.request("reports", True, 0, "history-reports-enable")
        self.request("reports", False, 1, "history-reports-disable")
        enabled = True
        revision = 1
        for index in range(500):
            enabled = not enabled
            self.request("base", enabled, revision,
                         f"history-base-toggle-{index:03d}")
            revision += 1

        reports = self.store.history(limit=2, plugin_id="reports")
        self.assertEqual([event["action"] for event in reports], ["disable", "enable"])
        self.assertTrue(all(event["plugin_id"] == "reports" for event in reports))

    def test_host_defaults_protect_dependencies_and_can_be_explicitly_disabled(self):
        defaults = {"base", "reports"}
        with self.assertRaises(PluginStateValidationError):
            self.request("base", False, 0, "disable-default-base", default_enabled=defaults)
        changed = self.request("reports", False, 0, "disable-default-reports",
                               default_enabled=defaults)
        self.assertTrue(changed.changed)
        self.assertTrue(changed.state.enabled is False)
        disabled_base = self.request("base", False, 0, "disable-default-base-now",
                                     default_enabled=defaults)
        self.assertTrue(disabled_base.changed)
        self.assertTrue(self.store.history(limit=1)[0]["previous_enabled"])

    def test_composition_updates_event_outcome_and_uses_sanitized_failure(self):
        self.request("base", True, 0, "enable-base", plugin_version="2.4.0")
        snapshot = self.store.snapshot(list(CATALOG))
        self.assertTrue(self.store.record_applied_snapshot(
            snapshot, {"base": "enabled", "reports": "disabled", "unused": "missing"},
            "compose-applied"))
        event = next(item for item in self.store.history() if item["plugin_id"] == "base")
        self.assertEqual(event["result"], "applied")
        self.assertTrue(event["applied_enabled"])
        self.assertIsNone(event["error_code"])

        self.request("reports", True, 0, "enable-reports", default_enabled={"base"})
        snapshot = self.store.snapshot(list(CATALOG), default_enabled={"base"})
        self.assertTrue(self.store.record_applied_snapshot(
            snapshot, {"base": "enabled", "reports": "missing", "unused": "missing"},
            "compose-failed-plugin"))
        event = next(item for item in self.store.history() if item["plugin_id"] == "reports")
        self.assertEqual(event["result"], "failed")
        self.assertFalse(event["applied_enabled"])
        self.assertEqual(event["error_code"], "plugin_not_enabled")

    def test_initialize_schema_migrates_legacy_event_table(self):
        import sqlite3
        legacy_path = Path(self.temp.name) / "legacy-plugin-state.sqlite3"
        with closing(sqlite3.connect(legacy_path)) as db, db:
            db.execute("""CREATE TABLE plugin_state_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT, plugin_id TEXT NOT NULL,
                action TEXT NOT NULL, previous_enabled INTEGER NOT NULL, enabled INTEGER NOT NULL,
                revision INTEGER NOT NULL, actor_id TEXT NOT NULL, request_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL)""")
        legacy_store = SQLitePluginStateStore(legacy_path)
        legacy_store.initialize_schema()
        with closing(sqlite3.connect(legacy_path)) as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(plugin_state_events)")}
        self.assertTrue({"plugin_version", "result", "applied_enabled", "error_code"}.issubset(columns))


if __name__ == "__main__":
    unittest.main(verbosity=2)
