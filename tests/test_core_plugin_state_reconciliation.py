"""Regression tests for safe, idempotent Plugin Manager state recovery."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from flask import Flask

from core.plugin_admin import _applied_state, _is_pending
from core.plugin_state import SQLitePluginStateStore


class PluginStateReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = SQLitePluginStateStore(
            Path(self.temp.name) / "plugin-state.sqlite")
        self.store.initialize_schema()
        self.catalog = ("sample",)
        self.dependencies = {"sample": ()}

    def _app(self, runtime_snapshot, states):
        app = Flask("synthetic-plugin-state-reconciliation")
        app.extensions["47flare.plugin_state.store"] = self.store
        app.extensions["47flare.plugin_state.composition_id"] = runtime_snapshot[3]
        app.extensions["47flare.plugin_state.runtime_snapshot"] = runtime_snapshot
        app.extensions["47flare.plugin_manager"] = SimpleNamespace(states=states)
        return app

    def test_valid_runtime_repairs_applied_row_overwritten_by_another_composition(self):
        snapshot = self.store.snapshot(self.catalog, default_enabled={"sample"})
        states = {"sample": "enabled"}
        self.assertTrue(self.store.record_applied_snapshot(
            snapshot, {"sample": "enabled"}, "composition-worker-a"))
        # A second serving process has the same desired revision and actually
        # loaded state, but its process-local ID replaces the singleton row.
        self.assertTrue(self.store.record_applied_snapshot(
            snapshot, {"sample": "enabled"}, "composition-worker-b"))
        runtime = (self.store, snapshot, {"sample": "enabled"},
                   "composition-worker-a")

        with self._app(runtime, states).app_context():
            self.assertEqual(_applied_state(self.store, "sample"), "enabled")

        self.assertEqual(self.store.applied("sample")["composition_id"],
                         "composition-worker-a")
        self.assertTrue(self.store.applied("sample")["enabled"])

    def test_runtime_reconciliation_is_idempotent_when_applied_row_is_missing(self):
        snapshot = self.store.snapshot(self.catalog, default_enabled={"sample"})
        runtime = (self.store, snapshot, {"sample": "enabled"},
                   "composition-recovered")
        states = {"sample": "enabled"}
        app = self._app(runtime, states)

        with app.app_context():
            self.assertEqual(_applied_state(self.store, "sample"), "enabled")
            first = self.store.applied("sample")["updated_at"]
            self.assertEqual(_applied_state(self.store, "sample"), "enabled")
            self.assertEqual(self.store.applied("sample")["updated_at"], first)

    def test_stale_runtime_cannot_reconcile_a_newer_desired_revision(self):
        snapshot = self.store.snapshot(self.catalog, default_enabled={"sample"})
        self.assertTrue(self.store.record_applied_snapshot(
            snapshot, {"sample": "enabled"}, "composition-current-row"))
        self.store.request_state(
            plugin_id="sample", enabled=False, expected_revision=0,
            idempotency_key="disable-sample-after-composition",
            actor_id="synthetic-admin", request_id="disable-sample-request",
            dependencies=self.dependencies, default_enabled={"sample"})
        runtime = (self.store, snapshot, {"sample": "enabled"},
                   "composition-stale-process")
        app = self._app(runtime, {"sample": "enabled"})

        with app.app_context():
            self.assertEqual(_applied_state(self.store, "sample"), "unknown")

        self.assertEqual(self.store.applied("sample")["composition_id"],
                         "composition-current-row")
        self.assertTrue(self.store.applied("sample")["enabled"])
        self.assertFalse(self.store.get("sample").enabled)

    def test_only_known_transitions_are_pending_not_unknown_or_runtime_errors(self):
        self.assertFalse(_is_pending("disabled", "unknown", "disabled"))
        self.assertTrue(_is_pending("enabled", "disabled", "disabled"))
        self.assertFalse(_is_pending("enabled", "disabled", "error"))
        self.assertFalse(_is_pending("enabled", "disabled", "dependency_missing"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
