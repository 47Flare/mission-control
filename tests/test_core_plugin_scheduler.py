import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.plugin_scheduler import PeriodicTask, PeriodicTaskRunner, SQLiteTaskState
from core.plugin_worker import (_approved_task_declarations,
                                _assert_applied_composition,
                                _guard_task_handlers)


class PeriodicTaskTests(unittest.TestCase):
    class StateStore:
        def __init__(self, enabled=True, revision=3, applied_revision=3,
                     composition_id="composition-a"):
            self.enabled = enabled
            self.revision = revision
            self.applied_revision = applied_revision
            self.composition_id = composition_id

        def snapshot(self, catalog_ids):
            from types import SimpleNamespace
            return SimpleNamespace(desired={plugin_id: self.enabled
                                            for plugin_id in catalog_ids},
                                   revision=self.revision)

        def get(self, _plugin_id):
            from types import SimpleNamespace
            return SimpleNamespace(revision=self.revision)

        def applied(self, _plugin_id):
            return {"enabled": self.enabled, "revision": self.applied_revision,
                    "composition_id": self.composition_id}

    def test_worker_accepts_coherent_applied_web_composition(self):
        store = self.StateStore()
        self.assertEqual(_assert_applied_composition(
            store, ("domain-watcher",), {"domain-watcher": "enabled"}),
            "composition-a")

    def test_worker_rejects_pending_or_revoked_plugin_state(self):
        cases = (
            (self.StateStore(revision=4), {"domain-watcher": "enabled"}),
            (self.StateStore(enabled=False), {"domain-watcher": "enabled"}),
            (self.StateStore(applied_revision=2), {"domain-watcher": "enabled"}),
            (self.StateStore(), {"domain-watcher": "disabled"}),
        )
        for store, states in cases:
            with self.subTest(states=states, revision=store.revision):
                with self.assertRaisesRegex(RuntimeError, "worker_composition_not_applied"):
                    _assert_applied_composition(store, ("domain-watcher",), states)

    def test_worker_rejects_mixed_composition_ids(self):
        class MixedStore(self.StateStore):
            def applied(self, plugin_id):
                result = super().applied(plugin_id)
                result["composition_id"] = "composition-" + plugin_id
                return result
        with self.assertRaisesRegex(RuntimeError, "worker_composition_inconsistent"):
            _assert_applied_composition(
                MixedStore(), ("domain-watcher", "ticker"),
                {"domain-watcher": "enabled", "ticker": "enabled"})

    def test_worker_rechecks_state_immediately_before_task(self):
        store = self.StateStore()
        invoked = []
        handlers = _guard_task_handlers(
            {"domain-watcher:probe": lambda: invoked.append("ran")}, store,
            ("domain-watcher",), {"domain-watcher": "enabled"})
        store.revision = 4  # Desired state changed after worker startup.
        with self.assertRaisesRegex(RuntimeError, "worker_composition_not_applied"):
            handlers["domain-watcher:probe"]()
        self.assertEqual(invoked, [])

    def test_scoped_worker_task_is_bound_by_host_wrapper(self):
        from types import SimpleNamespace
        from core.plugins import WorkerResourceScope
        from core.worker_resource_reader import WorkerTaskBindingAuthority
        store = self.StateStore(composition_id="composition-a")
        scope = WorkerResourceScope(
            task_id="monitor_inventory", service_key="ssl.hosting",
            package_capability="ssl-manager:inventory", resource_types=("server",),
            max_results=10)
        authority = WorkerTaskBindingAuthority(lambda _expected: store.composition_id)
        observed = []
        handlers = _guard_task_handlers(
            {"ssl-manager:monitor_inventory":
             lambda: observed.append(authority.current_task("ssl-manager"))},
            store, ("ssl-manager",), {"ssl-manager": "enabled"},
            {"ssl-manager": SimpleNamespace(worker_resource_scopes=(scope,))},
            authority)
        handlers["ssl-manager:monitor_inventory"]()
        self.assertEqual(observed, [("monitor_inventory", "composition-a")])

    def test_scoped_worker_task_fails_closed_without_host_authority(self):
        from types import SimpleNamespace
        from core.plugins import WorkerResourceScope
        store = self.StateStore(composition_id="composition-a")
        scope = WorkerResourceScope(
            task_id="monitor_inventory", service_key="ssl.hosting",
            package_capability="ssl-manager:inventory", resource_types=("server",),
            max_results=10)
        handlers = _guard_task_handlers(
            {"ssl-manager:monitor_inventory": lambda: None}, store,
            ("ssl-manager",), {"ssl-manager": "enabled"},
            {"ssl-manager": SimpleNamespace(worker_resource_scopes=(scope,))})
        with self.assertRaisesRegex(RuntimeError, "worker_task_authority_unavailable"):
            handlers["ssl-manager:monitor_inventory"]()

    def test_worker_rejects_snapshot_changed_during_validation(self):
        class RacyStore(self.StateStore):
            calls = 0
            def snapshot(self, catalog_ids):
                self.calls += 1
                if self.calls == 2:
                    self.revision += 1
                return super().snapshot(catalog_ids)
        with self.assertRaisesRegex(RuntimeError, "worker_plugin_state_changed"):
            _assert_applied_composition(
                RacyStore(), ("domain-watcher",), {"domain-watcher": "enabled"})

    def test_idle_worker_inspects_catalog_without_composing_plugins(self):
        with patch("core.standalone._load_plugin_catalog", return_value=()), \
             patch("core.plugin_sources.core_plugin_sources", return_value=()):
            self.assertEqual(_approved_task_declarations("/synthetic/instance"), ())

    def test_declaration_bounds_and_stable_key(self):
        task = PeriodicTask("domainer", "check", 60, 20)
        self.assertEqual(task.key, "domainer:check")
        for args in (("Domainer", "check", 60, 20), ("domainer", "check", 9, 5),
                     ("domainer", "check", 60, 61)):
            with self.assertRaises(ValueError):
                PeriodicTask(*args)

    def test_reconcile_claim_failure_retry_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = SQLiteTaskState(Path(tmp) / "scheduler.sqlite3")
            task = PeriodicTask("domainer", "check", 60, 20)
            state.reconcile([task], now=100)
            self.assertTrue(state.claim(task.key, now=100))
            self.assertFalse(state.claim(task.key, now=100))
            state.finish(task.key, success=False, error_code="task_failed", now=100)
            self.assertEqual(state.due(now=129), ())
            self.assertEqual(state.due(now=130)[0]["failures"], 1)
            self.assertTrue(state.claim(task.key, now=130))
            state.finish(task.key, success=True, now=131)
            state.reconcile([], now=132)
            self.assertEqual(state.due(now=1000), ())

    def test_single_leader_and_no_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = SQLiteTaskState(Path(tmp) / "scheduler.sqlite3")
            self.assertTrue(state.acquire_leader("worker-a", now=10, lease_seconds=5))
            self.assertFalse(state.acquire_leader("worker-b", now=12, lease_seconds=5))
            self.assertTrue(state.acquire_leader("worker-b", now=16, lease_seconds=5))
            self.assertTrue(state.acquire_leader("worker-c", now=17, lease_seconds=5, force=True))
            task = PeriodicTask("domainer", "check", 60, 20)
            state.reconcile([task], now=10)
            self.assertTrue(state.claim(task.key, now=10))
            state.reconcile([task], now=11)
            self.assertFalse(state.claim(task.key, now=11))

    def test_runner_isolates_failure_and_redacts_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = SQLiteTaskState(Path(tmp) / "scheduler.sqlite3")
            good = PeriodicTask("sample", "ok", 60, 10)
            bad = PeriodicTask("sample", "bad", 60, 10)
            state.reconcile([good, bad], now=50)
            def execute(handler, _timeout):
                handler()
            def fail():
                raise RuntimeError("private detail")
            runner = PeriodicTaskRunner(state, {good.key: lambda: None, bad.key: fail}, executor=execute)
            self.assertEqual(runner.run_once(now=50), (("sample:bad", "task_failed"), ("sample:ok", "success")))
            self.assertEqual(state.due(now=50), ())

    def test_timeout_is_recorded_and_next_run_is_delayed(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = SQLiteTaskState(Path(tmp) / "scheduler.sqlite3")
            task = PeriodicTask("sample", "slow", 60, 10)
            state.reconcile([task], now=10)
            runner = PeriodicTaskRunner(state, {task.key: lambda: None},
                                        executor=lambda _handler, _timeout: (_ for _ in ()).throw(TimeoutError()))
            self.assertEqual(runner.run_once(now=10), ((task.key, "task_timeout"),))
            self.assertEqual(state.due(now=39), ())
            self.assertEqual(state.due(now=40)[0]["error_code"], "task_timeout")


if __name__ == "__main__":
    unittest.main()
