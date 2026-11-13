import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.plugin_scheduler import PeriodicTask, PeriodicTaskRunner, SQLiteTaskState
from core.plugin_worker import _approved_task_declarations


class PeriodicTaskTests(unittest.TestCase):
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
