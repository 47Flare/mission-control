from __future__ import annotations

import multiprocessing
import tempfile
import threading
import unittest
from pathlib import Path

from core.plugin_operation_lock import PluginOperationBusy, PluginOperationLock


def _hold_lock(root, acquired, release):
    try:
        with PluginOperationLock(root, timeout=3).exclusive():
            acquired.set()
            release.wait(5)
    except Exception:
        acquired.set()


class PluginOperationLockTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_same_process_threads_are_excluded(self):
        lock = PluginOperationLock(self.root, timeout=0)
        entered = threading.Event()
        release = threading.Event()

        def holder():
            with lock.exclusive():
                entered.set()
                release.wait(2)

        thread = threading.Thread(target=holder)
        thread.start()
        self.assertTrue(entered.wait(1))
        try:
            with self.assertRaises(PluginOperationBusy):
                with lock.exclusive():
                    self.fail("lock unexpectedly admitted a concurrent thread")
        finally:
            release.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_separate_processes_are_excluded(self):
        context = multiprocessing.get_context("spawn")
        acquired = context.Event()
        release = context.Event()
        process = context.Process(target=_hold_lock,
                                  args=(str(self.root), acquired, release))
        process.start()
        try:
            self.assertTrue(acquired.wait(5))
            with self.assertRaises(PluginOperationBusy):
                with PluginOperationLock(self.root, timeout=0.15).exclusive():
                    self.fail("lock unexpectedly admitted a second process")
        finally:
            release.set()
            process.join(5)
            if process.is_alive():
                process.terminate()
                process.join(2)
        self.assertEqual(process.exitcode, 0)

    def test_rejects_symlink_lock_file(self):
        target = self.root / "target"
        target.write_text("", encoding="utf-8")
        lock_path = self.root / "plugin-operations.lock"
        try:
            lock_path.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is not available")
        with self.assertRaises(ValueError):
            with PluginOperationLock(self.root).exclusive():
                pass

    def test_releases_lock_after_exception(self):
        lock = PluginOperationLock(self.root, timeout=0)
        with self.assertRaisesRegex(RuntimeError, "synthetic"):
            with lock.exclusive():
                raise RuntimeError("synthetic")
        with lock.exclusive():
            pass


if __name__ == "__main__":
    unittest.main()
