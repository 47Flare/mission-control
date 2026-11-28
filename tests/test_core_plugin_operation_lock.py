from __future__ import annotations

import multiprocessing
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path

from core.plugin_operation_lock import PluginOperationBusy, PluginOperationLock


def _hold_lock(root, acquired, release):
    try:
        with PluginOperationLock(root, timeout=3, owner="synthetic_writer").exclusive():
            acquired.set()
            release.wait(5)
    except Exception:
        acquired.set()


def _hold_shared_lock(root, acquired, release):
    try:
        with PluginOperationLock(root, timeout=3, owner="synthetic_reader").shared():
            acquired.set()
            release.wait(5)
    except Exception:
        acquired.set()


def _abandon_lock(root, acquired):
    lock = PluginOperationLock(root, timeout=3, owner="synthetic_crash")
    with lock.exclusive():
        acquired.set()
        os._exit(0)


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
        lock = PluginOperationLock(self.root, timeout=0, owner="synthetic_exception")
        with self.assertRaisesRegex(RuntimeError, "synthetic"):
            with lock.exclusive():
                raise RuntimeError("synthetic")
        with lock.exclusive():
            pass

    @unittest.skipIf(os.name == "nt", "POSIX ownership semantics")
    def test_privileged_process_never_creates_root_owned_lock_in_service_root(self):
        if os.geteuid() != 0:
            self.skipTest("requires a privileged test process")
        import pwd
        service = pwd.getpwnam("flarecore")
        os.chown(self.root, service.pw_uid, service.pw_gid)
        os.chmod(self.root, 0o700)
        lock_path = self.root / "plugin-operations.lock"

        with self.assertRaises(FileNotFoundError):
            with PluginOperationLock(self.root, owner="synthetic_root").exclusive():
                self.fail("privileged lock owner unexpectedly created a lock inode")
        self.assertFalse(lock_path.exists())

        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.fchown(fd, service.pw_uid, service.pw_gid)
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        with PluginOperationLock(self.root, owner="synthetic_root").exclusive():
            pass
        self.assertEqual(lock_path.stat().st_uid, service.pw_uid)
        self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)

    def test_inspect_reports_active_owner_and_does_not_confuse_lock_file(self):
        lock = PluginOperationLock(self.root, timeout=1, owner="synthetic_reader")
        entered = threading.Event()
        release = threading.Event()

        def holder():
            with lock.shared():
                entered.set()
                release.wait(2)

        thread = threading.Thread(target=holder)
        thread.start()
        self.assertTrue(entered.wait(1))
        try:
            state = lock.inspect()
            self.assertEqual(state["state"], "active")
            self.assertEqual(state["holders"][0]["owner"], "synthetic_reader")
            self.assertRegex(state["holders"][0]["operation_id"], r"^[0-9a-f]{32}$")
            self.assertGreaterEqual(state["holders"][0]["duration_ms"], 0)
        finally:
            release.set()
            thread.join(2)
        self.assertEqual(lock.inspect()["state"], "free")
        self.assertTrue((self.root / "plugin-operations.lock").exists())

    @unittest.skipIf(os.name == "nt", "Windows fallback serializes shared OS locks")
    def test_shared_threads_coexist_and_writer_waits(self):
        lock = PluginOperationLock(self.root, timeout=1, owner="synthetic_reader")
        entered = [threading.Event(), threading.Event()]
        release = threading.Event()

        def reader(index):
            with lock.shared():
                entered[index].set()
                release.wait(2)

        threads = [threading.Thread(target=reader, args=(index,)) for index in range(2)]
        for thread in threads:
            thread.start()
        try:
            self.assertTrue(entered[0].wait(1))
            self.assertTrue(entered[1].wait(1))
            with self.assertRaises(PluginOperationBusy):
                with PluginOperationLock(self.root, timeout=0,
                                         owner="synthetic_writer").exclusive():
                    self.fail("writer entered while shared readers were active")
        finally:
            release.set()
            for thread in threads:
                thread.join(2)
        self.assertTrue(all(not thread.is_alive() for thread in threads))

    @unittest.skipIf(os.name == "nt", "Windows fallback serializes shared OS locks")
    def test_separate_process_shared_readers_coexist(self):
        context = multiprocessing.get_context("spawn")
        release = context.Event()
        acquired = [context.Event(), context.Event()]
        processes = [context.Process(target=_hold_shared_lock,
                                     args=(str(self.root), event, release))
                     for event in acquired]
        for process in processes:
            process.start()
        try:
            self.assertTrue(acquired[0].wait(5))
            self.assertTrue(acquired[1].wait(5))
            with self.assertRaises(PluginOperationBusy):
                with PluginOperationLock(self.root, timeout=0,
                                         owner="synthetic_writer").exclusive():
                    self.fail("writer entered while cross-process readers were active")
        finally:
            release.set()
            for process in processes:
                process.join(5)
                if process.is_alive():
                    process.terminate()
                    process.join(2)
        self.assertTrue(all(process.exitcode == 0 for process in processes))

    def test_abandoned_operation_is_distinguished_without_deleting_lock(self):
        context = multiprocessing.get_context("spawn")
        acquired = context.Event()
        process = context.Process(target=_abandon_lock,
                                  args=(str(self.root), acquired))
        process.start()
        self.assertTrue(acquired.wait(5))
        process.join(5)
        self.assertEqual(process.exitcode, 0)

        lock = PluginOperationLock(self.root, timeout=1, owner="synthetic_inspector")
        state = lock.inspect()
        self.assertEqual(state["state"], "abandoned")
        self.assertTrue((self.root / "plugin-operations.lock").exists())
        self.assertEqual(state["holders"][0]["owner"], "synthetic_crash")

        # Acquiring the real lock logs and removes only stale diagnostic
        # metadata after exclusive OS ownership is proved.
        with lock.exclusive():
            pass
        self.assertTrue((self.root / "plugin-operations.lock").exists())
        self.assertEqual(lock.inspect()["state"], "free")

    @unittest.skipIf(os.name == "nt", "Windows fallback serializes shared OS locks")
    def test_composition_excludes_writers_but_allows_callbacks_and_serializes_composers(self):
        entered = threading.Event()
        release = threading.Event()

        def compose():
            with PluginOperationLock(
                    self.root, timeout=1, owner="synthetic_composition",
                    namespace="composition").exclusive():
                with PluginOperationLock(
                        self.root, timeout=1,
                        owner="synthetic_composition").shared():
                    entered.set()
                    release.wait(2)

        thread = threading.Thread(target=compose)
        thread.start()
        self.assertTrue(entered.wait(1))
        try:
            with self.assertRaises(PluginOperationBusy):
                with PluginOperationLock(
                        self.root, timeout=0,
                        owner="synthetic_writer").exclusive():
                    self.fail("writer entered during composition")
            with self.assertRaises(PluginOperationBusy):
                with PluginOperationLock(
                        self.root, timeout=0,
                        owner="synthetic_second_composition",
                        namespace="composition").exclusive():
                    self.fail("second composition entered concurrently")
            # Worker callbacks use a shared operation lease, so they do not
            # block Dashboard composition or vice versa.
            with PluginOperationLock(
                    self.root, timeout=0,
                    owner="synthetic_callback").shared():
                pass
        finally:
            release.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
