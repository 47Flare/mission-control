"""Host-owned process lock shared by plugin installation and composition.

This lock is deliberately distinct from ``plugin-scheduler.lock``.  All
processes that can mutate plugin artifacts, compose a plugin manager, change
desired state, or invoke plugin worker callbacks must use this same lock path.
It is an advisory OS lock: it coordinates cooperating Core processes, not
untrusted processes with write access to the instance directory.
"""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import stat
import threading
import time


class PluginOperationBusy(RuntimeError):
    """Another host process currently owns the plugin-operation lock."""


_THREAD_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.Lock] = {}


def _try_os_lock(fd: int) -> bool:
    if os.name == "nt":
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"\0")
            os.fsync(fd)
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    import fcntl
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False


def _unlock_os(fd: int) -> None:
    if os.name == "nt":
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_UN)


class PluginOperationLock:
    """A fail-closed, cross-process exclusive lock rooted in private host state."""

    def __init__(self, instance_root: str | os.PathLike[str], *, timeout: float = 0.0):
        root = Path(instance_root).expanduser()
        if not root.is_absolute() or root.is_symlink() or not root.is_dir():
            raise ValueError("plugin_operation_root_invalid")
        self.root = root.resolve(strict=True)
        if os.name != "nt":
            root_info = self.root.stat()
            if (root_info.st_uid != os.geteuid() and os.geteuid() != 0
                    or root_info.st_mode & 0o077):
                raise ValueError("plugin_operation_root_permissions_invalid")
        if type(timeout) not in (int, float) or timeout < 0 or timeout > 300:
            raise ValueError("plugin_operation_timeout_invalid")
        self.timeout = float(timeout)
        self.path = self.root / "plugin-operations.lock"

    @contextmanager
    def exclusive(self):
        key = str(self.path)
        with _THREAD_GUARD:
            local = _THREAD_LOCKS.setdefault(key, threading.Lock())
        deadline = time.monotonic() + self.timeout
        remaining = max(0.0, deadline - time.monotonic())
        if not local.acquire(timeout=remaining):
            raise PluginOperationBusy("plugin_operation_busy")
        fd = None
        acquired = False
        try:
            if self.path.is_symlink():
                raise ValueError("plugin_operation_lock_invalid")
            # A privileged installer may lock the private runtime directory,
            # but must not create a root-owned file that the web/worker UID
            # could not subsequently open.
            if os.name != "nt" and os.geteuid() == 0 and self.root.stat().st_uid != 0:
                flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            else:
                flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            if hasattr(os, "O_CLOEXEC"):
                flags |= os.O_CLOEXEC
            fd = os.open(self.path, flags, 0o600)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("plugin_operation_lock_invalid")
            if os.name != "nt":
                permitted_owner = self.root.stat().st_uid if os.geteuid() == 0 else os.geteuid()
                if info.st_uid != permitted_owner or info.st_mode & 0o077:
                    raise ValueError("plugin_operation_lock_permissions_invalid")
            while not _try_os_lock(fd):
                if time.monotonic() >= deadline:
                    raise PluginOperationBusy("plugin_operation_busy")
                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
            acquired = True
            yield
        finally:
            if fd is not None:
                if acquired:
                    _unlock_os(fd)
                os.close(fd)
            local.release()
