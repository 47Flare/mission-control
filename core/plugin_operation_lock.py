"""Host-owned read/write coordination for plugin operations.

Composition and worker callbacks are readers: they may coexist while loading
the same immutable, currently selected plugin code. State changes and artifact
promotion are writers and remain mutually exclusive with every reader/writer.
The OS lock is advisory and is released automatically when a process exits.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import json
import logging
import os
from pathlib import Path
import re
import stat
import threading
import time
import uuid


class PluginOperationBusy(RuntimeError):
    """Another host process currently owns an incompatible plugin lock."""


_LOGGER = logging.getLogger("47flare.plugin_operation_lock")
_OWNER_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_THREAD_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, "_ThreadRWLock"] = {}


def _emit(event: str, **fields) -> None:
    """Write bounded JSON diagnostics; never include exception or user data."""
    payload = {"event": event, **fields}
    _LOGGER.info("%s", json.dumps(payload, sort_keys=True, separators=(",", ":")))


class _ThreadRWLock:
    """Writer-preferring process-local half of the cross-process RW lock."""

    def __init__(self):
        self._condition = threading.Condition()
        self._readers = 0
        self._writer = False
        self._waiting_writers = 0

    @staticmethod
    def _remaining(deadline):
        return max(0.0, deadline - time.monotonic())

    def acquire_shared(self, deadline):
        with self._condition:
            while self._writer or self._waiting_writers:
                remaining = self._remaining(deadline)
                if remaining <= 0:
                    return False
                self._condition.wait(remaining)
            self._readers += 1
            return True

    def release_shared(self):
        with self._condition:
            self._readers -= 1
            if self._readers == 0:
                self._condition.notify_all()

    def acquire_exclusive(self, deadline):
        with self._condition:
            self._waiting_writers += 1
            try:
                while self._writer or self._readers:
                    remaining = self._remaining(deadline)
                    if remaining <= 0:
                        return False
                    self._condition.wait(remaining)
                self._writer = True
                return True
            finally:
                self._waiting_writers -= 1

    def release_exclusive(self):
        with self._condition:
            self._writer = False
            self._condition.notify_all()


def _process_start_token(pid: int) -> str | None:
    """Return Linux /proc start ticks, which disambiguate PID reuse."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        tail = raw[raw.rfind(")") + 2:].split()  # field 3 onward
        return tail[19]  # field 22: process start time since boot
    except (OSError, IndexError, ValueError):
        return None


def _valid_owner(value: str) -> str:
    if not isinstance(value, str) or not _OWNER_RE.fullmatch(value):
        raise ValueError("plugin_operation_owner_invalid")
    return value


class PluginOperationLock:
    """Private, advisory read/write lock shared by cooperating Core processes.

    ``shared`` is for plugin composition and worker callbacks. ``exclusive``
    is for desired-state changes and artifact promotion. Shared holders may
    coexist; an exclusive holder excludes every other operation.
    """

    def __init__(self, instance_root: str | os.PathLike[str], *,
                 timeout: float = 0.0, owner: str = "plugin_operation",
                 namespace: str = "operations"):
        root = Path(instance_root).expanduser()
        if not root.is_absolute() or root.is_symlink() or not root.is_dir():
            raise ValueError("plugin_operation_root_invalid")
        self.root = root.resolve(strict=True)
        if os.name != "nt":
            root_info = self.root.stat()
            if ((root_info.st_uid != os.geteuid() and os.geteuid() != 0)
                    or root_info.st_mode & 0o077):
                raise ValueError("plugin_operation_root_permissions_invalid")
        if type(timeout) not in (int, float) or timeout < 0 or timeout > 300:
            raise ValueError("plugin_operation_timeout_invalid")
        self.timeout = float(timeout)
        self.owner = _valid_owner(owner)
        if namespace not in {"operations", "composition"}:
            raise ValueError("plugin_operation_namespace_invalid")
        self.namespace = namespace
        suffix = "operations" if namespace == "operations" else "composition"
        self.path = self.root / f"plugin-{suffix}.lock"
        self.holders_path = self.root / f"plugin-{suffix}-holders"

    def _thread_lock(self):
        key = str(self.path)
        with _THREAD_GUARD:
            return _THREAD_LOCKS.setdefault(key, _ThreadRWLock())

    def _open(self, *, create):
        flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        # A privileged installer must not create a root-owned lock inside the
        # flarecore-owned instance directory. The service creates it first;
        # root may then open the existing inode for the same advisory flock.
        service_owned_root = (os.name != "nt" and os.geteuid() == 0
                              and self.root.stat().st_uid != 0)
        if create and not service_owned_root:
            flags |= os.O_CREAT
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError("plugin_operation_lock_invalid") from exc
            raise
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            os.close(fd)
            raise ValueError("plugin_operation_lock_invalid")
        if os.name != "nt":
            root_info = self.root.stat()
            permitted_owner = root_info.st_uid if os.geteuid() == 0 else os.geteuid()
            if info.st_uid != permitted_owner or info.st_mode & 0o077:
                os.close(fd)
                raise ValueError("plugin_operation_lock_permissions_invalid")
        return fd

    @staticmethod
    def _try_os_lock(fd, *, shared):
        if os.name == "nt":
            # Windows fallback is deliberately more restrictive: msvcrt
            # exposes an exclusive byte lock here, so shared requests serialize.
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
        operation = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
        try:
            fcntl.flock(fd, operation | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False

    @staticmethod
    def _unlock_os(fd):
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)

    def _ensure_holders_directory(self):
        try:
            self.holders_path.mkdir(mode=0o700)
        except FileExistsError:
            pass
        except OSError:
            return False
        try:
            info = self.holders_path.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                return False
            if os.name != "nt":
                root_info = self.root.stat()
                if os.geteuid() == 0 and info.st_uid != root_info.st_uid:
                    os.chown(self.holders_path, root_info.st_uid, root_info.st_gid)
                    info = self.holders_path.stat()
                if info.st_uid != root_info.st_uid or info.st_mode & 0o077:
                    return False
            return True
        except OSError:
            return False

    def _write_marker(self, operation_id: str, mode: str, started_at: str):
        if not self._ensure_holders_directory():
            return None
        marker = self.holders_path / f"{operation_id}.json"
        payload = {
            "schema": 1,
            "operation_id": operation_id,
            "owner": self.owner,
            "mode": mode,
            "pid": os.getpid(),
            "process_start": _process_start_token(os.getpid()),
            "started_at": started_at,
        }
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        try:
            fd = os.open(marker, flags, 0o600)
            try:
                if os.name != "nt":
                    info = os.fstat(fd)
                    root_info = self.root.stat()
                    if os.geteuid() == 0 and info.st_uid != root_info.st_uid:
                        os.fchown(fd, root_info.st_uid, root_info.st_gid)
                    if info.st_mode & 0o077:
                        os.fchmod(fd, 0o600)
                data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            return marker
        except OSError:
            return None

    def _read_markers(self):
        if not self._ensure_holders_directory():
            return []
        markers = []
        for marker in self.holders_path.glob("*.json"):
            try:
                if marker.is_symlink() or not marker.is_file():
                    continue
                info = marker.stat()
                if os.name != "nt":
                    root_info = self.root.stat()
                    if info.st_uid != root_info.st_uid or info.st_mode & 0o077:
                        continue
                value = json.loads(marker.read_text(encoding="utf-8"))
                if (isinstance(value, dict) and value.get("schema") == 1
                        and _OWNER_RE.fullmatch(value.get("owner", ""))
                        and value.get("mode") in {"shared", "exclusive"}
                        and isinstance(value.get("pid"), int)):
                    value["marker"] = marker
                    markers.append(value)
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                continue
        return markers

    def _discard_stale_markers_after_exclusive_acquire(self):
        # A held exclusive flock proves that no marker can represent a live
        # operation. Keep the lock file; remove only the dead-holder metadata.
        stale = self._read_markers()
        if not stale:
            return
        _emit("plugin_operation_lock_abandoned", namespace=self.namespace,
              owner=self.owner,
              result="unlocked_with_stale_metadata", stale_count=len(stale),
              stale_holders=self._public_markers(stale)[:50])
        for item in stale:
            try:
                item["marker"].unlink()
            except OSError:
                pass

    @contextmanager
    def _acquire(self, *, shared):
        mode = "shared" if shared else "exclusive"
        started_monotonic = time.monotonic()
        deadline = started_monotonic + self.timeout
        local = self._thread_lock()
        if shared:
            thread_acquired = local.acquire_shared(deadline)
        else:
            thread_acquired = local.acquire_exclusive(deadline)
        if not thread_acquired:
            waited_ms = round((time.monotonic() - started_monotonic) * 1000)
            _emit("plugin_operation_lock_busy", namespace=self.namespace,
                  owner=self.owner, mode=mode,
                  pid=os.getpid(), result="busy", waited_ms=waited_ms,
                  holders=self._public_markers(self._read_markers()))
            raise PluginOperationBusy("plugin_operation_busy")

        fd = None
        os_acquired = False
        marker = None
        operation_id = uuid.uuid4().hex
        started_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        try:
            fd = self._open(create=True)
            while not self._try_os_lock(fd, shared=shared):
                if time.monotonic() >= deadline:
                    waited_ms = round((time.monotonic() - started_monotonic) * 1000)
                    holders = self._read_markers()
                    _emit("plugin_operation_lock_busy", namespace=self.namespace,
                          owner=self.owner, mode=mode,
                          pid=os.getpid(), result="busy", waited_ms=waited_ms,
                          holders=self._public_markers(holders))
                    raise PluginOperationBusy("plugin_operation_busy")
                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
            os_acquired = True
            held_started_monotonic = time.monotonic()
            if not shared:
                self._discard_stale_markers_after_exclusive_acquire()
            marker = self._write_marker(operation_id, mode, started_at)
            waited_ms = round((time.monotonic() - started_monotonic) * 1000)
            _emit("plugin_operation_lock_acquired", namespace=self.namespace,
                  operation_id=operation_id,
                  owner=self.owner, mode=mode, pid=os.getpid(),
                  started_at=started_at, waited_ms=waited_ms,
                  metadata_status="recorded" if marker else "unavailable")
            result = "success"
            try:
                yield
            except BaseException:
                result = "error"
                raise
            finally:
                held_duration_ms = round((time.monotonic() - held_started_monotonic) * 1000)
                if marker is not None:
                    try:
                        marker.unlink()
                    except OSError:
                        pass
                _emit("plugin_operation_lock_released", namespace=self.namespace,
                      operation_id=operation_id,
                      owner=self.owner, mode=mode, pid=os.getpid(),
                      wait_ms=waited_ms, duration_ms=held_duration_ms,
                      result=result)
        finally:
            if fd is not None:
                if os_acquired:
                    self._unlock_os(fd)
                os.close(fd)
            if shared:
                local.release_shared()
            else:
                local.release_exclusive()

    @contextmanager
    def shared(self):
        """Coordinate compatible composition/callback work with exclusive writers."""
        with self._acquire(shared=True):
            yield

    @contextmanager
    def exclusive(self):
        """Serialize state changes and artifact promotion against all readers."""
        with self._acquire(shared=False):
            yield

    def inspect(self):
        """Report active, abandoned, or free state without deleting the lock.

        The kernel lock probe is authoritative. A leftover lock file alone is
        not an active lock; stale holder metadata is reported as abandoned.
        """
        markers = self._read_markers()
        try:
            fd = self._open(create=False)
        except FileNotFoundError:
            return {"state": "abandoned" if markers else "not_initialized",
                    "holders": self._public_markers(markers)}
        except (OSError, ValueError):
            return {"state": "unavailable", "holders": []}
        acquired = False
        try:
            acquired = self._try_os_lock(fd, shared=False)
            if acquired:
                return {"state": "abandoned" if markers else "free",
                        "holders": self._public_markers(markers)}
            return {"state": "active", "holders": self._public_markers(markers)}
        finally:
            if acquired:
                self._unlock_os(fd)
            os.close(fd)

    @staticmethod
    def _public_markers(markers):
        now = datetime.now(timezone.utc)
        result = []
        for row in markers:
            started_at = row.get("started_at")
            duration_ms = None
            try:
                started = datetime.fromisoformat(started_at)
                if started.tzinfo is not None:
                    duration_ms = max(0, round((now - started).total_seconds() * 1000))
            except (TypeError, ValueError):
                pass
            result.append({"operation_id": row.get("operation_id"),
                           "owner": row["owner"], "mode": row["mode"],
                           "pid": row["pid"], "started_at": started_at,
                           "duration_ms": duration_ms})
        return result
