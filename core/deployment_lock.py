"""Shared global deployment flock contract used by Core and host writers."""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import stat
import time


GLOBAL_DEPLOYMENT_LOCK = Path("/run/lock/47flare-plugin-deploy.lock")


class DeploymentLockError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _expected_gid() -> int:
    try:
        import grp
        return grp.getgrnam("flarecore").gr_gid
    except (ImportError, KeyError):
        raise DeploymentLockError("deployment_lock_group_unavailable") from None


def _validate_parent_chain(path: Path) -> None:
    cursor = Path(path.anchor)
    try:
        for part in path.parts[1:]:
            cursor /= part
            info = cursor.stat(follow_symlinks=False)
            mode = stat.S_IMODE(info.st_mode)
            sticky_root_tmp = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                    or (mode & 0o022 and not sticky_root_tmp)):
                raise DeploymentLockError("deployment_lock_parent_invalid")
    except DeploymentLockError:
        raise
    except OSError:
        raise DeploymentLockError("deployment_lock_parent_invalid") from None


@contextmanager
def deployment_lock(mode: str, *, path: Path = GLOBAL_DEPLOYMENT_LOCK,
                    timeout: float = 0):
    """Lock an existing root:flarecore 0640 inode; never create or replace it.

    The fixed mode intentionally permits Core (flarecore) to open the inode
    read-only. Linux flock works on a read-only descriptor for shared and
    exclusive advisory locks.
    """
    if (os.name != "posix" or mode not in {"shared", "exclusive"}
            or not isinstance(path, Path) or not path.is_absolute()):
        raise DeploymentLockError("deployment_lock_configuration_invalid")
    if type(timeout) not in (int, float) or timeout < 0 or timeout > 300:
        raise DeploymentLockError("deployment_lock_configuration_invalid")
    import fcntl
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    _validate_parent_chain(path.parent)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise DeploymentLockError("deployment_lock_unavailable") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != 0 or info.st_gid != _expected_gid()
                or stat.S_IMODE(info.st_mode) != 0o640):
            raise DeploymentLockError("deployment_lock_invalid")
        operation = fcntl.LOCK_SH if mode == "shared" else fcntl.LOCK_EX
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, operation | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise DeploymentLockError("deployment_lock_busy") from None
                time.sleep(min(0.05, max(0, deadline - time.monotonic())))
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
