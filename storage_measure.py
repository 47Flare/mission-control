"""Bounded, read-only measurement of a pre-opened hosting directory tree.

The caller must open the root from trusted host configuration using O_NOFOLLOW.
This module never accepts a filesystem path and never returns directory names.
"""
from __future__ import annotations

from datetime import datetime, timezone
import stat
import time


MAX_NODES = 100_000
MAX_BYTES = 2**63 - 1
MAX_SECONDS = 15.0
_BLOCK_SIZE = 512


def measure_directory_fd(root_fd, root_device, *, iterdir, stat_at,
                         open_directory, close_fd, monotonic=time.monotonic,
                         now=lambda: datetime.now(timezone.utc),
                         max_nodes=MAX_NODES, max_seconds=MAX_SECONDS,
                         max_bytes=MAX_BYTES):
    """Return a sanitized complete/partial/unavailable result.

    `stat_at` must not follow symlinks and `open_directory` must use a
    directory-relative O_NOFOLLOW open. Only allocated blocks of regular files
    are counted. Symlinks, mount points, special files, races, inaccessible
    entries and exhausted limits make the result partial; none are traversed.
    """
    if (type(root_fd) is not int or type(root_device) is not int
            or type(max_nodes) is not int or not 1 <= max_nodes <= MAX_NODES
            or isinstance(max_seconds, bool)
            or not isinstance(max_seconds, (int, float))
            or not 0 < max_seconds <= MAX_SECONDS
            or type(max_bytes) is not int or not 0 <= max_bytes <= MAX_BYTES):
        raise ValueError("storage_measure_limits_invalid")
    started = monotonic()
    deadline = started + max_seconds
    total = 0
    visited = 0
    inodes = set()
    complete = True
    error_code = None
    pending = [root_fd]
    opened_fds = set()
    root_error = False
    try:
        while pending:
            directory_fd = pending.pop()
            try:
                try:
                    entries = iterdir(directory_fd)
                except OSError:
                    complete = False
                    error_code = error_code or "directory_unavailable"
                    if directory_fd == root_fd:
                        root_error = True
                    continue
                try:
                    if monotonic() >= deadline:
                        complete = False
                        error_code = "measurement_timeout"
                        pending.clear()
                        continue
                    for entry in entries:
                        if monotonic() >= deadline:
                            complete = False
                            error_code = "measurement_timeout"
                            pending.clear()
                            break
                        name = getattr(entry, "name", entry)
                        if not isinstance(name, str):
                            complete = False
                            error_code = error_code or "entry_unavailable"
                            continue
                        visited += 1
                        if visited > max_nodes:
                            complete = False
                            error_code = "measurement_node_limit"
                            pending.clear()
                            break
                        try:
                            item = stat_at(name, directory_fd)
                        except OSError:
                            complete = False
                            error_code = error_code or "entry_unavailable"
                            continue
                        if item.st_dev != root_device:
                            complete = False
                            error_code = error_code or "mount_boundary_skipped"
                            continue
                        if stat.S_ISDIR(item.st_mode):
                            try:
                                child_fd = open_directory(name, directory_fd)
                            except OSError:
                                complete = False
                                error_code = error_code or "directory_unavailable"
                                continue
                            pending.append(child_fd)
                            opened_fds.add(child_fd)
                        elif stat.S_ISREG(item.st_mode):
                            inode = (item.st_dev, item.st_ino)
                            if inode in inodes:
                                continue
                            inodes.add(inode)
                            blocks = getattr(item, "st_blocks", None)
                            if type(blocks) is not int or blocks < 0:
                                complete = False
                                error_code = error_code or "allocated_size_unavailable"
                                continue
                            allocated = blocks * _BLOCK_SIZE
                            if allocated > max_bytes - total:
                                complete = False
                                error_code = "measurement_byte_limit"
                                pending.clear()
                                break
                            total += allocated
                        else:
                            complete = False
                            error_code = error_code or "unsupported_entry_skipped"
                finally:
                    close_entries = getattr(entries, "close", None)
                    if callable(close_entries):
                        close_entries()
            finally:
                if directory_fd != root_fd:
                    close_fd(directory_fd)
                    opened_fds.discard(directory_fd)
    except Exception:
        # Sanitized fail-closed handling; never return exception text or path.
        return {"usage_bytes": None, "measured_at": now().isoformat(timespec="seconds"),
                "completeness": "unavailable", "error_code": "measurement_failed"}
    finally:
        for fd in tuple(opened_fds):
            try:
                close_fd(fd)
            except OSError:
                pass
    if root_error:
        return {"usage_bytes": None, "measured_at": now().isoformat(timespec="seconds"),
                "completeness": "unavailable", "error_code": error_code or "directory_unavailable"}
    return {"usage_bytes": total,
            "measured_at": now().isoformat(timespec="seconds"),
            "completeness": "complete" if complete else "partial",
            "error_code": None if complete else (error_code or "measurement_incomplete")}
