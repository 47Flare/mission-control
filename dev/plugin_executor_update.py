"""Audited atomic updater for the CT 47000 plugin deployment executor.

This short-lived command is staged by the published ``plugin-dev.ps1``
workflow and run only inside CT 47000. It accepts no arbitrary destination,
shell command, or unpinned executor artifact.
"""
from __future__ import annotations

import argparse
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

try:
    import fcntl
except ImportError:  # Allows pure unit tests on Windows; production requires Linux.
    fcntl = None


ROOT = Path("/opt/47flare-core-standalone")
STAGING = ROOT / "staging"
BACKUPS = ROOT / "private-backups" / "plugin-executor-updates"
DESTINATION = Path("/usr/local/sbin/47flare-plugin-deploy.py")
DEPLOY_LOCK = Path("/run/lock/47flare-plugin-deploy.lock")
AUDIT_LOG = BACKUPS / "operations.jsonl"
UPDATER_VERSION = "1.2.0"
APPROVED_SOURCE_BRANCH = "integration/patricia-plugin-assistant-action-allowance-r2"
EXPECTED_CURRENT_SHA256 = "7c365b41008b8b57213f692cffb33fdb860c78e3655aaafb8b5b39ed945a1da6"
# Pinned after the candidate source and lifecycle changes have been reviewed.
APPROVED_EXECUTOR_SHA256 = "3110e3b2d053fbfd3ab998b88827654e735359180be1baa504a0ceee3f9f02bd"
EXECUTOR_STAGE_PATTERN = re.compile(r"plugin-executor-candidate-[0-9a-f]{32}\.py\Z")
UPDATER_STAGE_PATTERN = re.compile(r"plugin-executor-update-[0-9a-f]{32}\.py\Z")
SAFE_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
SAFE_BACKUP_ID = re.compile(r"plugin-deploy-executor-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\Z")


class UpdateError(RuntimeError):
    pass


def _fail(code: str) -> None:
    raise UpdateError(code)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _secure_file(path: Path, *, parent: Path, allow_group_read: bool = False) -> bytes:
    if path.parent != parent or path.is_symlink() or not path.is_file():
        _fail("executor_candidate_path_invalid")
    if os.name == "posix":
        info = path.stat()
        if info.st_uid != 0 or not stat.S_ISREG(info.st_mode):
            _fail("executor_candidate_owner_invalid")
        forbidden = 0o022 if allow_group_read else 0o077
        if stat.S_IMODE(info.st_mode) & forbidden:
            _fail("executor_candidate_permissions_invalid")
    body = path.read_bytes()
    if not body or len(body) > 2 * 1024 * 1024:
        _fail("executor_candidate_size_invalid")
    return body


def _ensure_private_dir(path: Path) -> None:
    if path.is_symlink():
        _fail("executor_backup_directory_invalid")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.is_dir() or path.is_symlink():
        _fail("executor_backup_directory_invalid")
    if os.name == "posix":
        os.chown(path, 0, 0)
        os.chmod(path, 0o700)
        info = path.stat()
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            _fail("executor_backup_directory_permissions_invalid")


@contextlib.contextmanager
def _deployment_lock():
    if fcntl is None or os.name != "posix":
        _fail("executor_update_platform_invalid")
    flags = os.O_RDWR | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(DEPLOY_LOCK, flags)
    except OSError:
        _fail("plugin_deployment_lock_unavailable")
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) & 0o077):
            _fail("plugin_deployment_lock_permissions_invalid")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            _fail("plugin_deployment_busy")
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _write_new(path: Path, body: bytes, *, mode: int = 0o700) -> None:
    temporary = path.with_name(path.name + f".new-{os.getpid()}")
    if temporary.exists() or temporary.is_symlink():
        _fail("executor_temporary_exists")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(temporary, flags, mode)
    try:
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "posix":
            if os.geteuid() == 0:
                os.chown(temporary, 0, 0)
            os.chmod(temporary, mode)
        os.replace(temporary, path)
        if os.name == "posix":
            dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except BaseException:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _append_audit(record: dict) -> None:
    _ensure_private_dir(BACKUPS)
    line = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(AUDIT_LOG, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and
                (info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077)):
            _fail("executor_audit_permissions_invalid")
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)


def _identity(source_branch: str, source_commit: str) -> dict:
    if source_branch != APPROVED_SOURCE_BRANCH or not SAFE_COMMIT.fullmatch(source_commit):
        _fail("executor_source_identity_invalid")
    return {"source_branch": source_branch, "source_commit": source_commit,
            "updater_version": UPDATER_VERSION}


def _verify_updater(expected_sha256: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        _fail("executor_updater_hash_invalid")
    path = Path(__file__)
    if (path.parent != STAGING or not UPDATER_STAGE_PATTERN.fullmatch(path.name)
            or _digest(_secure_file(path, parent=STAGING)) != expected_sha256):
        _fail("executor_updater_provenance_invalid")


def _require_root() -> None:
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        _fail("executor_update_requires_root_linux")
    if not STAGING.is_dir() or STAGING.is_symlink() or not ROOT.is_dir():
        _fail("executor_host_environment_invalid")


def install(*, candidate: Path, expected_current: str,
            candidate_sha256: str, source_branch: str,
            source_commit: str, updater_sha256: str) -> dict:
    _require_root()
    _verify_updater(updater_sha256)
    provenance = _identity(source_branch, source_commit)
    if expected_current != EXPECTED_CURRENT_SHA256:
        _fail("executor_predecessor_not_approved")
    if candidate_sha256 != APPROVED_EXECUTOR_SHA256:
        _fail("executor_candidate_hash_not_approved")
    if (candidate.parent != STAGING or candidate.is_symlink()
            or not EXECUTOR_STAGE_PATTERN.fullmatch(candidate.name)):
        _fail("executor_candidate_path_invalid")
    candidate_body = _secure_file(candidate, parent=STAGING)
    if _digest(candidate_body) != APPROVED_EXECUTOR_SHA256:
        _fail("executor_candidate_hash_mismatch")
    try:
        compile(candidate_body, str(DESTINATION), "exec")
    except (SyntaxError, ValueError):
        _fail("executor_candidate_syntax_invalid")

    with _deployment_lock():
        if DESTINATION.is_symlink() or not DESTINATION.is_file():
            _fail("executor_installed_file_invalid")
        current = _secure_file(DESTINATION, parent=DESTINATION.parent)
        current_sha = _digest(current)
        if current_sha != EXPECTED_CURRENT_SHA256:
            _fail("executor_installed_version_changed")
        _ensure_private_dir(BACKUPS)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_id = f"plugin-deploy-executor-{stamp}-{current_sha[:12]}"
        backup_path = BACKUPS / f"{backup_id}.py"
        manifest_path = BACKUPS / f"{backup_id}.json"
        if backup_path.exists() or manifest_path.exists():
            _fail("executor_backup_collision")
        _write_new(backup_path, current, mode=0o600)
        manifest = {
            "format": 1, "operation": "install", "backup_id": backup_id,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "previous_sha256": current_sha,
            "installed_sha256": APPROVED_EXECUTOR_SHA256,
            **provenance,
        }
        _write_new(manifest_path, (json.dumps(manifest, sort_keys=True) + "\n").encode(), mode=0o600)
        audit = {"event": "plugin_executor_update", "result": "prepared",
                 "operation": "install", "backup_id": backup_id,
                 "previous_sha256": current_sha,
                 "candidate_sha256": APPROVED_EXECUTOR_SHA256, **provenance}
        _append_audit(audit)
        try:
            _write_new(DESTINATION, candidate_body, mode=0o600)
            installed_sha = _digest(DESTINATION.read_bytes())
            if installed_sha != APPROVED_EXECUTOR_SHA256:
                _write_new(DESTINATION, current, mode=0o600)
                _fail("executor_postinstall_hash_mismatch")
            _append_audit({**audit, "result": "installed", "installed_sha256": installed_sha})
        except BaseException:
            if DESTINATION.is_file() and _digest(DESTINATION.read_bytes()) != current_sha:
                _write_new(DESTINATION, current, mode=0o600)
            try:
                _append_audit({**audit, "result": "failed"})
            except OSError:
                pass
            raise
        return {"status": "installed", "version": UPDATER_VERSION,
                "sha256": installed_sha, "backup_id": backup_id,
                "source_branch": source_branch, "source_commit": source_commit}


def rollback(*, backup_id: str, expected_current: str,
             source_branch: str, source_commit: str,
             updater_sha256: str) -> dict:
    _require_root()
    _verify_updater(updater_sha256)
    provenance = _identity(source_branch, source_commit)
    if not SAFE_BACKUP_ID.fullmatch(backup_id):
        _fail("executor_backup_id_invalid")
    if expected_current != APPROVED_EXECUTOR_SHA256:
        _fail("executor_rollback_current_not_approved")
    backup_path = BACKUPS / f"{backup_id}.py"
    manifest_path = BACKUPS / f"{backup_id}.json"
    if backup_path.parent != BACKUPS or manifest_path.parent != BACKUPS:
        _fail("executor_backup_path_invalid")
    backup_body = _secure_file(backup_path, parent=BACKUPS)
    manifest = json.loads(_secure_file(manifest_path, parent=BACKUPS))
    if (manifest.get("backup_id") != backup_id
            or manifest.get("previous_sha256") != EXPECTED_CURRENT_SHA256
            or manifest.get("installed_sha256") != APPROVED_EXECUTOR_SHA256
            or _digest(backup_body) != EXPECTED_CURRENT_SHA256):
        _fail("executor_backup_manifest_invalid")
    try:
        compile(backup_body, str(DESTINATION), "exec")
    except (SyntaxError, ValueError):
        _fail("executor_backup_syntax_invalid")
    with _deployment_lock():
        current = _secure_file(DESTINATION, parent=DESTINATION.parent)
        if _digest(current) != APPROVED_EXECUTOR_SHA256:
            _fail("executor_installed_version_changed")
        audit = {"event": "plugin_executor_update", "result": "prepared",
                 "operation": "rollback", "backup_id": backup_id,
                 "previous_sha256": APPROVED_EXECUTOR_SHA256,
                 "candidate_sha256": EXPECTED_CURRENT_SHA256, **provenance}
        _append_audit(audit)
        try:
            _write_new(DESTINATION, backup_body, mode=0o700)
            restored_sha = _digest(DESTINATION.read_bytes())
            if restored_sha != EXPECTED_CURRENT_SHA256:
                _fail("executor_rollback_hash_mismatch")
            _append_audit({**audit, "result": "rolled_back", "installed_sha256": restored_sha})
        except BaseException:
            if DESTINATION.is_file() and _digest(DESTINATION.read_bytes()) != _digest(current):
                _write_new(DESTINATION, current, mode=0o700)
            try:
                _append_audit({**audit, "result": "rollback_failed"})
            except OSError:
                pass
            raise
    return {"status": "rolled_back", "version": "legacy-7c365b4",
            "sha256": restored_sha, "backup_id": backup_id,
            "source_branch": source_branch, "source_commit": source_commit}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    update = sub.add_parser("install")
    update.add_argument("--candidate", type=Path, required=True)
    update.add_argument("--expected-current", required=True)
    update.add_argument("--candidate-sha256", required=True)
    update.add_argument("--source-branch", required=True)
    update.add_argument("--source-commit", required=True)
    update.add_argument("--updater-sha256", required=True)
    revert = sub.add_parser("rollback")
    revert.add_argument("--backup-id", required=True)
    revert.add_argument("--expected-current", required=True)
    revert.add_argument("--source-branch", required=True)
    revert.add_argument("--source-commit", required=True)
    revert.add_argument("--updater-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "install":
            result = install(candidate=args.candidate,
                             expected_current=args.expected_current,
                             candidate_sha256=args.candidate_sha256,
                             source_branch=args.source_branch,
                             source_commit=args.source_commit,
                             updater_sha256=args.updater_sha256)
        else:
            result = rollback(backup_id=args.backup_id,
                              expected_current=args.expected_current,
                              source_branch=args.source_branch,
                              source_commit=args.source_commit,
                              updater_sha256=args.updater_sha256)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (UpdateError, OSError, ValueError, json.JSONDecodeError) as exc:
        code = str(exc) if isinstance(exc, UpdateError) else "executor_update_failed"
        print(json.dumps({"status": "rejected", "reason": code}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
