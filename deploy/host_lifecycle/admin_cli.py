"""Independent root-TTY entrypoint for first Host Lifecycle bootstrap.

This command is intentionally separate from the Gateway and lifecycle service.
It accepts identifiers only; package paths, target paths and systemd commands
are fixed by the bootstrap contract.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import os
from pathlib import Path
import secrets
import stat
import sys
import re
try:
    import fcntl
except ImportError:  # Keep parser/unit tests importable on Windows.
    fcntl = None

from .bootstrap_contract import (
    BOOTSTRAP_BACKUP_ROOT, BOOTSTRAP_TRUST_PATH, BootstrapIntent, BootstrapPackageReader,
    BootstrapTrustStore, FileBootstrapApprovalVerifier,
)
from .bootstrap_executor import HostBootstrapExecutor
from .service import FlockDeploymentLock, LifecycleError


_FIXED_DIRS = (
    (Path("/etc/47flare"), 0o755, "root"),
    (Path("/etc/47flare/host-lifecycle"), 0o750, "flarecore"),
    (Path("/var/lib/47flare-host-bootstrap"), 0o700, "root"),
    (Path("/var/lib/47flare-host-bootstrap/packages"), 0o700, "root"),
    (Path("/var/lib/47flare-host-bootstrap/approvals"), 0o700, "root"),
    (Path(BOOTSTRAP_BACKUP_ROOT), 0o700, "root"),
    (Path("/var/lib/47flare-host-lifecycle"), 0o700, "root"),
    (Path("/var/lib/47flare-host-lifecycle/artifacts"), 0o700, "root"),
    # MCP bundle artifacts use this separate fixed namespace; the operation
    # ledger remains under /var/lib/47flare-host-lifecycle.
    (Path("/var/lib/47flare"), 0o755, "root"),
    (Path("/var/lib/47flare/host-lifecycle"), 0o700, "root"),
    (Path("/var/lib/47flare/host-lifecycle/artifacts"), 0o700, "root"),
    (Path("/opt/47flare-core-standalone/mcp"), 0o755, "root"),
    (Path("/opt/47flare-core-standalone/staging"), 0o700, "root"),
    (Path("/opt/47flare-core-standalone/private-backups"), 0o700, "root"),
    (Path("/opt/47flare-core-standalone/private-backups/mcp-host"), 0o700, "root"),
    (Path("/etc/systemd/system/47flare-core-standalone.service.d"), 0o755, "root"),
)
_AUDIT_PATH = Path("/var/lib/47flare-host-bootstrap/admin-audit.jsonl")
_LOG = logging.getLogger("47flare.host_bootstrap_admin")


def _require_admin_tty() -> None:
    if os.name != "posix" or os.geteuid() != 0:
        raise LifecycleError("host_bootstrap_admin_required")
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise LifecycleError("host_bootstrap_admin_tty_required")


def _ensure_fixed_directory(path: Path, mode: int, group_name: str) -> None:
    parent = path.parent.stat(follow_symlinks=False)
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
            or stat.S_IMODE(parent.st_mode) & 0o022):
        raise LifecycleError("host_bootstrap_admin_parent_invalid")
    if not os.path.lexists(path):
        path.mkdir(mode=mode, parents=False)
        import grp
        os.chown(path, 0, grp.getgrnam(group_name).gr_gid)
    info = path.stat(follow_symlinks=False)
    import grp
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
            or info.st_gid != grp.getgrnam(group_name).gr_gid
            or stat.S_IMODE(info.st_mode) != mode):
        raise LifecycleError("host_bootstrap_admin_directory_invalid")


def _provision_global_lock(path: Path = Path("/run/lock/47flare-plugin-deploy.lock")) -> None:
    """Create/migrate the one fixed global inode during root-only provisioning."""
    if os.name != "posix" or fcntl is None or not isinstance(path, Path) or not path.is_absolute():
        raise LifecycleError("host_bootstrap_platform_unsupported")
    import grp
    cursor = Path(path.anchor)
    try:
        for part in path.parent.parts[1:]:
            cursor /= part
            parent = cursor.stat(follow_symlinks=False)
            mode = stat.S_IMODE(parent.st_mode)
            sticky_root_tmp = parent.st_uid == 0 and bool(parent.st_mode & stat.S_ISVTX)
            if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
                    or (mode & 0o022 and not sticky_root_tmp)):
                raise LifecycleError("host_bootstrap_global_lock_parent_invalid")
    except LifecycleError:
        raise
    except OSError:
        raise LifecycleError("host_bootstrap_global_lock_parent_invalid") from None
    expected_gid = grp.getgrnam("flarecore").gr_gid
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        created = True
    except FileExistsError:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        created = False
    original = None
    locked = False
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0:
            raise LifecycleError("host_bootstrap_global_lock_invalid")
        original = (info.st_dev, info.st_ino, info.st_gid, stat.S_IMODE(info.st_mode))
        old_contract = info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o600
        new_contract = info.st_gid == expected_gid and stat.S_IMODE(info.st_mode) == 0o640
        if not created and not (old_contract or new_contract):
            raise LifecycleError("host_bootstrap_global_lock_invalid")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locked = True
        if not new_contract:
            os.fchown(fd, 0, expected_gid)
            os.fchmod(fd, 0o640)
            os.fsync(fd)
    except BlockingIOError:
        raise LifecycleError("host_bootstrap_global_lock_busy") from None
    except (OSError, LifecycleError) as exc:
        if locked and original is not None and (created or original[2:] != (expected_gid, 0o640)):
            try:
                current = os.stat(path, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != original[:2]:
                    raise OSError("global lock inode changed")
                if created:
                    os.unlink(path)
                    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                    try:
                        os.fsync(parent_fd)
                    finally:
                        os.close(parent_fd)
                else:
                    os.fchown(fd, 0, original[2])
                    os.fchmod(fd, original[3])
                    os.fsync(fd)
            except OSError:
                raise LifecycleError("host_bootstrap_global_lock_recovery_required") from None
        if isinstance(exc, LifecycleError):
            raise
        raise LifecycleError("host_bootstrap_global_lock_provision_failed") from None
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _read_public_key(role: str, prompt=input) -> tuple[str, bytes]:
    key_id = prompt(f"{role} key id: ").strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", key_id):
        raise LifecycleError("host_bootstrap_public_key_invalid")
    encoded = prompt(f"{role} Ed25519 public key (base64url): ").strip()
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
    except Exception:
        raise LifecycleError("host_bootstrap_public_key_invalid") from None
    if (base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != encoded
            or len(raw) != 32):
        raise LifecycleError("host_bootstrap_public_key_invalid")
    fingerprint = hashlib.sha256(raw).hexdigest()
    print(f"{role} public-key SHA256 fingerprint: {fingerprint}")
    expected = prompt(f"Type the independently verified {role} fingerprint: ").strip().lower()
    if not secrets.compare_digest(expected, fingerprint):
        raise LifecycleError("host_bootstrap_fingerprint_confirmation_failed")
    return key_id, raw


def provision_trust(*, prompt=input) -> None:
    _require_admin_tty()
    trust_path = Path(BOOTSTRAP_TRUST_PATH)
    if os.path.lexists(trust_path):
        raise LifecycleError("host_bootstrap_trust_already_provisioned")
    manifest_key = _read_public_key("manifest", prompt)
    approval_key = _read_public_key("approval", prompt)
    if manifest_key[0] == approval_key[0] or manifest_key[1] == approval_key[1]:
        raise LifecycleError("host_bootstrap_trust_roles_must_be_separate")
    for path, mode, group in _FIXED_DIRS:
        _ensure_fixed_directory(path, mode, group)
    _provision_global_lock()
    _ensure_audit_file()
    _audit("provision_trust", status="started")
    value = {
        "manifest_keys": {manifest_key[0]: base64.urlsafe_b64encode(manifest_key[1]).decode().rstrip("=")},
        "approval_keys": {approval_key[0]: base64.urlsafe_b64encode(approval_key[1]).decode().rstrip("=")},
    }
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    temp = trust_path.parent / (".bootstrap-trust." + secrets.token_hex(16))
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short trust-store write")
            view = view[written:]
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            temp.unlink()
        except OSError:
            pass
        raise LifecycleError("host_bootstrap_trust_write_failed") from None
    else:
        os.close(fd)
    linked = False
    try:
        os.link(temp, trust_path, follow_symlinks=False)
        linked = True
        temp.unlink()
        parent_fd = os.open(trust_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        if linked:
            try:
                trust_path.unlink()
                parent_fd = os.open(trust_path.parent,
                                    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                try:
                    os.fsync(parent_fd)
                finally:
                    os.close(parent_fd)
            except OSError:
                raise LifecycleError("host_bootstrap_trust_recovery_required") from None
        raise LifecycleError("host_bootstrap_trust_write_failed") from None


def _ensure_audit_file() -> None:
    try:
        fd = os.open(_AUDIT_PATH, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        fd = os.open(_AUDIT_PATH, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            os.close(fd)
            raise LifecycleError("host_bootstrap_audit_file_invalid")
        os.close(fd)
        return
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)


def _audit(action: str, *, status: str, request_id: str | None = None,
           manifest_id: str | None = None, reason: str | None = None) -> None:
    if fcntl is None:
        raise LifecycleError("host_bootstrap_platform_unsupported")
    import time
    value = {"ts": int(time.time()), "event": "host_bootstrap_admin",
             "action": action, "status": status}
    if request_id is not None:
        value["request_id"] = request_id
    if manifest_id is not None:
        value["manifest_id"] = manifest_id
    if reason is not None:
        value["reason_code"] = reason
    line = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    try:
        fd = os.open(_AUDIT_PATH, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise LifecycleError("host_bootstrap_audit_file_invalid")
            fcntl.flock(fd, fcntl.LOCK_EX)
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short audit append")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
    except LifecycleError:
        raise
    except OSError:
        raise LifecycleError("host_bootstrap_audit_write_failed") from None
    _LOG.info("%s", line.decode("ascii").rstrip())


def run_bootstrap(manifest_id: str, approval_reference: str, request_id: str) -> str:
    _require_admin_tty()
    if not re.fullmatch(r"[0-9a-f]{32}", request_id):
        raise LifecycleError("host_bootstrap_request_invalid")
    reader = BootstrapPackageReader()
    trust = BootstrapTrustStore.from_host()
    manifest = reader.read_manifest(manifest_id)
    executor = HostBootstrapExecutor(
        trust=trust, approval=FileBootstrapApprovalVerifier(trust), artifacts=reader,
        lock=FlockDeploymentLock())
    result = executor.install(approval_reference=approval_reference,
                              manifest=manifest, request_id=request_id)
    return result.status + " request=" + request_id + " backup=" + result.backup_id


def run_recovery(request_id: str) -> str:
    _require_admin_tty()
    executor = HostBootstrapExecutor(
        trust=None, approval=None, artifacts=None,
        lock=FlockDeploymentLock())
    result = executor.recover(request_id)
    return result.status + " request=" + request_id + " backup=" + result.backup_id


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="47flare-host-bootstrap-admin")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("provision-trust", help="first-use root-TTY provisioning; no install")
    install = sub.add_parser("bootstrap", help="install one approved initial package")
    install.add_argument("manifest_id")
    install.add_argument("approval_reference")
    install.add_argument("request_id")
    recover = sub.add_parser("recover", help="retry recovery for one request id")
    recover.add_argument("request_id")
    args = parser.parse_args(argv)
    try:
        if args.action == "provision-trust":
            provision_trust()
            _audit("provision_trust", status="succeeded")
            print("HOST_BOOTSTRAP_TRUST_PROVISIONED")
        elif args.action == "bootstrap":
            BootstrapIntent.parse({
                "manifest_id": args.manifest_id,
                "approval_reference": args.approval_reference,
                "request_id": args.request_id,
            })
            _audit("bootstrap", status="started", request_id=args.request_id,
                   manifest_id=args.manifest_id)
            result = run_bootstrap(args.manifest_id, args.approval_reference, args.request_id)
            _audit("bootstrap", status="succeeded", request_id=args.request_id,
                   manifest_id=args.manifest_id)
            print(result)
        else:
            if not re.fullmatch(r"[0-9a-f]{32}", args.request_id):
                raise LifecycleError("host_bootstrap_recovery_request_invalid")
            _audit("recover", status="started", request_id=args.request_id)
            result = run_recovery(args.request_id)
            _audit("recover", status="succeeded", request_id=args.request_id)
            print(result)
        return 0
    except LifecycleError as exc:
        try:
            _audit(args.action, status="failed",
                   request_id=(getattr(args, "request_id", None)
                               if re.fullmatch(r"[0-9a-f]{32}",
                                               getattr(args, "request_id", "")) else None),
                   manifest_id=(getattr(args, "manifest_id", None)
                                 if re.fullmatch(r"host-bootstrap-[a-z0-9][a-z0-9-]{0,40}",
                                                 getattr(args, "manifest_id", "")) else None),
                   reason=exc.code)
        except LifecycleError:
            _LOG.error("HOST_BOOTSTRAP_AUDIT_UNAVAILABLE action=%s reason=%s", args.action, exc.code)
        print("HOST_BOOTSTRAP_FAILED reason=" + exc.code, file=sys.stderr)
        return 1
    except OSError:
        _LOG.error("HOST_BOOTSTRAP_FAILED reason=host_bootstrap_admin_io_failed")
        print("HOST_BOOTSTRAP_FAILED reason=host_bootstrap_admin_io_failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
