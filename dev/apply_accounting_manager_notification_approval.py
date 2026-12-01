"""Apply the one approved Accounting Manager 0.1.10 notification policy."""
from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


ROOT = Path("/opt/47flare-core-standalone")
INSTANCE = ROOT / "instance"
CATALOG = INSTANCE / "plugins.json"
RELEASE_LINK = ROOT / "current"
EXPECTED_RELEASE = ROOT / "releases" / "atlas-accounting-notifications-host-01-ee87785"
LOCK = Path("/run/lock/47flare-plugin-deploy.lock")
BACKUPS = ROOT / "private-backups" / "accounting-notification-approvals"
EVENT = "accounting-manager.billing.customer-notice"
APPROVAL = {
    EVENT: {
        "delivery_guard": "accounting.notice.eligibility",
        "admin_recipients": "none",
        "resource_type": "financial-ledger",
    }
}
REQUIRED_PORTS = {
    "core.plugin_storage", "core.account_context", "core.platform_context",
    "core.service_entitlements", "core.resource_authorization", "core.events",
}
SAFE_BACKUP = re.compile(r"accounting-notification-approval-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}")


class ApprovalError(RuntimeError):
    pass


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write(path: Path, data: bytes, *, mode: int, uid: int, gid: int) -> None:
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".new", dir=path.parent)
    temp = Path(name)
    try:
        if os.name == "posix":
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def _private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise ApprovalError("approval_backup_directory_invalid")
    os.chown(path, 0, 0)
    os.chmod(path, 0o700)
    info = path.stat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ApprovalError("approval_backup_directory_permissions_invalid")


def _read_catalog(path: Path) -> tuple[dict, bytes, os.stat_result]:
    if path.is_symlink() or not path.is_file():
        raise ApprovalError("approval_catalog_path_invalid")
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise ApprovalError("approval_catalog_permissions_invalid")
    body = path.read_bytes()
    if not body or len(body) > 1024 * 1024:
        raise ApprovalError("approval_catalog_size_invalid")
    try:
        payload = json.loads(body)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ApprovalError("approval_catalog_json_invalid") from exc
    if not isinstance(payload, dict) or set(payload) != {"format", "plugins"} or payload["format"] != 1:
        raise ApprovalError("approval_catalog_schema_invalid")
    if not isinstance(payload["plugins"], list):
        raise ApprovalError("approval_catalog_schema_invalid")
    return payload, body, info


def _lock(path: Path):
    flags = os.O_RDWR | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ApprovalError("plugin_deployment_lock_unavailable") from exc
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise ApprovalError("plugin_deployment_lock_permissions_invalid")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ApprovalError("plugin_deployment_busy") from exc
        return fd
    except BaseException:
        os.close(fd)
        raise


def apply(*, catalog: Path = CATALOG, release_link: Path = RELEASE_LINK,
          expected_release: Path = EXPECTED_RELEASE, lock_path: Path = LOCK,
          backups: Path = BACKUPS) -> dict:
    if os.name != "posix" or os.geteuid() != 0:
        raise ApprovalError("approval_requires_root_linux")
    if release_link.is_symlink():
        active_release = release_link.resolve(strict=True)
    else:
        raise ApprovalError("active_release_link_invalid")
    if active_release != expected_release.resolve(strict=True):
        raise ApprovalError("active_release_changed")

    fd = _lock(lock_path)
    try:
        payload, original, info = _read_catalog(catalog)
        matches = [item for item in payload["plugins"]
                   if isinstance(item, dict) and item.get("name") == "accounting-manager"]
        if len(matches) != 1:
            raise ApprovalError("accounting_manager_catalog_entry_ambiguous")
        entry = matches[0]
        if (not REQUIRED_PORTS.issubset(set(entry.get("port_keys", ())))
                or "financial-ledger" not in set(entry.get("resource_read_types", ()))):
            raise ApprovalError("accounting_manager_existing_approval_changed")
        prior = entry.get("notification_event_approvals")
        if prior not in (None, {}, APPROVAL):
            raise ApprovalError("accounting_manager_notification_approval_changed")
        other_plugins = [item for item in payload["plugins"] if item is not entry]
        entry["notification_event_approvals"] = APPROVAL
        candidate = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        checked = json.loads(candidate)
        if (checked["plugins"] != payload["plugins"]
                or [x for x in checked["plugins"] if x.get("name") != "accounting-manager"] != other_plugins):
            raise ApprovalError("accounting_manager_catalog_scope_changed")

        _private_directory(backups)
        now = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_id = f"accounting-notification-approval-{now}-{_sha(original)[:12]}"
        if not SAFE_BACKUP.fullmatch(backup_id):
            raise ApprovalError("approval_backup_id_invalid")
        backup = backups / f"{backup_id}.json"
        manifest_path = backups / f"{backup_id}.manifest.json"
        if backup.exists() or manifest_path.exists():
            raise ApprovalError("approval_backup_collision")
        _atomic_write(backup, original, mode=0o600, uid=0, gid=0)
        manifest = {
            "format": 1,
            "operation": "approve_accounting_customer_notice",
            "backup_id": backup_id,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "active_release": str(active_release),
            "previous_sha256": _sha(original),
            "approved_sha256": _sha(candidate),
            "event": EVENT,
            "delivery_guard": "accounting.notice.eligibility",
            "admin_recipients": "none",
            "resource_type": "financial-ledger",
            "channels_in_manifest": ["in_app"],
        }
        _atomic_write(manifest_path,
                      (json.dumps(manifest, sort_keys=True) + "\n").encode(),
                      mode=0o600, uid=0, gid=0)
        _atomic_write(catalog, candidate,
                      mode=stat.S_IMODE(info.st_mode), uid=info.st_uid, gid=info.st_gid)
        installed = catalog.read_bytes()
        if _sha(installed) != _sha(candidate):
            _atomic_write(catalog, original,
                          mode=stat.S_IMODE(info.st_mode), uid=info.st_uid, gid=info.st_gid)
            raise ApprovalError("approval_catalog_postwrite_hash_mismatch")
        return {"status": "approved", "event": EVENT, "backup_id": backup_id,
                "previous_sha256": _sha(original), "installed_sha256": _sha(installed),
                "active_release": str(active_release)}
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def main() -> int:
    try:
        print(json.dumps(apply(), sort_keys=True))
        return 0
    except (ApprovalError, OSError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, ApprovalError) else "approval_operation_failed"
        print(json.dumps({"status": "rejected", "reason": reason}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
