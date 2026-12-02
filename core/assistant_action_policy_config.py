#!/usr/bin/env python3
"""Narrow host-owned writer for the four reviewed DEV association policies.

This command deliberately does not run as part of plugin discovery. It only
prepares/applies the fixed policy set below after an operator supplies the
SHA-256 of the current private plugins.json. The production paths and lock
files are constants; tests call the pure transformation and transaction
helpers with disposable files.
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
try:
    import fcntl
except ImportError:  # The host command is Linux-only; pure policy tests also run on Windows.
    fcntl = None
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
try:
    import pwd
except ImportError:  # Linux host helper only.
    pwd = None


ROOT = Path("/opt/47flare-core-standalone")
INSTANCE = ROOT / "instance"
CONFIG = INSTANCE / "plugins.json"
PRIVATE_BACKUPS = ROOT / "private-backups"
DEPLOY_LOCK = Path("/run/lock/47flare-plugin-deploy.lock")
OPERATIONS_LOCK = INSTANCE / "plugin-operations.lock"
AUDIT_LOG = ROOT / "private-logs" / "assistant-action-policy-config.jsonl"

# Atlas-approved action/target tuples. Revisions identify this exact candidate
# policy set; changing any tuple requires a new reviewed revision.
POLICIES = (
    {
        "plugin": "servers-manager",
        "action_id": "servers-manager.hosting.associate_account",
        "version": "1.0.0",
        "capability": "servers-manager:inventory.associate",
        "command_service_key": "servers-manager.inventory",
        "target_type": "hosting",
        "target_service_key": "servers-manager.inventory",
        "relation_type": "servers-manager.inventory-account-association.v1",
        "revision": "patricia-servers-hosting-assoc-v1",
    },
    {
        "plugin": "servers-manager",
        "action_id": "servers-manager.site.associate_account",
        "version": "1.0.0",
        "capability": "servers-manager:inventory.associate",
        "command_service_key": "servers-manager.inventory",
        "target_type": "site",
        "target_service_key": "servers-manager.inventory",
        "relation_type": "servers-manager.inventory-account-association.v1",
        "revision": "patricia-servers-site-assoc-v1",
    },
    {
        "plugin": "sql-manager",
        "action_id": "sql-manager.database.associate",
        "version": "1.0.0",
        "capability": "sql-manager:manage",
        "command_service_key": "sql-manager.sql",
        "target_type": "database",
        "target_service_key": "sql-manager.sql",
        "relation_type": "sql-manager.database-account-association.v1",
        "revision": "patricia-sql-database-assoc-v1",
    },
    {
        "plugin": "domain-watcher",
        "action_id": "domain-watcher.domain.associate_account",
        "version": "1.0.0",
        "capability": "domain-watcher:admin",
        "command_service_key": "domain-watcher.domains",
        "target_type": "domain",
        "target_service_key": "domain-watcher.domains",
        "relation_type": "domain-watcher.domain-account-association.v1",
        "revision": "patricia-domain-domain-assoc-v1",
    },
)
POLICY_BY_ACTION = {item["action_id"]: item for item in POLICIES}
EXPECTED_ACTIONS = frozenset(POLICY_BY_ACTION)
EXPECTED_ACTIONS_BY_PLUGIN = {
    plugin: frozenset(policy["action_id"] for policy in POLICIES
                      if policy["plugin"] == plugin)
    for plugin in {policy["plugin"] for policy in POLICIES}
}


class PolicyConfigError(RuntimeError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def host_config_owner_ids() -> tuple[int, int]:
    """Resolve the designated Core service account used by plugins.json."""
    if pwd is None:
        raise PolicyConfigError("plugins_config_owner_unavailable")
    try:
        account = pwd.getpwnam("flarecore")
        uid, gid = account.pw_uid, account.pw_gid
    except (KeyError, OSError, AttributeError):
        raise PolicyConfigError("plugins_config_owner_unavailable") from None
    if (type(uid) is not int or type(gid) is not int
            or uid <= 0 or gid <= 0 or account.pw_name != "flarecore"):
        raise PolicyConfigError("plugins_config_owner_invalid")
    return uid, gid


def _target_binding(policy: dict) -> dict:
    return {
        "command_plugin_id": policy["plugin"],
        "command_service_key": policy["command_service_key"],
        "capability": policy["capability"],
        "oauth_scope": "mcp:admin",
        "target_provider_id": policy["plugin"],
        "target_resource_type": policy["target_type"],
        "target_service_key": policy["target_service_key"],
        "relation_type": policy["relation_type"],
        "confirmation_class": "privileged",
        "slots": ["source", "destination"],
    }


def _merge_exact(mapping: dict, key: str, value, label: str) -> None:
    if key in mapping and mapping[key] != value:
        raise PolicyConfigError(f"{label}_conflict")
    mapping[key] = value


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PolicyConfigError("duplicate_json_key")
        result[key] = value
    return result


def prepare_candidate(raw: bytes) -> tuple[bytes, tuple[str, ...]]:
    """Return canonical JSON with only the reviewed tuples added."""
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise PolicyConfigError("plugins_json_invalid") from exc
    if (not isinstance(document, dict) or set(document) != {"format", "plugins"}
            or document.get("format") != 1 or not isinstance(document["plugins"], list)
            or len(document["plugins"]) > 64):
        raise PolicyConfigError("plugins_catalog_shape_invalid")

    by_name = {}
    for item in document["plugins"]:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise PolicyConfigError("plugin_entry_invalid")
        if item["name"] in by_name:
            raise PolicyConfigError("duplicate_plugin_entry")
        by_name[item["name"]] = item

    touched = set()
    for policy in POLICIES:
        entry = by_name.get(policy["plugin"])
        if entry is None:
            raise PolicyConfigError("approved_plugin_missing")

        approvals = entry.get("assistant_action_approvals", {})
        if not isinstance(approvals, dict):
            raise PolicyConfigError("assistant_approvals_invalid")
        if set(approvals) - EXPECTED_ACTIONS_BY_PLUGIN[policy["plugin"]]:
            raise PolicyConfigError("unapproved_existing_action_present")
        _merge_exact(approvals, policy["action_id"], policy["version"],
                     "assistant_action_approval")
        entry["assistant_action_approvals"] = approvals
        if type(entry.get("assistant_action_catalog_enabled", False)) is not bool:
            raise PolicyConfigError("assistant_catalog_switch_invalid")
        entry["assistant_action_catalog_enabled"] = True

        raw_policies = entry.get("resource_authorization_policies", [])
        if not isinstance(raw_policies, list):
            raise PolicyConfigError("resource_policies_invalid")
        entry["resource_authorization_policies"] = raw_policies
        service_key = policy["target_service_key"]
        resource_type = policy["target_type"]
        matches = [item for item in raw_policies if isinstance(item, dict)
                   and item.get("service_key") == service_key
                   and item.get("resource_type") == resource_type]
        if len(matches) > 1:
            raise PolicyConfigError("duplicate_resource_policy")
        if matches:
            resource_policy = matches[0]
            if set(resource_policy) != {"service_key", "resource_type", "operations"}:
                raise PolicyConfigError("resource_policy_shape_invalid")
            operations = resource_policy["operations"]
        else:
            resource_policy = {"service_key": service_key,
                               "resource_type": resource_type, "operations": {}}
            operations = resource_policy["operations"]
            raw_policies.append(resource_policy)
        if not isinstance(operations, dict):
            raise PolicyConfigError("resource_operations_invalid")

        operation = operations.get("admin")
        if operation is None:
            operation = {"permission": policy["capability"],
                         "required_permissions": [policy["capability"]],
                         "methods": ["POST"]}
            operations["admin"] = operation
        expected_operation = {
            "permission": policy["capability"],
            "required_permissions": [policy["capability"]],
            "methods": ["POST"],
            "max_ttl_seconds": 300,
            "gateway_methods": [],
            "gateway_targets": [],
        }
        action_map_fields = (
            "assistant_action_versions", "assistant_action_target_slots",
            "assistant_action_policy_revisions", "assistant_action_target_bindings")
        if not isinstance(operation, dict):
            raise PolicyConfigError("admin_operation_conflict")
        for field, expected in expected_operation.items():
            if field not in operation:
                operation[field] = expected
            elif operation[field] != expected:
                raise PolicyConfigError("admin_operation_conflict")
        allowed_operation_fields = set(expected_operation) | set(action_map_fields)
        if set(operation) - allowed_operation_fields:
            raise PolicyConfigError("admin_operation_conflict")
        for field in action_map_fields:
            value = operation.setdefault(field, {})
            if not isinstance(value, dict) or set(value) - {policy["action_id"]}:
                raise PolicyConfigError("assistant_target_policy_invalid")

        versions = operation.setdefault("assistant_action_versions", {})
        slots = operation.setdefault("assistant_action_target_slots", {})
        revisions = operation.setdefault("assistant_action_policy_revisions", {})
        bindings = operation.setdefault("assistant_action_target_bindings", {})
        if not all(isinstance(value, dict) for value in (versions, slots, revisions, bindings)):
            raise PolicyConfigError("assistant_target_policy_invalid")
        action_id = policy["action_id"]
        if any(set(value) - {action_id} for value in (versions, slots, revisions, bindings)):
            raise PolicyConfigError("unapproved_existing_target_action_present")
        _merge_exact(versions, action_id, policy["version"], "action_version")
        _merge_exact(slots, action_id, ["source", "destination"], "target_slots")
        _merge_exact(revisions, action_id, policy["revision"], "policy_revision")
        _merge_exact(bindings, action_id, _target_binding(policy), "target_binding")
        touched.add(action_id)

    if touched != EXPECTED_ACTIONS:
        raise PolicyConfigError("approved_action_set_incomplete")
    candidate = json.dumps(document, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
    return candidate, tuple(sorted(touched))


def _open_private_file(path: Path, flags: int) -> int:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags | nofollow | getattr(os, "O_CLOEXEC", 0))
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        os.close(fd)
        raise PolicyConfigError("private_file_permissions_invalid")
    return fd


def _read_config(path: Path, *, expected_owner_uid: int | None = None,
                 expected_owner_gid: int | None = None):
    fd = _open_private_file(path, os.O_RDONLY)
    try:
        info = os.fstat(fd)
        if (stat.S_IMODE(info.st_mode) != 0o600
                or (expected_owner_uid is not None and info.st_uid != expected_owner_uid)
                or (expected_owner_gid is not None and info.st_gid != expected_owner_gid)):
            raise PolicyConfigError("plugins_config_permissions_invalid")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(8 * 1024 * 1024 + 1)
    finally:
        os.close(fd)
    if len(raw) > 8 * 1024 * 1024:
        raise PolicyConfigError("plugins_config_too_large")
    return raw, info


def _ensure_private_directory(path: Path) -> None:
    if path.is_symlink():
        raise PolicyConfigError("private_directory_invalid")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        raise PolicyConfigError("private_directory_permissions_invalid")


@contextlib.contextmanager
def _existing_lock(path: Path):
    """Take a nonblocking exclusive lock without ever creating the lock file."""
    if fcntl is None:
        raise PolicyConfigError("host_locking_unavailable")
    fd = _open_private_file(path, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except BlockingIOError as exc:
        raise PolicyConfigError("host_operation_busy") from exc
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@contextlib.contextmanager
def _writer_locks(deploy_lock: Path, operations_lock: Path, *, locks_held: bool):
    """The promoter may hold both locks across its runtime orchestration."""
    if locks_held:
        yield
        return
    with _existing_lock(deploy_lock):
        with _existing_lock(operations_lock):
            yield


def _atomic_replace(path: Path, data: bytes, mode: int, uid: int, gid: int) -> None:
    fd, temp_name = tempfile.mkstemp(prefix=".plugins.json.", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), mode)
            os.fchown(stream.fileno(), uid, gid)
        os.replace(temp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def _write_new_private_file(path: Path, data: bytes, *, uid: int, gid: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchown(fd, uid, gid)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _append_audit(path: Path, record: dict, *, uid: int, gid: int) -> None:
    _ensure_private_directory(path.parent)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError:
        fd = _open_private_file(path, os.O_WRONLY | os.O_APPEND)
    try:
        os.fchown(fd, uid, gid)
        payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        with os.fdopen(fd, "ab", closefd=False) as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)


def _backup_manifest(backup_root: Path, backup_name: str, *, uid: int | None = None,
                     gid: int | None = None, directory_uid: int | None = None,
                     directory_gid: int | None = None):
    if not re.fullmatch(r"assistant-action-policies-\d{8}T\d{6}Z-[0-9a-f]{12}",
                        backup_name):
        raise PolicyConfigError("backup_name_invalid")
    directory = backup_root / backup_name
    if directory.is_symlink() or not directory.is_dir():
        raise PolicyConfigError("backup_unavailable")
    info = directory.stat()
    expected_directory_uid = uid if directory_uid is None else directory_uid
    expected_directory_gid = gid if directory_gid is None else directory_gid
    if (info.st_mode & 0o077
            or (expected_directory_uid is not None
                and info.st_uid != expected_directory_uid)
            or (expected_directory_gid is not None
                and info.st_gid != expected_directory_gid)):
        raise PolicyConfigError("backup_permissions_invalid")
    manifest_path = directory / "manifest.json"
    fd = _open_private_file(manifest_path, os.O_RDONLY)
    try:
        manifest_info = os.fstat(fd)
        if (stat.S_IMODE(manifest_info.st_mode) != 0o600
                or (uid is not None and manifest_info.st_uid != uid)
                or (gid is not None and manifest_info.st_gid != gid)):
            raise PolicyConfigError("backup_manifest_permissions_invalid")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(64 * 1024 + 1)
    finally:
        os.close(fd)
    if len(raw) > 64 * 1024:
        raise PolicyConfigError("backup_manifest_too_large")
    try:
        manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise PolicyConfigError("backup_manifest_invalid") from exc
    required = {"format", "backup_file", "before_sha256", "after_sha256", "actions"}
    if (not isinstance(manifest, dict) or set(manifest) != required
            or manifest.get("format") != 1 or manifest.get("backup_file") != "plugins.json"
            or manifest.get("actions") != sorted(EXPECTED_ACTIONS)
            or not all(isinstance(manifest.get(field), str)
                       and re.fullmatch(r"[0-9a-f]{64}", manifest[field])
                       for field in ("before_sha256", "after_sha256"))):
        raise PolicyConfigError("backup_manifest_invalid")
    backup_path = directory / "plugins.json"
    fd = _open_private_file(backup_path, os.O_RDONLY)
    try:
        backup_info = os.fstat(fd)
        if (stat.S_IMODE(backup_info.st_mode) != 0o600
                or (uid is not None and backup_info.st_uid != uid)
                or (gid is not None and backup_info.st_gid != gid)):
            raise PolicyConfigError("backup_file_permissions_invalid")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            backup = stream.read(8 * 1024 * 1024 + 1)
    finally:
        os.close(fd)
    if (len(backup) > 8 * 1024 * 1024
            or sha256(backup) != manifest["before_sha256"]):
        raise PolicyConfigError("backup_verification_failed")
    return manifest, backup


def apply_config(config_path: Path, backup_root: Path, audit_path: Path,
                 deploy_lock: Path, operations_lock: Path,
                 expected_sha256: str, *, expected_owner_uid: int | None = None,
                 expected_owner_gid: int | None = None,
                 expected_candidate_sha256: str | None = None,
                 locks_held: bool = False) -> dict:
    """Persist the fixed policy candidate with CAS, verified backup and audit."""
    if (len(expected_sha256) != 64
            or any(char not in "0123456789abcdef" for char in expected_sha256)):
        raise PolicyConfigError("expected_sha256_invalid")
    with _writer_locks(deploy_lock, operations_lock, locks_held=locks_held):
            before, info = _read_config(
                config_path, expected_owner_uid=expected_owner_uid,
                expected_owner_gid=expected_owner_gid)
            current_hash = sha256(before)
            if not secrets.compare_digest(current_hash, expected_sha256):
                raise PolicyConfigError("plugins_config_hash_changed")
            candidate, action_ids = prepare_candidate(before)
            candidate_hash = sha256(candidate)
            if (expected_candidate_sha256 is not None
                    and not secrets.compare_digest(candidate_hash,
                                                   expected_candidate_sha256)):
                raise PolicyConfigError("candidate_config_hash_changed")
            if candidate_hash == current_hash:
                return {"status": "already_applied", "config_sha256": current_hash,
                        "actions": list(action_ids)}

            _ensure_private_directory(backup_root)
            backup_dir = backup_root / (
                "assistant-action-policies-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                + "-" + current_hash[:12])
            backup_dir.mkdir(mode=0o700)
            backup_file = backup_dir / "plugins.json"
            event_base = {"timestamp": datetime.now(timezone.utc).isoformat(),
                          "event": "assistant_action_policy_config_change",
                          "before_sha256": current_hash, "after_sha256": candidate_hash,
                          "actions": list(action_ids)}
            _write_new_private_file(backup_file, before,
                                    uid=info.st_uid, gid=info.st_gid)
            if sha256(backup_file.read_bytes()) != current_hash:
                raise PolicyConfigError("backup_verification_failed")
            manifest = {"format": 1, "backup_file": "plugins.json",
                        "before_sha256": current_hash, "after_sha256": candidate_hash,
                        "actions": list(action_ids)}
            _write_new_private_file(
                backup_dir / "manifest.json",
                json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode() + b"\n",
                uid=info.st_uid, gid=info.st_gid)
            _fsync_directory(backup_dir)
            _fsync_directory(backup_root)
            _append_audit(audit_path, {**event_base, "outcome": "prepared"},
                          uid=info.st_uid, gid=info.st_gid)
            try:
                _atomic_replace(config_path, candidate, stat.S_IMODE(info.st_mode),
                                info.st_uid, info.st_gid)
                if sha256(config_path.read_bytes()) != candidate_hash:
                    raise PolicyConfigError("config_write_verification_failed")
                _append_audit(audit_path, {**event_base, "outcome": "applied"},
                              uid=info.st_uid, gid=info.st_gid)
            except BaseException as original_error:
                _atomic_replace(config_path, before, stat.S_IMODE(info.st_mode),
                                info.st_uid, info.st_gid)
                _append_audit(audit_path, {**event_base, "outcome": "rolled_back"},
                              uid=info.st_uid, gid=info.st_gid)
                if isinstance(original_error, PolicyConfigError):
                    raise original_error
                raise PolicyConfigError("configuration_apply_failed") from None
            return {"status": "applied", "config_sha256": candidate_hash,
                    "backup_sha256": current_hash, "backup_id": backup_dir.name,
                    "actions": list(action_ids)}


def rollback_config(config_path: Path, backup_root: Path, audit_path: Path,
                    deploy_lock: Path, operations_lock: Path, backup_name: str,
                    expected_current_sha256: str, expected_backup_sha256: str,
                    *, expected_owner_uid: int | None = None,
                    expected_owner_gid: int | None = None,
                    expected_backup_directory_uid: int | None = None,
                    expected_backup_directory_gid: int | None = None,
                    locks_held: bool = False) -> dict:
    """Restore a verified policy backup with CAS and durable audit."""
    for value in (expected_current_sha256, expected_backup_sha256):
        if (len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)):
            raise PolicyConfigError("expected_sha256_invalid")
    with _writer_locks(deploy_lock, operations_lock, locks_held=locks_held):
            current, info = _read_config(
                config_path, expected_owner_uid=expected_owner_uid,
                expected_owner_gid=expected_owner_gid)
            current_hash = sha256(current)
            if not secrets.compare_digest(current_hash, expected_current_sha256):
                raise PolicyConfigError("plugins_config_hash_changed")
            manifest, backup = _backup_manifest(
                backup_root, backup_name, uid=expected_owner_uid,
                gid=expected_owner_gid,
                directory_uid=expected_backup_directory_uid,
                directory_gid=expected_backup_directory_gid)
            backup_hash = sha256(backup)
            if not secrets.compare_digest(backup_hash, expected_backup_sha256):
                raise PolicyConfigError("backup_hash_changed")
            if current_hash == manifest["before_sha256"]:
                return {"status": "already_rolled_back", "config_sha256": current_hash}
            if current_hash != manifest["after_sha256"]:
                raise PolicyConfigError("rollback_current_config_mismatch")
            event = {"timestamp": datetime.now(timezone.utc).isoformat(),
                     "event": "assistant_action_policy_config_rollback",
                     "before_sha256": current_hash,
                     "after_sha256": backup_hash,
                     "actions": manifest["actions"],
                     "backup": backup_name}
            _append_audit(audit_path, {**event, "outcome": "rollback_prepared"},
                          uid=info.st_uid, gid=info.st_gid)
            try:
                _atomic_replace(config_path, backup, stat.S_IMODE(info.st_mode),
                                info.st_uid, info.st_gid)
                if sha256(config_path.read_bytes()) != backup_hash:
                    raise PolicyConfigError("config_write_verification_failed")
                _append_audit(audit_path, {**event, "outcome": "rolled_back"},
                              uid=info.st_uid, gid=info.st_gid)
            except BaseException as original_error:
                _atomic_replace(config_path, current, stat.S_IMODE(info.st_mode),
                                info.st_uid, info.st_gid)
                _append_audit(audit_path, {**event, "outcome": "rollback_aborted"},
                              uid=info.st_uid, gid=info.st_gid)
                if isinstance(original_error, PolicyConfigError):
                    raise original_error
                raise PolicyConfigError("configuration_rollback_failed") from None
            return {"status": "rolled_back", "config_sha256": backup_hash}
