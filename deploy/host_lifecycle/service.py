"""Typed host lifecycle dispatcher candidate.

This module deliberately has no HTTP listener and no shell interface. The
separate DevOps Gateway and host mTLS adapters are composed from
``transport.py``. The host verifies a Core-signed, short-lived lease and live
Core authorization before dispatching one fixed component action from its
host-owned catalog.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
import uuid
from typing import Any, Callable, Mapping, Protocol


GLOBAL_DEPLOYMENT_LOCK = Path("/run/lock/47flare-plugin-deploy.lock")
DEFAULT_LEDGER = Path("/var/lib/47flare-host-lifecycle/operations.sqlite3")
_ACTIONS = frozenset({"install", "verify", "rollback", "recover"})
_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_RELEASE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_COMMIT = re.compile(r"[0-9a-f]{40,64}\Z")
_REQUEST = re.compile(r"[0-9a-f]{32}\Z")
_NONCE = re.compile(r"[0-9a-f]{32}\Z")
_IDEMPOTENCY = re.compile(r"[A-Za-z0-9_-]{16,96}\Z")
_PRINCIPAL = re.compile(r"[0-9a-f]{64}\Z")
_CAPABILITY = re.compile(r"host-lifecycle:[a-z][a-z0-9-]{0,62}:(install|verify|rollback|recover)\Z")
_KEY_ID = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
_B64URL = re.compile(r"[A-Za-z0-9_-]+\Z")
_RESULT_KEYS = frozenset({
    "status", "release_id", "previous_release", "backup_id",
    "receipt_sha256", "archive_hash_attested", "reason_code",
})


class LifecycleError(RuntimeError):
    """A bounded, safe host lifecycle rejection."""

    def __init__(self, code: str):
        if not isinstance(code, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,95}", code):
            code = "host_lifecycle_failed"
        self.code = code
        super().__init__(code)


def _canonical_digest(value: Mapping[str, Any]) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class HostOperationIntent:
    """Caller-visible request. Extra fields (paths/URLs/commands) are rejected."""

    component_id: str
    host_id: str
    action: str
    release_id: str
    artifact_sha256: str
    idempotency_key: str
    request_id: str
    desired_generation: int
    referenced_operation_id: str | None = None

    @classmethod
    def parse(cls, raw: Mapping[str, Any]) -> "HostOperationIntent":
        required = {
            "component_id", "host_id", "action", "release_id", "artifact_sha256",
            "idempotency_key", "request_id", "desired_generation",
        }
        allowed = required | {"referenced_operation_id"}
        if not isinstance(raw, Mapping) or set(raw) - allowed or not required <= set(raw):
            raise LifecycleError("host_operation_shape_invalid")
        component = raw.get("component_id")
        host_id = raw.get("host_id")
        action = raw.get("action")
        release = raw.get("release_id")
        sha = raw.get("artifact_sha256")
        idem = raw.get("idempotency_key")
        request = raw.get("request_id")
        generation = raw.get("desired_generation")
        reference_id = raw.get("referenced_operation_id")
        if not isinstance(component, str) or not _ID.fullmatch(component):
            raise LifecycleError("host_component_invalid")
        if not isinstance(host_id, str) or not _ID.fullmatch(host_id):
            raise LifecycleError("host_id_invalid")
        if not isinstance(action, str) or action not in _ACTIONS:
            raise LifecycleError("host_action_invalid")
        if not isinstance(release, str) or not _RELEASE.fullmatch(release):
            raise LifecycleError("host_release_invalid")
        if not isinstance(sha, str) or not _SHA.fullmatch(sha):
            raise LifecycleError("host_artifact_hash_invalid")
        if not isinstance(idem, str) or not _IDEMPOTENCY.fullmatch(idem):
            raise LifecycleError("host_idempotency_key_invalid")
        if not isinstance(request, str) or not _REQUEST.fullmatch(request):
            raise LifecycleError("host_request_id_invalid")
        if type(generation) is not int or generation < 0:
            raise LifecycleError("host_generation_invalid")
        if action in {"rollback", "recover"}:
            if not isinstance(reference_id, str) or not _REQUEST.fullmatch(reference_id):
                raise LifecycleError("host_operation_reference_invalid")
        elif reference_id is not None:
            raise LifecycleError("host_operation_reference_unexpected")
        return cls(component, host_id, action, release, sha, idem, request, generation, reference_id)

    def as_dict(self) -> dict[str, Any]:
        value = {
            "component_id": self.component_id,
            "host_id": self.host_id,
            "action": self.action,
            "release_id": self.release_id,
            "artifact_sha256": self.artifact_sha256,
            "idempotency_key": self.idempotency_key,
            "request_id": self.request_id,
            "desired_generation": self.desired_generation,
        }
        if self.referenced_operation_id is not None:
            value["referenced_operation_id"] = self.referenced_operation_id
        return value

    @property
    def digest(self) -> str:
        value = self.as_dict()
        value.pop("request_id", None)
        return _canonical_digest(value)


@dataclass(frozen=True)
class LeaseClaims:
    """Claims returned only after signature, issuer, audience and nonce checks."""

    lease_id: str
    principal_ref: str
    host_id: str
    component_id: str
    action: str
    release_id: str
    artifact_sha256: str
    session_version: int
    gateway_id: str
    capability: str
    intent_digest: str
    request_id: str
    nonce: str
    issued_at: int
    expires_at: int
    policy_revision: int


class LeaseVerifier(Protocol):
    def verify(self, signed_lease: bytes) -> LeaseClaims: ...


def _b64url_decode(value: str) -> bytes:
    import base64
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise LifecycleError("host_lease_invalid")
    decoded = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    if base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != value:
        raise LifecycleError("host_lease_invalid")
    return decoded


class Ed25519LeaseVerifier:
    """Verify a Core-signed, short-lived lease against root-owned public keys.

    Token wire form is `v1.<key-id>.<base64url-json>.<base64url-signature>`.
    Core authorizes and signs; the separate Gateway validates and routes. The
    private signing key remains in the Core identity boundary; host bootstrap
    provisions only the public-key allowlist.
    """

    _FIELDS = frozenset({"iss", "aud", "lease_id", "principal_ref", "host_id",
                         "component_id", "action", "release_id", "artifact_sha256",
                         "session_version", "gateway_id", "capability", "intent_digest",
                         "request_id", "nonce", "issued_at", "expires_at", "policy_revision"})

    def __init__(self, public_keys: Mapping[str, bytes]):
        if not isinstance(public_keys, Mapping) or not public_keys:
            raise LifecycleError("host_lease_keys_invalid")
        checked = {}
        for key_id, raw_key in public_keys.items():
            if (not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id)
                    or not isinstance(raw_key, bytes) or len(raw_key) != 32):
                raise LifecycleError("host_lease_keys_invalid")
            checked[key_id] = bytes(raw_key)
        self._keys = checked

    @staticmethod
    def _no_duplicate_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate_key")
            result[key] = value
        return result

    def verify(self, signed_lease: bytes) -> LeaseClaims:
        if not isinstance(signed_lease, bytes) or not 1 <= len(signed_lease) <= 8192:
            raise LifecycleError("host_lease_invalid")
        try:
            token = signed_lease.decode("ascii")
            version, key_id, payload_part, signature_part = token.split(".")
            if version != "v1" or not _KEY_ID.fullmatch(key_id):
                raise ValueError("token_shape")
            public_key = self._keys[key_id]
            payload_bytes = _b64url_decode(payload_part)
            signature = _b64url_decode(signature_part)
            if len(payload_bytes) > 4096 or len(signature) != 64:
                raise ValueError("token_size")
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            message = b"47flare-host-lifecycle-lease-v1\n" + key_id.encode() + b"\n" + payload_bytes
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
            claims = json.loads(payload_bytes, object_pairs_hook=self._no_duplicate_pairs)
            if (not isinstance(claims, dict) or set(claims) != self._FIELDS
                    or claims["iss"] != "mission-control-core"
                    or claims["aud"] != "47flare-host-lifecycle"):
                raise ValueError("claims")
            if any(type(claims[field]) is not int for field in
                   ("session_version", "issued_at", "expires_at", "policy_revision")):
                raise ValueError("claim_types")
            return LeaseClaims(
                lease_id=claims["lease_id"], principal_ref=claims["principal_ref"],
                host_id=claims["host_id"], component_id=claims["component_id"],
                action=claims["action"], release_id=claims["release_id"],
                artifact_sha256=claims["artifact_sha256"],
                session_version=claims["session_version"], gateway_id=claims["gateway_id"],
                capability=claims["capability"], intent_digest=claims["intent_digest"],
                request_id=claims["request_id"], nonce=claims["nonce"], issued_at=claims["issued_at"],
                expires_at=claims["expires_at"], policy_revision=claims["policy_revision"])
        except LifecycleError:
            raise
        except Exception:
            raise LifecycleError("host_lease_invalid") from None


class OperationLock(Protocol):
    def exclusive(self): ...


class ComponentAdapter(Protocol):
    """Trusted code with fixed paths/actions; it never receives caller paths."""

    def execute(self, intent: HostOperationIntent, release: "ApprovedRelease",
                operation_id: str, referenced_operation: Mapping[str, Any] | None) -> Mapping[str, Any]: ...


@dataclass(frozen=True)
class ApprovedRelease:
    release_id: str
    artifact_sha256: str
    source_commit: str
    adapter: ComponentAdapter
    actions: frozenset[str] = _ACTIONS

    def __post_init__(self):
        if not _RELEASE.fullmatch(self.release_id):
            raise LifecycleError("host_catalog_release_invalid")
        if not _SHA.fullmatch(self.artifact_sha256):
            raise LifecycleError("host_catalog_artifact_hash_invalid")
        if not _COMMIT.fullmatch(self.source_commit):
            raise LifecycleError("host_catalog_source_commit_invalid")
        if not self.actions or self.actions - _ACTIONS:
            raise LifecycleError("host_catalog_actions_invalid")


class HostLifecycleCatalog:
    """Immutable-in-process host approval map; never populated by a request."""

    def __init__(self, components: Mapping[str, Mapping[str, ApprovedRelease]]):
        if not isinstance(components, Mapping) or not components:
            raise LifecycleError("host_catalog_invalid")
        validated: dict[str, dict[str, ApprovedRelease]] = {}
        for component_id, releases in components.items():
            if not isinstance(component_id, str) or not _ID.fullmatch(component_id):
                raise LifecycleError("host_catalog_component_invalid")
            if not isinstance(releases, Mapping) or not releases:
                raise LifecycleError("host_catalog_releases_invalid")
            candidate = dict(releases)
            if any(key != release.release_id or not isinstance(release, ApprovedRelease)
                   for key, release in candidate.items()):
                raise LifecycleError("host_catalog_release_binding_invalid")
            validated[component_id] = candidate
        self._components = validated

    def resolve(self, component_id: str, release_id: str, action: str,
                artifact_sha256: str) -> ApprovedRelease:
        release = self._components.get(component_id, {}).get(release_id)
        if release is None:
            raise LifecycleError("host_release_not_approved")
        if release.artifact_sha256 != artifact_sha256:
            raise LifecycleError("host_artifact_not_approved")
        if action not in release.actions:
            raise LifecycleError("host_action_not_approved")
        return release


class FlockDeploymentLock:
    """Lock the existing global deployment inode; never create or replace it."""

    def __init__(self, path: Path = GLOBAL_DEPLOYMENT_LOCK, *, timeout: float = 0):
        self._path = Path(path)
        self._timeout = timeout
        if not self._path.is_absolute() or type(timeout) not in (int, float) or timeout < 0 or timeout > 300:
            raise LifecycleError("host_lock_configuration_invalid")

    @contextmanager
    def exclusive(self):
        if os.name != "posix":
            raise LifecycleError("host_lock_platform_unsupported")
        from core.deployment_lock import DeploymentLockError, deployment_lock
        try:
            with deployment_lock("exclusive", path=self._path, timeout=self._timeout):
                yield
        except DeploymentLockError as exc:
            codes = {
                "deployment_lock_group_unavailable": "host_lock_group_unavailable",
                "deployment_lock_parent_invalid": "host_lock_invalid",
                "deployment_lock_unavailable": "host_lock_unavailable",
                "deployment_lock_invalid": "host_lock_invalid",
                "deployment_lock_busy": "host_operation_busy",
                "deployment_lock_configuration_invalid": "host_lock_configuration_invalid",
            }
            raise LifecycleError(codes.get(exc.code, "host_lock_unavailable")) from None


class SQLiteOperationLedger:
    """Durable idempotency journal and audit outbox in one SQLite transaction."""

    def __init__(self, path: Path = DEFAULT_LEDGER, *, require_root_owner: bool = True):
        self.path = Path(path)
        self.require_root_owner = require_root_owner
        if not self.path.is_absolute():
            raise LifecycleError("host_ledger_path_invalid")
        if os.name == "posix":
            cursor = Path(self.path.anchor)
            for part in self.path.parent.parts[1:]:
                cursor = cursor / part
                if cursor.is_symlink():
                    raise LifecycleError("host_ledger_parent_symlink")
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            parent_info = self.path.parent.stat(follow_symlinks=False)
            if not stat.S_ISDIR(parent_info.st_mode):
                raise LifecycleError("host_ledger_directory_invalid")
            if self.require_root_owner:
                if parent_info.st_uid != 0 or stat.S_IMODE(parent_info.st_mode) != 0o700:
                    raise LifecycleError("host_ledger_directory_permissions_invalid")
            else:
                os.chmod(self.path.parent, 0o700)
            if os.path.lexists(self.path):
                info = self.path.stat(follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise LifecycleError("host_ledger_file_invalid")
                if self.require_root_owner and info.st_uid != 0:
                    raise LifecycleError("host_ledger_owner_invalid")
                if stat.S_IMODE(info.st_mode) != 0o600:
                    raise LifecycleError("host_ledger_permissions_invalid")
            else:
                flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
                try:
                    fd = os.open(self.path, flags, 0o600)
                except OSError:
                    raise LifecycleError("host_ledger_create_failed") from None
                else:
                    os.close(fd)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.is_symlink():
                raise LifecycleError("host_ledger_symlink")
        self._initialize()

    def _connect(self):
        if os.name == "posix":
            if self.path.is_symlink() or not self.path.is_file():
                raise LifecycleError("host_ledger_file_invalid")
            info = self.path.stat(follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise LifecycleError("host_ledger_permissions_invalid")
            if self.require_root_owner and info.st_uid != 0:
                raise LifecycleError("host_ledger_owner_invalid")
        elif self.path.is_symlink():
            raise LifecycleError("host_ledger_symlink")
        try:
            connection = sqlite3.connect(self.path, timeout=2, isolation_level=None)
        except sqlite3.Error:
            raise LifecycleError("host_ledger_open_failed") from None
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self):
        if os.name == "posix":
            info = self.path.stat(follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or self.require_root_owner and info.st_uid != 0):
                raise LifecycleError("host_ledger_permissions_invalid")
        db = sqlite3.connect(self.path)
        try:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == 1:
                raise LifecycleError("host_ledger_schema_migration_required")
            if version not in {0, 2}:
                raise LifecycleError("host_ledger_schema_unsupported")
            if version == 0:
                db.executescript("""
                    PRAGMA journal_mode=DELETE;
                    PRAGMA synchronous=FULL;
                    CREATE TABLE operations (
                        operation_id TEXT PRIMARY KEY,
                        principal_ref TEXT NOT NULL,
                        host_id TEXT NOT NULL,
                        idempotency_key TEXT NOT NULL,
                        request_digest TEXT NOT NULL,
                        component_id TEXT NOT NULL,
                        action TEXT NOT NULL,
                        release_id TEXT NOT NULL,
                        artifact_sha256 TEXT NOT NULL,
                        state TEXT NOT NULL,
                        result_json TEXT,
                        reason_code TEXT,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        UNIQUE(host_id, principal_ref, idempotency_key)
                    );
                    CREATE TABLE used_nonces (
                        nonce TEXT PRIMARY KEY,
                        expires_at INTEGER NOT NULL
                    );
                    CREATE TABLE used_request_ids (
                        request_id TEXT PRIMARY KEY,
                        seen_at TEXT NOT NULL,
                        expires_at INTEGER NOT NULL
                    );
                    CREATE TABLE audit_outbox (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id TEXT NOT NULL UNIQUE,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        delivered_at TEXT
                    );
                """)
                db.execute("PRAGMA user_version=2")
                db.commit()
            self._verify_schema_v2(db)
        except LifecycleError:
            raise
        except sqlite3.Error:
            raise LifecycleError("host_ledger_schema_invalid") from None
        finally:
            db.close()

    @staticmethod
    def _verify_schema_v2(db) -> None:
        expected = {
            "operations": (
                ("operation_id", "TEXT", 0, 1), ("principal_ref", "TEXT", 1, 0),
                ("host_id", "TEXT", 1, 0), ("idempotency_key", "TEXT", 1, 0),
                ("request_digest", "TEXT", 1, 0), ("component_id", "TEXT", 1, 0),
                ("action", "TEXT", 1, 0), ("release_id", "TEXT", 1, 0),
                ("artifact_sha256", "TEXT", 1, 0), ("state", "TEXT", 1, 0),
                ("result_json", "TEXT", 0, 0), ("reason_code", "TEXT", 0, 0),
                ("created_at", "TEXT", 1, 0), ("updated_at", "TEXT", 1, 0),
            ),
            "used_nonces": (("nonce", "TEXT", 0, 1), ("expires_at", "INTEGER", 1, 0)),
            "used_request_ids": (("request_id", "TEXT", 0, 1), ("seen_at", "TEXT", 1, 0),
                                 ("expires_at", "INTEGER", 1, 0)),
            "audit_outbox": (("sequence", "INTEGER", 0, 1), ("event_id", "TEXT", 1, 0),
                             ("payload_json", "TEXT", 1, 0), ("created_at", "TEXT", 1, 0),
                             ("delivered_at", "TEXT", 0, 0)),
        }
        rows = db.execute("SELECT name FROM sqlite_master WHERE type='table' "
                          "AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
        if tuple(row[0] for row in rows) != tuple(sorted(expected)):
            raise LifecycleError("host_ledger_schema_invalid")
        for table, expected_columns in expected.items():
            rows = db.execute(f"PRAGMA table_info({table})").fetchall()
            observed_columns = tuple((row[1], row[2].upper(), row[3], row[5]) for row in rows)
            if observed_columns != expected_columns:
                raise LifecycleError("host_ledger_schema_invalid")
        required_unique = {
            "operations": ("host_id", "principal_ref", "idempotency_key"),
            "audit_outbox": ("event_id",),
        }
        for table, columns in required_unique.items():
            found = False
            for row in db.execute(f"PRAGMA index_list({table})").fetchall():
                if not row[2] or row[4]:
                    continue
                index_name = str(row[1]).replace('"', '""')
                index_rows = db.execute(f'PRAGMA index_info("{index_name}")').fetchall()
                if tuple(item[2] for item in index_rows) == columns:
                    found = True
                    break
            if not found:
                raise LifecycleError("host_ledger_schema_invalid")

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def claim(self, intent: HostOperationIntent, claims: LeaseClaims,
              now_epoch: int) -> tuple[str, dict[str, Any] | None]:
        now = self._now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM used_nonces WHERE expires_at < ?", (now_epoch,))
            db.execute("DELETE FROM used_request_ids WHERE expires_at < ?", (now_epoch,))
            if db.execute("SELECT 1 FROM used_nonces WHERE nonce=?", (claims.nonce,)).fetchone():
                raise LifecycleError("host_lease_replay")
            if db.execute("SELECT 1 FROM used_request_ids WHERE request_id=?",
                          (intent.request_id,)).fetchone():
                raise LifecycleError("host_request_replay")
            db.execute("INSERT INTO used_request_ids(request_id,seen_at,expires_at) VALUES(?,?,?)",
                       (intent.request_id, now, claims.expires_at))
            existing = db.execute(
                "SELECT operation_id,request_digest,state,result_json,reason_code FROM operations "
                "WHERE host_id=? AND principal_ref=? AND idempotency_key=?",
                (intent.host_id, claims.principal_ref, intent.idempotency_key)).fetchone()
            db.execute("INSERT INTO used_nonces(nonce,expires_at) VALUES(?,?)",
                       (claims.nonce, claims.expires_at))
            if existing:
                if existing["request_digest"] != intent.digest:
                    raise LifecycleError("host_idempotency_conflict")
                db.commit()
                result = json.loads(existing["result_json"]) if existing["result_json"] else None
                return existing["operation_id"], {
                    "status": existing["state"], "result": result,
                    "reason_code": existing["reason_code"], "replayed": True,
                }
            operation_id = uuid.uuid4().hex
            db.execute("""INSERT INTO operations
                (operation_id,principal_ref,host_id,idempotency_key,request_digest,component_id,action,
                 release_id,artifact_sha256,state,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (operation_id, claims.principal_ref, intent.host_id, intent.idempotency_key,
                 intent.digest, intent.component_id, intent.action, intent.release_id,
                 intent.artifact_sha256, "in_progress", now, now))
            self._audit(db, "operation_accepted", operation_id, claims, intent, now)
            db.commit()
            return operation_id, None
        except LifecycleError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise LifecycleError("host_ledger_write_failed") from None
        finally:
            db.close()

    def finish(self, operation_id: str, claims: LeaseClaims, intent: HostOperationIntent,
               state: str, *, result: Mapping[str, Any] | None = None,
               reason_code: str | None = None) -> None:
        if state not in {"succeeded", "failed", "recovery_required"}:
            raise LifecycleError("host_operation_state_invalid")
        safe_result = _safe_result(result or {})
        now = self._now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute(
                "UPDATE operations SET state=?,result_json=?,reason_code=?,updated_at=? "
                "WHERE operation_id=? AND state='in_progress'",
                (state, json.dumps(safe_result, sort_keys=True, separators=(",", ":")),
                 reason_code, now, operation_id)).rowcount
            if changed != 1:
                raise LifecycleError("host_operation_transition_invalid")
            self._audit(db, "operation_" + state, operation_id, claims, intent, now,
                        reason_code=reason_code)
            db.commit()
        except LifecycleError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise LifecycleError("host_ledger_write_failed") from None
        finally:
            db.close()

    @staticmethod
    def _audit(db, event, operation_id, claims, intent, now, reason_code=None):
        payload = {
            "event": "host_lifecycle." + event,
            "operation_id": operation_id,
            "principal_ref": claims.principal_ref,
            "host_id": intent.host_id,
            "policy_revision": claims.policy_revision,
            "component_id": intent.component_id,
            "action": intent.action,
            "release_id": intent.release_id,
            "artifact_sha256": intent.artifact_sha256,
            "reason_code": reason_code,
        }
        db.execute("INSERT INTO audit_outbox(event_id,payload_json,created_at) VALUES(?,?,?)",
                   (uuid.uuid4().hex, json.dumps(payload, sort_keys=True, separators=(",", ":")), now))

    def pending_audit(self, limit: int = 100) -> tuple[dict[str, Any], ...]:
        if type(limit) is not int or not 1 <= limit <= 500:
            raise LifecycleError("host_audit_limit_invalid")
        db = self._connect()
        try:
            rows = db.execute("SELECT sequence,event_id,payload_json FROM audit_outbox "
                              "WHERE delivered_at IS NULL ORDER BY sequence LIMIT ?", (limit,)).fetchall()
            return tuple({"sequence": row["sequence"], "event_id": row["event_id"],
                          "payload": json.loads(row["payload_json"])} for row in rows)
        except sqlite3.Error:
            raise LifecycleError("host_ledger_read_failed") from None
        finally:
            db.close()

    def mark_audit_delivered(self, event_id: str) -> None:
        if not isinstance(event_id, str) or not re.fullmatch(r"[0-9a-f]{32}", event_id):
            raise LifecycleError("host_audit_event_id_invalid")
        db = self._connect()
        try:
            db.execute("UPDATE audit_outbox SET delivered_at=? WHERE event_id=? AND delivered_at IS NULL",
                       (self._now(), event_id))
        except sqlite3.Error:
            raise LifecycleError("host_ledger_write_failed") from None
        finally:
            db.close()

    def status(self, operation_id: str) -> dict[str, Any]:
        if not isinstance(operation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", operation_id):
            raise LifecycleError("host_operation_id_invalid")
        db = self._connect()
        try:
            row = db.execute("SELECT operation_id,state,result_json,reason_code FROM operations "
                             "WHERE operation_id=?", (operation_id,)).fetchone()
            if not row:
                raise LifecycleError("host_operation_not_found")
            return {"operation_id": row["operation_id"], "status": row["state"],
                    "result": json.loads(row["result_json"]) if row["result_json"] else None,
                    "reason_code": row["reason_code"]}
        except sqlite3.Error:
            raise LifecycleError("host_ledger_read_failed") from None
        finally:
            db.close()

    def operation_reference(self, operation_id: str, principal_ref: str) -> dict[str, Any]:
        if (not isinstance(operation_id, str) or not _REQUEST.fullmatch(operation_id)
                or not _PRINCIPAL.fullmatch(principal_ref)):
            raise LifecycleError("host_operation_reference_invalid")
        db = self._connect()
        try:
            row = db.execute(
                "SELECT operation_id,principal_ref,component_id,action,release_id,state,result_json "
                "FROM operations WHERE operation_id=?", (operation_id,)).fetchone()
            if not row:
                raise LifecycleError("host_operation_reference_not_found")
            if row["principal_ref"] != principal_ref:
                raise LifecycleError("host_operation_reference_denied")
            return {"operation_id": row["operation_id"], "component_id": row["component_id"],
                    "action": row["action"], "release_id": row["release_id"],
                    "status": row["state"],
                    "result": json.loads(row["result_json"]) if row["result_json"] else None}
        except sqlite3.Error:
            raise LifecycleError("host_ledger_read_failed") from None
        finally:
            db.close()


def _safe_result(value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) - _RESULT_KEYS:
        raise LifecycleError("host_adapter_result_invalid")
    result = dict(value)
    for key in ("status", "release_id", "previous_release", "backup_id", "reason_code"):
        if key in result and result[key] is not None:
            if not isinstance(result[key], str) or len(result[key]) > 128 or not re.fullmatch(r"[A-Za-z0-9._:-]+", result[key]):
                raise LifecycleError("host_adapter_result_invalid")
    if "receipt_sha256" in result and result["receipt_sha256"] is not None and not _SHA.fullmatch(result["receipt_sha256"]):
        raise LifecycleError("host_adapter_result_invalid")
    if "archive_hash_attested" in result and type(result["archive_hash_attested"]) is not bool:
        raise LifecycleError("host_adapter_result_invalid")
    return result


class HostLifecycleService:
    """Verify a Gateway lease, resolve approved artifacts, and run a fixed adapter."""

    def __init__(self, *, lease_verifier: LeaseVerifier,
                 catalog: HostLifecycleCatalog, ledger: SQLiteOperationLedger,
                 deployment_lock: OperationLock, host_id: str,
                 authorization_revalidator: Callable[[LeaseClaims, HostOperationIntent], bool],
                 gateway_id: str,
                 clock: Callable[[], int] | None = None):
        if not isinstance(host_id, str) or not _ID.fullmatch(host_id):
            raise LifecycleError("host_id_invalid")
        if not isinstance(gateway_id, str) or not _ID.fullmatch(gateway_id):
            raise LifecycleError("host_gateway_id_invalid")
        if not callable(authorization_revalidator):
            raise LifecycleError("host_authorization_revalidator_required")
        self._lease_verifier = lease_verifier
        self._catalog = catalog
        self._ledger = ledger
        self._deployment_lock = deployment_lock
        self._host_id = host_id
        self._gateway_id = gateway_id
        self._authorization_revalidator = authorization_revalidator
        self._clock = clock or (lambda: int(time.time()))

    def execute(self, raw_intent: Mapping[str, Any], signed_lease: bytes,
                *, peer_gateway_id: str | None = None) -> dict[str, Any]:
        intent = HostOperationIntent.parse(raw_intent)
        # The network listener always passes its mTLS-derived gateway ID.
        # Internal callers still need the signed lease and Core revalidation.
        if peer_gateway_id is not None and peer_gateway_id != self._gateway_id:
            raise LifecycleError("host_gateway_peer_denied")
        if not isinstance(signed_lease, bytes) or not 1 <= len(signed_lease) <= 8192:
            raise LifecycleError("host_lease_invalid")
        try:
            claims = self._lease_verifier.verify(signed_lease)
        except Exception:
            raise LifecycleError("host_lease_invalid") from None
        self._validate_claims(intent, claims)
        release = self._catalog.resolve(intent.component_id, intent.release_id,
                                        intent.action, intent.artifact_sha256)
        with self._deployment_lock.exclusive():
            # The signed lease is checked again after acquiring the shared
            # deployment lock so a bounded wait cannot extend its validity.
            self._validate_claims(intent, claims)
            try:
                if self._authorization_revalidator(claims, intent) is not True:
                    raise LifecycleError("host_authorization_revoked")
            except LifecycleError:
                raise
            except Exception:
                raise LifecycleError("host_authorization_unavailable") from None
            operation_id, prior = self._ledger.claim(intent, claims, self._clock())
            if prior is not None:
                return {"operation_id": operation_id, **prior}
            referenced_operation = None
            if intent.referenced_operation_id is not None:
                try:
                    referenced_operation = self._ledger.operation_reference(
                        intent.referenced_operation_id, claims.principal_ref)
                    if referenced_operation["component_id"] != intent.component_id:
                        raise LifecycleError("host_operation_reference_component_mismatch")
                    permitted_states = ({"succeeded"} if intent.action == "rollback"
                                        else {"recovery_required"})
                    permitted_actions = ({"install"} if intent.action == "rollback"
                                         else {"install", "rollback", "recover"})
                    if (referenced_operation["status"] not in permitted_states
                            or referenced_operation["action"] not in permitted_actions):
                        raise LifecycleError("host_operation_reference_state_invalid")
                except LifecycleError as exc:
                    # Reference validation precedes any component mutation. It is
                    # a rejected operation, never an uncertain recovery state.
                    self._ledger.finish(operation_id, claims, intent, "failed",
                                        result={}, reason_code=exc.code)
                    raise
            try:
                result = _safe_result(release.adapter.execute(
                    intent, release, operation_id, referenced_operation))
                state = "succeeded"
                reason = None
            except LifecycleError as exc:
                # The adapter may have mutated the host before raising or
                # returning invalid data. Require explicit reconciliation.
                result, state, reason = {}, "recovery_required", exc.code
            except Exception:
                result, state, reason = {}, "recovery_required", "host_adapter_outcome_unknown"
            try:
                self._ledger.finish(operation_id, claims, intent, state,
                                    result=result, reason_code=reason)
            except Exception:
                # The adapter may already have changed the host. A missing final
                # journal transition must never be reported as success.
                raise LifecycleError("host_operation_journal_incomplete") from None
            return {"operation_id": operation_id, "status": state,
                    "result": result, "reason_code": reason, "replayed": False}

    def _validate_claims(self, intent: HostOperationIntent, claims: LeaseClaims) -> None:
        if not isinstance(claims, LeaseClaims):
            raise LifecycleError("host_lease_invalid")
        if (not re.fullmatch(r"[0-9a-f]{32}", claims.lease_id)
                or not _PRINCIPAL.fullmatch(claims.principal_ref)
                or claims.host_id != self._host_id or claims.host_id != intent.host_id
                or claims.gateway_id != self._gateway_id
                or claims.component_id != intent.component_id
                or claims.action != intent.action
                or claims.release_id != intent.release_id
                or claims.artifact_sha256 != intent.artifact_sha256
                or type(claims.session_version) is not int or claims.session_version < 1
                or not _NONCE.fullmatch(claims.nonce)
                or not _SHA.fullmatch(claims.intent_digest)
                or not _REQUEST.fullmatch(claims.request_id)
                or type(claims.issued_at) is not int or type(claims.expires_at) is not int
                or type(claims.policy_revision) is not int or claims.policy_revision < 0):
            raise LifecycleError("host_lease_claims_invalid")
        expected_capability = f"host-lifecycle:{intent.component_id}:{intent.action}"
        if claims.capability != expected_capability or not _CAPABILITY.fullmatch(claims.capability):
            raise LifecycleError("host_lease_scope_mismatch")
        if claims.intent_digest != intent.digest:
            raise LifecycleError("host_lease_intent_mismatch")
        if claims.request_id != intent.request_id:
            raise LifecycleError("host_lease_request_mismatch")
        now = self._clock()
        if (claims.issued_at > now + 30 or claims.expires_at <= now
                or claims.expires_at <= claims.issued_at
                or claims.expires_at - claims.issued_at > 120):
            raise LifecycleError("host_lease_expired")
