"""Core-owned encrypted secret storage.

The database stores authenticated ciphertext only. Master keys are supplied by
an explicit host-owned provider and are never created or loaded at import time.
Python plugins run in-process; namespace capabilities reduce accidental access
but are not a sandbox against trusted plugin code.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextlib import closing
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_ID = re.compile(r"[a-z][a-z0-9_-]{0,62}\Z")
_SCOPE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:@/-]{0,127}\Z")
_KEY_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}\Z")
_REF_PREFIX = "sec_"


class SecretStoreError(RuntimeError):
    """Safe base error; messages never contain secret values."""


class SecretUnavailable(SecretStoreError):
    pass


class SecretAccessDenied(SecretStoreError):
    pass


class SecretConflict(SecretStoreError):
    pass


class SecretKeyProvider(Protocol):
    def active_key(self) -> tuple[str, bytes]: ...
    def key(self, key_id: str) -> bytes | None: ...


def _identifier(value: str, label: str, pattern=_ID) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ValueError(f"invalid {label}")
    return value


def _associated_data(plugin_id: str, scope: str, scope_id: str,
                     name: str, reference: str) -> bytes:
    return "\0".join((plugin_id, scope, scope_id, name, reference)).encode("utf-8")


class FileSecretKeyProvider:
    """Read-only key provider for a private directory provisioned out of band.

    The active-key file contains only a key identifier. Key files contain 32
    random bytes and must be mode 0600; the directory must be mode 0700 on
    POSIX. This class never generates a key implicitly.
    """

    def __init__(self, directory: str | Path, *, expected_uid: int | None = None):
        path = Path(directory).expanduser()
        if not path.is_absolute() or path.is_symlink():
            raise SecretUnavailable("secret key directory is invalid")
        self.directory = path.resolve(strict=False)
        self.expected_uid = expected_uid

    def _check_directory(self) -> None:
        try:
            info = self.directory.lstat()
        except OSError as exc:
            raise SecretUnavailable("secret key directory unavailable") from exc
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise SecretUnavailable("secret key directory is invalid")
        if os.name == "posix":
            if info.st_mode & 0o077:
                raise SecretUnavailable("secret key directory permissions are too broad")
            if self.expected_uid is not None and info.st_uid != self.expected_uid:
                raise SecretUnavailable("secret key directory owner is invalid")

    def _read_key(self, key_id: str) -> bytes:
        key_id = _identifier(key_id, "key ID", _KEY_ID)
        self._check_directory()
        path = self.directory / f"{key_id}.key"
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise SecretUnavailable("secret key file is invalid")
            if os.name == "posix":
                if info.st_mode & 0o077:
                    raise SecretUnavailable("secret key file permissions are too broad")
                if self.expected_uid is not None and info.st_uid != self.expected_uid:
                    raise SecretUnavailable("secret key file owner is invalid")
            value = path.read_bytes()
        except SecretStoreError:
            raise
        except OSError as exc:
            raise SecretUnavailable("secret key is unavailable") from exc
        if len(value) != 32:
            raise SecretUnavailable("secret key has invalid length")
        return value

    def active_key(self) -> tuple[str, bytes]:
        self._check_directory()
        pointer = self.directory / "active-key"
        try:
            info = pointer.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise SecretUnavailable("active key pointer is invalid")
            if os.name == "posix" and info.st_mode & 0o077:
                raise SecretUnavailable("active key pointer permissions are too broad")
            if (os.name == "posix" and self.expected_uid is not None
                    and info.st_uid != self.expected_uid):
                raise SecretUnavailable("active key pointer owner is invalid")
            key_id = pointer.read_text(encoding="ascii").strip()
        except SecretStoreError:
            raise
        except (OSError, UnicodeError) as exc:
            raise SecretUnavailable("active secret key is unavailable") from exc
        return key_id, self._read_key(key_id)

    def key(self, key_id: str) -> bytes | None:
        try:
            return self._read_key(key_id)
        except SecretUnavailable:
            return None

    def create_key(self, key_id: str) -> None:
        """Explicit host provisioning operation; never called by app startup."""
        key_id = _identifier(key_id, "key ID", _KEY_ID)
        if os.name != "posix":
            raise SecretUnavailable("file key provisioning requires POSIX ACL checks")
        self._check_directory()
        path = self.directory / f"{key_id}.key"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags, 0o600)
            try:
                os.write(descriptor, os.urandom(32))
                os.fchmod(descriptor, 0o600)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except OSError as exc:
            raise SecretUnavailable("secret key provisioning failed") from exc
        self._fsync_directory()

    def activate_key(self, key_id: str) -> None:
        """Atomically switch the active key identifier after operator action."""
        key_id = _identifier(key_id, "key ID", _KEY_ID)
        if os.name != "posix":
            raise SecretUnavailable("file key provisioning requires POSIX ACL checks")
        self._read_key(key_id)
        temporary = self.directory / (".active-key-" + secrets.token_hex(8))
        pointer = self.directory / "active-key"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(temporary, flags, 0o600)
            try:
                os.write(descriptor, (key_id + "\n").encode("ascii"))
                os.fchmod(descriptor, 0o600)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temporary, pointer)
            self._fsync_directory()
        except OSError as exc:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise SecretUnavailable("active secret key switch failed") from exc

    def _fsync_directory(self) -> None:
        descriptor = os.open(self.directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


class SecretStore:
    """SQLite-backed AES-GCM store with explicit schema initialization."""

    schema_version = 2

    def __init__(self, database: str | Path, key_provider: SecretKeyProvider):
        if not callable(getattr(key_provider, "active_key", None)) or not callable(
                getattr(key_provider, "key", None)):
            raise ValueError("an explicit secret key provider is required")
        path = Path(database).expanduser()
        if not path.is_absolute() or path.is_symlink():
            raise ValueError("secret store database must be an absolute non-symlink path")
        self.database = path.resolve(strict=False)
        self.key_provider = key_provider

    def _connect(self):
        db = sqlite3.connect(str(self.database), timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def namespace(self, plugin_id: str) -> "SecretNamespace":
        return SecretNamespace(self, _identifier(plugin_id, "plugin ID"))

    def initialize_schema(self) -> None:
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("""CREATE TABLE IF NOT EXISTS core_secret_schema (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    version INTEGER NOT NULL CHECK(version>0))""")
                row = db.execute("SELECT version FROM core_secret_schema WHERE singleton=1").fetchone()
                if row and row["version"] > self.schema_version:
                    raise SecretStoreError("secret schema is newer than this Core")
                if row is None:
                    db.execute("""CREATE TABLE core_secret_items (
                        reference TEXT PRIMARY KEY,
                        plugin_id TEXT NOT NULL,
                        scope TEXT NOT NULL CHECK(scope IN ('core','plugin','account','user')),
                        scope_id TEXT NOT NULL,
                        name TEXT NOT NULL,
                        key_id TEXT NOT NULL,
                        nonce BLOB NOT NULL,
                        ciphertext BLOB NOT NULL,
                        revision INTEGER NOT NULL CHECK(revision>0),
                        status TEXT NOT NULL CHECK(status IN ('active','revoked')),
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL)""")
                    db.execute("INSERT INTO core_secret_schema(singleton,version) VALUES(1,?)",
                               (self.schema_version,))
                elif row["version"] == 1:
                    # Preserve all v1 rows while replacing the unconditional
                    # uniqueness rule with uniqueness for active secrets only.
                    db.execute("""CREATE TABLE core_secret_items_v2 (
                        reference TEXT PRIMARY KEY,
                        plugin_id TEXT NOT NULL,
                        scope TEXT NOT NULL CHECK(scope IN ('core','plugin','account','user')),
                        scope_id TEXT NOT NULL,
                        name TEXT NOT NULL,
                        key_id TEXT NOT NULL,
                        nonce BLOB NOT NULL,
                        ciphertext BLOB NOT NULL,
                        revision INTEGER NOT NULL CHECK(revision>0),
                        status TEXT NOT NULL CHECK(status IN ('active','revoked')),
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL)""")
                    db.execute("""INSERT INTO core_secret_items_v2
                        SELECT reference,plugin_id,scope,scope_id,name,key_id,nonce,
                               ciphertext,revision,status,created_at,updated_at
                        FROM core_secret_items""")
                    db.execute("DROP TABLE core_secret_items")
                    db.execute("ALTER TABLE core_secret_items_v2 RENAME TO core_secret_items")
                    db.execute("UPDATE core_secret_schema SET version=? WHERE singleton=1",
                               (self.schema_version,))
                elif row["version"] != self.schema_version:
                    raise SecretStoreError("secret schema version is unsupported")
                db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS
                    core_secret_one_active_scope ON core_secret_items
                    (plugin_id,scope,scope_id,name) WHERE status='active'""")
                db.execute("""CREATE TABLE IF NOT EXISTS core_secret_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred_at TEXT NOT NULL,
                    actor_ref TEXT NOT NULL,
                    plugin_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    action TEXT NOT NULL CHECK(action IN ('created','rotated','revoked','key_rotated')),
                    reference_hash TEXT NOT NULL)""")
                db.commit()
            except Exception:
                db.rollback()
                raise

    def verify_schema(self) -> None:
        """Read-only schema gate for hosts that must never migrate on startup."""
        with closing(self._connect()) as db:
            try:
                row = db.execute("SELECT version FROM core_secret_schema WHERE singleton=1").fetchone()
            except sqlite3.Error as exc:
                raise SecretUnavailable("secret store schema is unavailable") from exc
            if row is None or row["version"] != self.schema_version:
                raise SecretUnavailable("secret store schema is unsupported")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise SecretUnavailable("secret store schema integrity check failed")

    @staticmethod
    def _scope(plugin_id: str, scope: str, scope_id: str, name: str) -> tuple[str, str, str, str]:
        plugin_id = _identifier(plugin_id, "plugin ID")
        if scope not in {"core", "plugin", "account", "user"}:
            raise ValueError("invalid secret scope")
        if scope == "core":
            if plugin_id != "core" or scope_id != "global":
                raise ValueError("invalid Core secret scope")
        elif scope == "plugin":
            if scope_id != "global":
                raise ValueError("invalid plugin secret scope")
        else:
            _identifier(scope_id, "scope ID", _SCOPE)
        if scope in {"core", "plugin"} and scope_id != "global":
            raise ValueError("invalid global scope ID")
        _identifier(name, "secret name", _SCOPE)
        return plugin_id, scope, scope_id, name

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def put(self, *, plugin_id: str, scope: str, scope_id: str, name: str,
            value: str, actor_ref: str, expected_revision: int | None = None) -> tuple[str, int]:
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            result = self._put_in_transaction(db, plugin_id=plugin_id,
                scope=scope, scope_id=scope_id, name=name, value=value,
                actor_ref=actor_ref, expected_revision=expected_revision)
            db.commit()
            return result
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _put_in_transaction(self, db, *, plugin_id: str, scope: str, scope_id: str,
                            name: str, value: str, actor_ref: str,
                            expected_revision: int | None = None) -> tuple[str, int]:
        """Insert or rotate a secret in the caller's transaction (host-internal)."""
        plugin_id, scope, scope_id, name = self._scope(plugin_id, scope, scope_id, name)
        if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 65536:
            raise ValueError("secret value must be non-empty and at most 64 KiB")
        if not isinstance(actor_ref, str) or not actor_ref or len(actor_ref) > 200:
            raise ValueError("actor reference is required")
        key_id, key = self.key_provider.active_key()
        _identifier(key_id, "key ID", _KEY_ID)
        if not isinstance(key, bytes) or len(key) != 32:
            raise SecretUnavailable("active secret key is invalid")
        now = self._now()
        reference = _REF_PREFIX + secrets.token_urlsafe(24)
        nonce = os.urandom(12)
        old = db.execute("""SELECT * FROM core_secret_items
            WHERE plugin_id=? AND scope=? AND scope_id=? AND name=? AND status='active'""",
            (plugin_id, scope, scope_id, name)).fetchone()
        if old is None:
            if expected_revision not in (None, 0):
                raise SecretConflict("secret revision changed")
            revision, action = 1, "created"
            associated = _associated_data(plugin_id, scope, scope_id, name, reference)
            ciphertext = AESGCM(key).encrypt(nonce, value.encode("utf-8"), associated)
            db.execute("""INSERT INTO core_secret_items VALUES(?,?,?,?,?,?,?,?,?,'active',?,?)""",
                (reference, plugin_id, scope, scope_id, name, key_id, nonce,
                 ciphertext, revision, now, now))
        else:
            if old["status"] != "active":
                raise SecretAccessDenied("secret is revoked")
            if expected_revision is not None and expected_revision != old["revision"]:
                raise SecretConflict("secret revision changed")
            reference, revision, action = old["reference"], old["revision"] + 1, "rotated"
            associated = _associated_data(plugin_id, scope, scope_id, name, reference)
            ciphertext = AESGCM(key).encrypt(nonce, value.encode("utf-8"), associated)
            db.execute("""UPDATE core_secret_items SET key_id=?,nonce=?,ciphertext=?,
                revision=?,updated_at=? WHERE reference=?""",
                (key_id, nonce, ciphertext, revision, now, reference))
        self._audit(db, actor_ref, plugin_id, scope, scope_id, name,
                    action, reference, now)
        return reference, revision

    @staticmethod
    def _audit(db, actor_ref, plugin_id, scope, scope_id, name, action, reference, now):
        import hashlib
        db.execute("""INSERT INTO core_secret_audit
            (occurred_at,actor_ref,plugin_id,scope,scope_id,name,action,reference_hash)
            VALUES(?,?,?,?,?,?,?,?)""",
            (now, actor_ref, plugin_id, scope, scope_id, name, action,
             hashlib.sha256(reference.encode("ascii")).hexdigest()))

    def get(self, reference: str, *, plugin_id: str, scope: str,
            scope_id: str, name: str) -> str:
        plugin_id, scope, scope_id, name = self._scope(plugin_id, scope, scope_id, name)
        if not isinstance(reference, str) or not reference.startswith(_REF_PREFIX):
            raise SecretAccessDenied("secret reference is invalid")
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM core_secret_items WHERE reference=? AND status='active'",
                             (reference,)).fetchone()
        if row is None or (row["plugin_id"], row["scope"], row["scope_id"], row["name"]) != (
                plugin_id, scope, scope_id, name):
            raise SecretAccessDenied("secret is not available in this namespace")
        key = self.key_provider.key(row["key_id"])
        if not isinstance(key, bytes) or len(key) != 32:
            raise SecretUnavailable("secret encryption key is unavailable")
        associated = _associated_data(plugin_id, scope, scope_id, name, reference)
        try:
            return AESGCM(key).decrypt(row["nonce"], row["ciphertext"], associated).decode("utf-8")
        except Exception as exc:
            raise SecretUnavailable("secret authentication failed") from exc

    def is_configured(self, reference: str, *, plugin_id: str, scope: str,
                      scope_id: str, name: str) -> bool:
        try:
            self._scope(plugin_id, scope, scope_id, name)
            with closing(self._connect()) as db:
                row = db.execute("""SELECT 1 FROM core_secret_items WHERE reference=?
                    AND plugin_id=? AND scope=? AND scope_id=? AND name=? AND status='active'""",
                    (reference, plugin_id, scope, scope_id, name)).fetchone()
            return row is not None
        except Exception:
            return False

    def revoke(self, reference: str, *, plugin_id: str, scope: str,
               scope_id: str, name: str, actor_ref: str) -> bool:
        plugin_id, scope, scope_id, name = self._scope(plugin_id, scope, scope_id, name)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                result = self._revoke_in_transaction(db, reference=reference,
                    plugin_id=plugin_id, scope=scope, scope_id=scope_id,
                    name=name, actor_ref=actor_ref)
                db.commit()
                return result
            except Exception:
                db.rollback()
                raise

    def _revoke_in_transaction(self, db, *, reference: str, plugin_id: str,
                               scope: str, scope_id: str, name: str,
                               actor_ref: str) -> bool:
        """Revoke one namespaced secret using a caller-owned transaction."""
        plugin_id, scope, scope_id, name = self._scope(plugin_id, scope, scope_id, name)
        if not isinstance(reference, str) or not reference.startswith(_REF_PREFIX):
            return False
        now = self._now()
        row = db.execute("""SELECT reference FROM core_secret_items WHERE reference=?
            AND plugin_id=? AND scope=? AND scope_id=? AND name=? AND status='active'""",
            (reference, plugin_id, scope, scope_id, name)).fetchone()
        if row is None:
            return False
        db.execute("UPDATE core_secret_items SET status='revoked',ciphertext=x'',nonce=x'',updated_at=? WHERE reference=?",
                   (now, reference))
        self._audit(db, actor_ref, plugin_id, scope, scope_id, name,
                    "revoked", reference, now)
        return True

    def rotate_encryption_key(self, *, actor_ref: str) -> int:
        """Re-encrypt all active rows under the provider's active key atomically.

        Keep the previous key available until this transaction is durably
        committed and a verified backup is produced.
        """
        new_id, new_key = self.key_provider.active_key()
        _identifier(new_id, "key ID", _KEY_ID)
        if not isinstance(new_key, bytes) or len(new_key) != 32:
            raise SecretUnavailable("active secret key is invalid")
        now = self._now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("SELECT * FROM core_secret_items WHERE status='active'").fetchall()
            updates = []
            for row in rows:
                old_key = self.key_provider.key(row["key_id"])
                if not isinstance(old_key, bytes) or len(old_key) != 32:
                    raise SecretUnavailable("a secret encryption key is unavailable")
                aad = _associated_data(row["plugin_id"], row["scope"], row["scope_id"],
                                       row["name"], row["reference"])
                value = AESGCM(old_key).decrypt(row["nonce"], row["ciphertext"], aad)
                nonce = os.urandom(12)
                ciphertext = AESGCM(new_key).encrypt(nonce, value, aad)
                updates.append(((new_id, nonce, ciphertext, row["revision"] + 1,
                                 now, row["reference"], row["plugin_id"], row["scope"],
                                 row["scope_id"], row["name"]), row))
            for update, row in updates:
                db.execute("""UPDATE core_secret_items SET key_id=?,nonce=?,ciphertext=?,
                    revision=?,updated_at=? WHERE reference=? AND plugin_id=? AND scope=?
                    AND scope_id=? AND name=? AND status='active'""", update)
                self._audit(db, actor_ref, row["plugin_id"], row["scope"], row["scope_id"],
                            row["name"], "key_rotated", row["reference"], now)
            db.commit()
            return len(updates)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()


@dataclass(frozen=True)
class SecretNamespace:
    """Plugin-scoped capability; it is not an isolation boundary for Python code."""
    store: SecretStore
    plugin_id: str

    def get(self, reference: str, *, name: str) -> str:
        """Read only a global secret in this plugin's namespace."""
        return self.store.get(reference, plugin_id=self.plugin_id, scope="plugin",
                              scope_id="global", name=name)
