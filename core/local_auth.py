"""Standalone local administrator authentication over Core identity contracts.

This module owns only the standalone administrator credential store and local
login boundary. It does not discover plugins, read environment variables, or
create an account during import or app composition.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import logging
import re
import secrets
import sqlite3
import os
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from flask import Blueprint, abort, current_app, redirect, render_template, request, session

from .contracts import (AuthorizationDecision, AuthorizationRequest, CoreServices,
                        Identity)
from .csrf import SessionCSRF
from .session_lifecycle import HostSessionLifecycle


_PASSWORD_MIN = 14
_PASSWORD_MAX = 1024
_SCRYPT_N = 1 << 15
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_RATE_WINDOW_SECONDS = 300
_SOURCE_LIMIT = 30
_GLOBAL_LIMIT = 120
_DUMMY_SALT = b"47Flare standalone dummy credential v1"
_DUMMY_PASSWORD = b"constant invalid credential"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalize_email(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 254:
        return None
    value = value.strip()
    if len(value) < 6 or value.count("@") != 1 or any(ch.isspace() for ch in value):
        return None
    local, domain = value.rsplit("@", 1)
    if (not local or len(local) > 64 or local.startswith(".") or local.endswith(".")
            or ".." in local or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+", local)
            or len(domain) > 253 or domain.startswith(".") or domain.endswith(".")):
        return None
    try:
        domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = domain.split(".")
    if len(labels) < 2 or any(not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        return None
    return local.casefold() + "@" + domain


def _hash_password(password: str, salt: bytes | None = None) -> str:
    if not isinstance(password, str) or not _PASSWORD_MIN <= len(password) <= _PASSWORD_MAX:
        raise ValueError("password_length_invalid")
    if "\x00" in password:
        raise ValueError("password_invalid")
    salt = salt or secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R,
        p=_SCRYPT_P, dklen=_SCRYPT_DKLEN, maxmem=64 * 1024 * 1024)
    return "scrypt$n=32768$r=8$p=1$%s$%s" % (salt.hex(), derived.hex())


def _verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, n_text, r_text, p_text, salt_hex, expected_hex = encoded.split("$", 5)
        if (scheme != "scrypt" or n_text != "n=32768" or r_text != "r=8"
                or p_text != "p=1"):
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
        supplied = (password if isinstance(password, str) and len(password) <= _PASSWORD_MAX
                    else "")
        actual = hashlib.scrypt(
            supplied.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R,
            p=_SCRYPT_P, dklen=_SCRYPT_DKLEN, maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, UnicodeError):
        return False


def _dummy_verify(password: str) -> None:
    supplied = (password[:_PASSWORD_MAX]
                if isinstance(password, str) else "")
    hashlib.scrypt(
        supplied.encode("utf-8", errors="replace"), salt=_DUMMY_SALT,
        n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_SCRYPT_DKLEN,
        maxmem=64 * 1024 * 1024)


class LocalAuthStore:
    """Versioned SQLite store for one standalone instance.

    Schema creation is explicit. Login throttles are keyed with an instance
    secret and retain only opaque bucket identifiers, never usernames or IPs.
    """

    SCHEMA_VERSION = 2

    def __init__(self, database_path: str | Path, *, rate_limit_key: bytes | str | None = None,
                 clock=None, authorization_coordinator=None):
        path = Path(database_path)
        if not path.is_absolute() or path.is_symlink():
            raise ValueError("standalone_database_path_must_be_absolute_non_symlink")
        if str(path) == ":memory:":
            raise ValueError("standalone_database_must_be_persistent")
        if isinstance(rate_limit_key, str):
            rate_limit_key = rate_limit_key.encode("utf-8")
        if rate_limit_key is not None and (not isinstance(rate_limit_key, bytes)
                                           or len(rate_limit_key) < 32):
            raise ValueError("rate_limit_key_must_be_at_least_32_bytes")
        self.path = path
        self.rate_limit_key = rate_limit_key
        self.clock = clock or time.time
        self.authorization_coordinator = authorization_coordinator

    def _connect(self):
        if not self.path.exists():
            raise RuntimeError("standalone_auth_store_not_initialized")
        if self.authorization_coordinator is not None:
            from .authorization_coordinator import coordinated_sqlite_connect
            connection = coordinated_sqlite_connect(
                self.path, coordinator=self.authorization_coordinator,
                timeout=5, isolation_level=None)
        else:
            connection = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def initialize_schema(self) -> None:
        """Create the standalone-only schema; never called implicitly by import."""
        if not self.path.parent.is_dir():
            raise RuntimeError("standalone_auth_parent_directory_missing")
        if self.path.is_symlink():
            raise ValueError("standalone_database_path_must_be_non_symlink")
        previous_umask = os.umask(0o077)
        try:
            connection = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        finally:
            os.umask(previous_umask)
        try:
            connection.execute("PRAGMA busy_timeout=5000")
            connection.execute("BEGIN IMMEDIATE")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version > self.SCHEMA_VERSION:
                raise RuntimeError("standalone_auth_schema_newer_than_code")
            if version == 0:
                connection.execute("""CREATE TABLE standalone_admins (
                    admin_id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role='superadmin'),
                    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
                    session_version INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )""")
                connection.execute("""CREATE TABLE standalone_login_limits (
                    bucket_key TEXT PRIMARY KEY,
                    failures INTEGER NOT NULL CHECK(failures >= 0),
                    window_started REAL NOT NULL,
                    locked_until REAL NOT NULL DEFAULT 0
                )""")
                connection.execute("""CREATE TABLE standalone_auth_audit (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred_at TEXT NOT NULL,
                    event TEXT NOT NULL,
                    actor_ref TEXT NOT NULL,
                    result TEXT NOT NULL,
                    stream TEXT NOT NULL DEFAULT 'audit' CHECK(stream IN ('audit','log')),
                    source_plugin TEXT,
                    category TEXT,
                    severity TEXT NOT NULL DEFAULT 'info',
                    account_ref TEXT,
                    correlation_id TEXT,
                    reason_code TEXT,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                )""")
                connection.execute("PRAGMA user_version=1")
                version = 1
            if version == 1:
                columns = {row[1] for row in connection.execute(
                    "PRAGMA table_info(standalone_auth_audit)")}
                additions = {
                    "stream": "TEXT NOT NULL DEFAULT 'audit' CHECK(stream IN ('audit','log'))",
                    "source_plugin": "TEXT",
                    "category": "TEXT",
                    "severity": "TEXT NOT NULL DEFAULT 'info'",
                    "account_ref": "TEXT",
                    "correlation_id": "TEXT",
                    "reason_code": "TEXT",
                    "metadata_json": "TEXT NOT NULL DEFAULT '{}'",
                }
                for column, declaration in additions.items():
                    if column not in columns:
                        connection.execute(
                            f"ALTER TABLE standalone_auth_audit ADD COLUMN {column} {declaration}")
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS standalone_auth_audit_stream_time "
                    "ON standalone_auth_audit(stream,occurred_at DESC,audit_id DESC)")
                connection.execute("PRAGMA user_version=2")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
        try:
            self.path.chmod(0o600)
        except OSError:
            # Windows ACLs are supplied by the host-owned instance directory.
            pass

    def bootstrap_admin(self, username: str, password: str) -> str:
        normalized = _normalize_email(username)
        if normalized is None:
            raise ValueError("username_invalid")
        encoded = _hash_password(password)
        admin_id = uuid4().hex
        now = _now_iso()
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT 1 FROM standalone_admins LIMIT 1").fetchone()
            if existing:
                raise RuntimeError("standalone_admin_already_bootstrapped")
            connection.execute(
                "INSERT INTO standalone_admins"
                "(admin_id,username,password_hash,role,active,session_version,created_at,updated_at)"
                " VALUES(?,?,?,'superadmin',1,1,?,?)",
                (admin_id, normalized, encoded, now, now))
            connection.execute(
                "INSERT INTO standalone_auth_audit(occurred_at,event,actor_ref,result)"
                " VALUES(?,?,?,?)", (now, "auth.bootstrap", "local", "created"))
            connection.commit()
            return admin_id
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def change_admin_password(self, username: str, current_password: str,
                              new_password: str) -> bool:
        """Rotate a local Superadmin password and invalidate every old session."""
        normalized = _normalize_email(username)
        encoded = _hash_password(new_password)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = None if normalized is None else connection.execute(
                "SELECT admin_id,password_hash,active,session_version FROM standalone_admins "
                "WHERE username=? COLLATE NOCASE", (normalized,)).fetchone()
            if (row is None or row["active"] != 1
                    or not _verify_password(current_password, row["password_hash"])):
                if row is None:
                    _dummy_verify(current_password)
                connection.rollback()
                return False
            now = _now_iso()
            cursor = connection.execute(
                "UPDATE standalone_admins SET password_hash=?,session_version=session_version+1,"
                "updated_at=? WHERE admin_id=? AND active=1 AND session_version=?",
                (encoded, now, row["admin_id"], row["session_version"]))
            if cursor.rowcount != 1:
                connection.rollback()
                return False
            if self.rate_limit_key is not None:
                normalized = str(row["admin_id"])
                username_row = connection.execute(
                    "SELECT username FROM standalone_admins WHERE admin_id=?", (normalized,)).fetchone()
                if username_row:
                    principal = username_row["username"].casefold()
                    keys = [hmac.new(self.rate_limit_key, (label + principal).encode("utf-8"),
                                     hashlib.sha256).hexdigest()
                            for label in ("principal:", "username:", "email:")]
                    connection.execute(
                        "DELETE FROM standalone_login_limits WHERE bucket_key IN (?,?,?)", keys)
            actor_ref = hashlib.sha256(row["admin_id"].encode()).hexdigest()
            connection.execute(
                "INSERT INTO standalone_auth_audit(occurred_at,event,actor_ref,result) "
                "VALUES(?,?,?,?)", (now,"auth.password_changed",actor_ref,"rotated"))
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def recover_admin_password(self, username: str, new_password: str) -> bool:
        """Reset password from the separately OS-authorized local recovery TTY."""
        normalized = _normalize_email(username)
        encoded = _hash_password(new_password)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = None if normalized is None else connection.execute(
                "SELECT admin_id,session_version FROM standalone_admins "
                "WHERE username=? COLLATE NOCASE AND active=1", (normalized,)).fetchone()
            if row is None:
                connection.rollback()
                return False
            now = _now_iso()
            changed = connection.execute(
                "UPDATE standalone_admins SET password_hash=?,session_version=session_version+1,updated_at=? "
                "WHERE admin_id=? AND session_version=? AND active=1",
                (encoded, now, row["admin_id"], row["session_version"])).rowcount
            if changed != 1:
                connection.rollback()
                return False
            principal_keys = [hmac.new(self.rate_limit_key, (label + normalized).encode("utf-8"),
                hashlib.sha256).hexdigest() for label in ("principal:", "username:", "email:")]
            connection.execute("DELETE FROM standalone_login_limits WHERE bucket_key IN (?,?,?)",
                               principal_keys)
            connection.execute(
                "INSERT INTO standalone_auth_audit(occurred_at,event,actor_ref,result) VALUES(?,?,?,?)",
                (now, "auth.password_recovered", hashlib.sha256(row["admin_id"].encode()).hexdigest(),
                 "local-os-recovery"))
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def has_admin(self) -> bool:
        connection = self._connect()
        try:
            return connection.execute(
                "SELECT 1 FROM standalone_admins LIMIT 1").fetchone() is not None
        finally:
            connection.close()

    def admin_exists(self) -> bool:
        """Compatibility spelling for the standalone composition root."""
        return self.has_admin()

    def _find_admin(self, normalized: str | None):
        if normalized is None:
            return None
        connection = self._connect()
        try:
            return connection.execute(
                "SELECT admin_id,username,password_hash,role,active,session_version "
                "FROM standalone_admins WHERE username=? COLLATE NOCASE",
                (normalized,)).fetchone()
        finally:
            connection.close()

    def verify_reauthentication(self, admin_id: str, password: str) -> bool:
        """Verify a live admin password under the same persistent throttle as login."""
        connection = self._connect()
        try:
            row = connection.execute("SELECT username,password_hash,active,role FROM standalone_admins "
                                     "WHERE admin_id=?", (admin_id,)).fetchone()
        finally:
            connection.close()
        if row is None:
            _dummy_verify(password)
            return False
        normalized = _normalize_email(row["username"])
        keys = self._bucket_keys(normalized, None)
        admitted = self._reserve_attempt(keys)
        valid = _verify_password(password, row["password_hash"])
        if not admitted or not valid or row["active"] != 1 or row["role"] != "superadmin":
            self._record_auth_failure(normalized)
            self.emit("auth.reauthentication", {"actor_hash": admin_id, "result": "denied"})
            return False
        self._clear_attempts(keys)
        self.emit("auth.reauthentication", {"actor_hash": admin_id, "result": "verified"})
        return True

    def get_active_admin(self, admin_id: str):
        connection = self._connect()
        try:
            return connection.execute(
                "SELECT admin_id,username,role,active,session_version FROM standalone_admins "
                "WHERE admin_id=? AND active=1 AND role='superadmin'", (admin_id,)).fetchone()
        finally:
            connection.close()

    def _bucket_keys(self, normalized: str | None, remote_addr: str | None) -> tuple[str, ...]:
        if self.rate_limit_key is None:
            raise RuntimeError("standalone_rate_limit_key_missing")
        def key(label: str) -> str:
            return hmac.new(self.rate_limit_key, label.encode("utf-8"), hashlib.sha256).hexdigest()
        keys = [key("source:" + (remote_addr or "unknown")), key("global:login")]
        if normalized is not None:
            keys.extend((key("principal:" + normalized), key("username:" + normalized),
                         key("email:" + normalized)))
        return tuple(keys)

    def _reserve_auth_attempt(self, identifier: str, remote_addr: str | None):
        normalized = identifier.strip().casefold()[:254] if isinstance(identifier, str) else ""
        keys = self._bucket_keys(normalized or None, remote_addr)
        return self._reserve_attempt(keys), keys

    def _reserve_attempt(self, bucket_keys: tuple[str, ...]) -> bool:
        now = float(self.clock())
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            rows = [connection.execute(
                    "SELECT failures,window_started,locked_until FROM standalone_login_limits "
                    "WHERE bucket_key=?", (bucket_key,)).fetchone()
                    for bucket_key in bucket_keys]
            if any(row is not None and row["locked_until"] > now for row in rows):
                connection.commit()
                return False
            allowed = True
            for index, (bucket_key, row) in enumerate(zip(bucket_keys, rows)):
                if index >= 2:
                    continue  # identity failures are recorded only after bad credentials
                in_window = row is not None and now - row["window_started"] < _RATE_WINDOW_SECONDS
                failures = int(row["failures"]) + 1 if in_window else 1
                window_started = row["window_started"] if in_window else now
                locked_until = 0
                limit = _SOURCE_LIMIT if index == 0 else _GLOBAL_LIMIT
                if failures > limit:
                    locked_until = now + (300 if index == 0 else 60)
                connection.execute(
                    "INSERT INTO standalone_login_limits"
                    "(bucket_key,failures,window_started,locked_until) VALUES(?,?,?,?) "
                    "ON CONFLICT(bucket_key) DO UPDATE SET failures=excluded.failures, "
                    "window_started=excluded.window_started,locked_until=excluded.locked_until",
                    (bucket_key, failures, window_started, locked_until))
                if locked_until:
                    allowed = False
            connection.commit()
            return allowed
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _record_auth_failure(self, identifier: str | None) -> None:
        if not identifier or self.rate_limit_key is None:
            return
        normalized = identifier.strip().casefold()[:254]
        if not normalized:
            return
        bucket = hmac.new(self.rate_limit_key, ("principal:" + normalized).encode("utf-8"),
                          hashlib.sha256).hexdigest()
        now = float(self.clock())
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT failures,window_started,locked_until FROM standalone_login_limits WHERE bucket_key=?",
                (bucket,)).fetchone()
            in_window = row is not None and now - row["window_started"] < 86400
            failures = int(row["failures"]) + 1 if in_window else 1
            started = now  # window_started is the last failed credential time for principals
            locked_until = now + min(300 * (2 ** max(0, failures - 3)), 86400) if failures >= 3 else 0
            connection.execute(
                "INSERT INTO standalone_login_limits(bucket_key,failures,window_started,locked_until) VALUES(?,?,?,?) "
                "ON CONFLICT(bucket_key) DO UPDATE SET failures=excluded.failures,window_started=excluded.window_started,locked_until=excluded.locked_until",
                (bucket, failures, started, locked_until))
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _clear_attempts(self, bucket_keys: tuple[str, ...]) -> None:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.executemany(
                "DELETE FROM standalone_login_limits WHERE bucket_key=?",
                ((key,) for key in bucket_keys))
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def unlock_identity(self, target_id: str, actor_id: str) -> bool:
        """Clear only one principal's progressive lock; caller must authorize admin and CSRF."""
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            admin = connection.execute(
                "SELECT username FROM standalone_admins WHERE admin_id=? AND active=1",
                (target_id,)).fetchone()
            user = None if admin else connection.execute(
                "SELECT email,username FROM core_users WHERE id=? AND status!='disabled'",
                (target_id,)).fetchone()
            identifier = admin["username"] if admin else (
                (user["email"] or user["username"]) if user else None)
            if not identifier or self.rate_limit_key is None:
                connection.rollback()
                return False
            normalized = identifier.strip().casefold()
            principal_keys = [hmac.new(self.rate_limit_key,
                (label + normalized).encode("utf-8"), hashlib.sha256).hexdigest()
                for label in ("principal:", "username:", "email:")]
            connection.execute(
                "DELETE FROM standalone_login_limits WHERE bucket_key IN (?,?,?)", principal_keys)
            now = _now_iso()
            connection.execute(
                "INSERT INTO standalone_auth_audit(occurred_at,event,actor_ref,result) VALUES(?,?,?,?)",
                (now, "auth.login_unlocked", hashlib.sha256(actor_id.encode()).hexdigest(),
                 "target:" + hashlib.sha256(target_id.encode()).hexdigest()))
            connection.execute(
                "INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'auth.login_unlocked','user',?)",
                (now, actor_id, target_id))
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def authenticate(self, username: str, password: str, remote_addr: str | None) -> Identity | None:
        normalized = _normalize_email(username)
        keys = self._bucket_keys(normalized, remote_addr)
        try:
            admitted = self._reserve_attempt(keys)
        except Exception:
            _dummy_verify(password)
            raise
        row = self._find_admin(normalized)
        if not admitted or row is None:
            _dummy_verify(password)
            if admitted:
                self._record_auth_failure(normalized)
            return None
        valid = _verify_password(password, row["password_hash"])
        if not valid or row["active"] != 1 or row["role"] != "superadmin":
            self._record_auth_failure(normalized)
            return None
        self._clear_attempts(keys)
        return Identity(str(row["admin_id"]), None, "superadmin", True)

    def verify_login(self, username: str, password: str,
                     remote_addr: str | None) -> Identity | None:
        """Public integration spelling for credential verification."""
        return self.authenticate(username, password, remote_addr)

    def authenticate_identity(self, username: str, password: str,
                              remote_addr: str | None, *,
                              client_store=None, allow_test_users=False):
        """Authenticate without accepting a browser-selected role.

        Both stored credential candidates are checked against the shared
        persistent throttle. Exactly one active identity must match; an
        identifier collision that validates for both roles fails closed.
        """
        normalized = (username.strip().casefold()
                      if isinstance(username, str) and 0 < len(username) <= 254
                      and not any(ord(ch) < 32 for ch in username) else None)
        keys = self._bucket_keys(normalized, remote_addr)
        try:
            admitted = self._reserve_attempt(keys)
        except Exception:
            _dummy_verify(password)
            _dummy_verify(password)
            raise
        if not admitted:
            _dummy_verify(password)
            _dummy_verify(password)
            return None

        admin = None
        if normalized is not None:
            connection = self._connect()
            try:
                admin = connection.execute(
                    "SELECT admin_id,username,password_hash,role,active,session_version "
                    "FROM standalone_admins WHERE username=? COLLATE NOCASE",
                    (normalized,)).fetchone()
            finally:
                connection.close()
        client = None
        if client_store is not None:
            db = client_store._connect()
            try:
                test_enabled = (allow_test_users is True
                                and client_store.dev_test_users_enabled())
                client = db.execute(
                    "SELECT u.id,u.status,u.is_test,c.password_hash,c.session_version,"
                    "c.must_change_password "
                    "FROM core_users u JOIN core_client_credentials c ON c.user_id=u.id "
                    "WHERE u.email=? COLLATE NOCASE AND u.role='client' "
                    "AND (u.is_test=0 OR ?=1)",
                    (normalized or "", 1 if test_enabled else 0)).fetchone()
            finally:
                db.close()

        admin_password_ok = (_verify_password(password, admin["password_hash"])
                             if admin is not None else _dummy_verify(password))
        client_password_ok = (_verify_password(password, client["password_hash"])
                              if client is not None else _dummy_verify(password))
        admin_matches = bool(admin is not None and admin_password_ok
                             and admin["active"] == 1 and admin["role"] == "superadmin")
        client_matches = bool(client is not None and client_password_ok
                              and client["status"] == "active"
                              and (client["is_test"] == 0 or allow_test_users is True))
        if admin_matches == client_matches:
            self._record_auth_failure(normalized)
            return None

        self._clear_attempts(keys)
        if admin_matches:
            return VerifiedLogin(Identity(str(admin["admin_id"]), None,
                                          "superadmin", True))
        return VerifiedLogin(Identity(str(client["id"]), None, "client", True),
                             int(client["session_version"]),
                             bool(client["must_change_password"]))

    def revoke_admin_sessions(self, admin_id: str, *, expected_session_version: int) -> bool:
        """Advance the epoch only when the signed session still has the current version."""
        if type(expected_session_version) is not int or expected_session_version < 1:
            return False
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                "UPDATE standalone_admins SET session_version=session_version+1,updated_at=? "
                "WHERE admin_id=? AND role='superadmin' AND active=1 AND session_version=?",
                (_now_iso(), admin_id, expected_session_version))
            connection.commit()
            return cursor.rowcount == 1
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def emit(self, event: str, fields: dict[str, Any] | Any) -> None:
        if not isinstance(event, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", event):
            return
        result = fields.get("result", "recorded") if hasattr(fields, "get") else "recorded"
        if not isinstance(result, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", result):
            result = "recorded"
        actor = fields.get("actor_hash", "anonymous") if hasattr(fields, "get") else "anonymous"
        actor_ref = hashlib.sha256(str(actor).encode("utf-8", errors="replace")).hexdigest()
        connection = self._connect()
        try:
            connection.execute(
                "INSERT INTO standalone_auth_audit(occurred_at,event,actor_ref,result) VALUES(?,?,?,?)",
                (_now_iso(), event, actor_ref, result))
        finally:
            connection.close()

    def emit_plugin_event(self, *, occurred_at: str, event: str, actor_ref: str,
                          result: str, stream: str, source_plugin: str,
                          category: str, severity: str, account_ref: str | None,
                          correlation_id: str | None, reason_code: str | None,
                          metadata_json: str) -> None:
        """Persist a Core-sanitised plugin event in the existing audit sink."""
        connection = self._connect()
        try:
            connection.execute(
                "INSERT INTO standalone_auth_audit(occurred_at,event,actor_ref,result,stream,"
                "source_plugin,category,severity,account_ref,correlation_id,reason_code,metadata_json) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (occurred_at, event, actor_ref, result, stream, source_plugin, category,
                 severity, account_ref, correlation_id, reason_code, metadata_json))
        finally:
            connection.close()

    def emit_host_lifecycle_event(self, *, event_id: str, occurred_at: str,
                                  event: str, actor_ref: str, result: str,
                                  correlation_id: str, reason_code: str | None,
                                  metadata_json: str) -> bool:
        """Idempotently deliver one host outbox event to Core's audit source.

        The delivery key and audit row commit in the same SQLite transaction,
        so retry after a lost response cannot create duplicate Central entries.
        """
        if (not isinstance(event_id, str) or not re.fullmatch(r"[0-9a-f]{32}", event_id)
                or not isinstance(correlation_id, str)
                or not re.fullmatch(r"[0-9a-f]{32}", correlation_id)
                or not isinstance(event, str)
                or event not in {"host_lifecycle.operation_accepted",
                                 "host_lifecycle.operation_succeeded",
                                 "host_lifecycle.operation_failed",
                                 "host_lifecycle.operation_recovery_required"}
                or not isinstance(actor_ref, str)
                or not re.fullmatch(r"[0-9a-f]{64}", actor_ref)
                or not isinstance(result, str)
                or result not in {"pending", "success", "failed", "uncertain"}
                or reason_code is not None and
                    (not isinstance(reason_code, str)
                     or not re.fullmatch(r"[a-z][a-z0-9_]{0,95}", reason_code))
                or not isinstance(occurred_at, str) or len(occurred_at) > 40
                or not isinstance(metadata_json, str) or len(metadata_json) > 512):
            raise ValueError("host_lifecycle_audit_event_invalid")
        import json as _json
        try:
            metadata = _json.loads(metadata_json)
        except (TypeError, _json.JSONDecodeError):
            raise ValueError("host_lifecycle_audit_metadata_invalid") from None
        if (not isinstance(metadata, dict) or set(metadata) != {"operation", "target"}
                or not all(isinstance(value, str)
                           and re.fullmatch(r"[a-z][a-z0-9:._-]{0,95}", value)
                           for value in metadata.values())):
            raise ValueError("host_lifecycle_audit_metadata_invalid")
        payload = _json.dumps({
            "event": event, "actor_ref": actor_ref,
            "result": result, "correlation_id": correlation_id,
            "reason_code": reason_code, "metadata_json": metadata_json,
        }, sort_keys=True, separators=(",", ":"))
        payload_digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("""CREATE TABLE IF NOT EXISTS host_lifecycle_audit_delivery (
                event_id TEXT PRIMARY KEY, payload_sha256 TEXT NOT NULL, created_at TEXT NOT NULL)""")
            existing = connection.execute(
                "SELECT payload_sha256 FROM host_lifecycle_audit_delivery WHERE event_id=?",
                (event_id,)).fetchone()
            if existing is not None:
                if existing["payload_sha256"] != payload_digest:
                    raise ValueError("host_lifecycle_audit_event_conflict")
                connection.commit()
                return False
            connection.execute(
                "INSERT INTO standalone_auth_audit(occurred_at,event,actor_ref,result,stream,"
                "source_plugin,category,severity,account_ref,correlation_id,reason_code,metadata_json) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (occurred_at, event, actor_ref, result, "audit", None, "operations",
                 "warning" if result in {"failed", "uncertain"} else "info",
                 None, correlation_id, reason_code, metadata_json))
            connection.execute(
                "INSERT INTO host_lifecycle_audit_delivery(event_id,payload_sha256,created_at) "
                "VALUES(?,?,?)", (event_id, payload_digest, occurred_at))
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()


class _LocalIdentity:
    def __init__(self, store: LocalAuthStore, client_access=None):
        self.store = store
        self.client_access = client_access

    def current_identity(self) -> Identity | None:
        if session.get("standalone_client_id") is not None:
            return self.client_access.current_identity() if self.client_access else None
        admin_id = session.get("standalone_admin_id")
        session_version = session.get("standalone_session_version")
        if not isinstance(admin_id, str) or type(session_version) is not int:
            return None
        try:
            row = self.store.get_active_admin(admin_id)
        except Exception:
            current_app.logger.error("standalone identity store unavailable")
            return None
        if row is None or row["session_version"] != session_version:
            return None
        # Role and account status always come from the current DB row, not cookie claims.
        return Identity(str(row["admin_id"]), None, str(row["role"]), True)


def _write_local_identity(store: LocalAuthStore, identity: Identity) -> None:
    if (not isinstance(identity, Identity) or identity.authenticated is not True
            or identity.role != "superadmin"):
        raise ValueError("authenticated_superadmin_identity_required")
    row = store.get_active_admin(identity.subject_id)
    if row is None or row["role"] != "superadmin":
        raise ValueError("standalone_superadmin_not_active")
    previous_binding = session.get("standalone_gateway_binding")
    gateway_host = current_app.extensions.get("47flare.application_gateway.host")
    if gateway_host is not None:
        gateway_host.revoke_binding(previous_binding)
    session.clear()
    session.permanent = True
    session["standalone_admin_id"] = str(row["admin_id"])
    session["standalone_session_version"] = int(row["session_version"])
    session["standalone_gateway_binding"] = secrets.token_urlsafe(32)


def _activate_gateway_binding(session_data, subject_id, role, version, account_id=None):
    host = current_app.extensions.get("47flare.application_gateway.host")
    if host is not None:
        host.activate_binding(session_binding=session_data.get("standalone_gateway_binding"),
                              subject_id=subject_id, role=role,
                              session_version=version, account_id=account_id)


class _LocalAuthorization:
    def __init__(self, identity_service, client_access=None):
        self.identity_service = identity_service
        self.client_access = client_access
        self._plugin_permission_provider = lambda: ()

    def _set_plugin_permission_provider(self, provider):
        """Bind the host's live permission registry after plugin composition."""
        if not callable(provider):
            raise ValueError("standalone_plugin_permission_provider_required")
        self._plugin_permission_provider = provider

    def authorize(self, request: AuthorizationRequest) -> AuthorizationDecision:
        current = self.identity_service.current_identity()
        supplied = request.identity
        if (current is None or not isinstance(supplied, Identity)
                or supplied.authenticated is not True or supplied != current):
            return AuthorizationDecision(False, "superadmin_required")
        return self._authorize_identity(current, request)

    def authorize_admin_subject(self, subject_id: str, session_version: int,
                                request: AuthorizationRequest) -> AuthorizationDecision:
        """Reauthorize a Gateway-bound Superadmin without fabricating a browser session.

        The caller must provide the subject/version already bound to an active
        Core session. This method independently reloads that active principal
        from the canonical auth store before evaluating the normal admin policy.
        """
        store = getattr(self.identity_service, "store", None)
        if (not isinstance(subject_id, str) or type(session_version) is not int
                or not isinstance(request, AuthorizationRequest)
                or request.identity != Identity(subject_id, None, "superadmin", True)
                or store is None):
            return AuthorizationDecision(False, "superadmin_required")
        try:
            row = store.get_active_admin(subject_id)
        except Exception:
            return AuthorizationDecision(False, "authorization_unavailable")
        if (row is None or row["role"] != "superadmin"
                or row["session_version"] != session_version):
            return AuthorizationDecision(False, "superadmin_required")
        return self._authorize_identity(request.identity, request)

    def _authorize_identity(self, current: Identity,
                            request: AuthorizationRequest) -> AuthorizationDecision:
        if current.role == "client":
            return (self.client_access.authorize(request) if self.client_access
                    else AuthorizationDecision(False, "client_authorization_unavailable"))
        if request.permission == "core:authenticated":
            return AuthorizationDecision(True, "authenticated")
        if current.role != "superadmin":
            return AuthorizationDecision(False, "identity_not_authorized")
        permission = request.permission
        if not isinstance(permission, str):
            return AuthorizationDecision(False, "permission_not_available_in_standalone")
        if re.fullmatch(r"admin:[a-z][a-z0-9_-]*(?::[a-z][a-z0-9_-]*)*", permission):
            return AuthorizationDecision(True)
        try:
            available_plugin_permissions = self._plugin_permission_provider()
        except Exception:
            return AuthorizationDecision(False, "plugin_permissions_unavailable")
        # Only capabilities contributed by currently composed, host-approved
        # plugins are available to Superadmin. Client identities still use the
        # live account-grant path above.
        if permission in available_plugin_permissions:
            return AuthorizationDecision(True)
        return AuthorizationDecision(False, "permission_not_available_in_standalone")
        return AuthorizationDecision(True)


@dataclass(frozen=True)
class VerifiedLogin:
    identity: Identity
    client_session_version: int | None = None
    client_must_change_password: bool = False


@dataclass(frozen=True)
class LocalAuthComponents:
    services: CoreServices
    login_blueprint: Blueprint
    csrf: SessionCSRF
    store: LocalAuthStore
    client_access: Any


def create_local_auth_components(database_path: str | Path, *, rate_limit_key: bytes | str,
                                 csrf: SessionCSRF | None = None,
                                 administration_store=None,
                                 authorization_coordinator=None) -> LocalAuthComponents:
    """Build trusted host ports. Does not create the schema or bootstrap an admin."""
    store = LocalAuthStore(database_path, rate_limit_key=rate_limit_key,
                           authorization_coordinator=authorization_coordinator)
    # Match the shared Dashboard form contract while retaining the generic
    # Core header and login form field accepted by SessionCSRF.
    csrf = csrf or SessionCSRF(
        session_token_key="csrf", form_token_fields=("csrf", "csrf_token"),
        session_token_aliases=("_core_csrf_token",))
    if not callable(getattr(csrf, "validate_current_request", None)):
        raise ValueError("standalone_core_csrf_required")
    from .administration import AdministrationStore
    from .client_access import StandaloneClientAccess
    admin_store = administration_store or AdministrationStore(
        database_path, authorization_coordinator=authorization_coordinator)
    client_access = StandaloneClientAccess(store=admin_store, auth_store=store,
                                           rate_limit_key=store.rate_limit_key)
    identity = _LocalIdentity(store, client_access)
    sessions = HostSessionLifecycle(
        identity_writer=lambda value: _write_local_identity(store, value),
        renewer=lambda: identity.current_identity() is not None)
    services = CoreServices(identity=identity, authorization=_LocalAuthorization(identity, client_access),
                            audit=store, sessions=sessions)
    blueprint = _create_local_login_blueprint(store, identity, sessions, csrf, client_access)
    blueprint.register_blueprint(client_access.blueprint(csrf))
    return LocalAuthComponents(services, blueprint, csrf, store, client_access)


def _create_local_login_blueprint(store, identity, sessions, csrf, client_access=None):
    bp = Blueprint("standalone_local_auth", __name__)

    @bp.errorhandler(400)
    def bad_auth_request(_error):
        language = request.accept_languages.best_match(["pt", "en"]) or "pt"
        response = current_app.make_response((render_template(
            "standalone_bad_request.html", language=language), 400))
        response.headers["Cache-Control"] = "no-store"
        return response

    @bp.get("/dashboard/login")
    def login_page():
        active = identity.current_identity()
        if active is not None:
            if active.role == "client":
                if client_access and client_access.password_change_required():
                    return redirect("/dashboard/client/password", code=303)
                contexts = client_access.contexts() if client_access else []
                return redirect("/dashboard/client/" if len(contexts) == 1
                                else "/dashboard/select-account", code=303)
            return redirect("/dashboard/", code=303)
        requested_language = request.args.get("lang")
        language = requested_language if requested_language in {"pt", "en"} else (
            request.accept_languages.best_match(["pt", "en"]) or "pt")
        response = current_app.make_response(render_template(
            "standalone_login.html", csrf=csrf.token(), language=language,
            password_changed=request.args.get("password_changed") == "1",
            activated=request.args.get("activated") == "1", error=None,
            google_enabled=current_app.extensions.get("47flare.google_oidc.enabled") is True))
        response.headers["Cache-Control"] = "no-store"
        return response

    @bp.get("/dashboard/account/password")
    def password_change_page():
        active = identity.current_identity()
        if active is None:
            return redirect("/dashboard/login", code=303)
        if active.role != "superadmin":
            abort(403)
        return render_template("standalone_password_change.html", csrf=csrf.token())

    @bp.post("/dashboard/account/password")
    def password_change_submit():
        active = identity.current_identity()
        if active is None:
            abort(401)
        if active.role != "superadmin":
            abort(403)
        if csrf.validate_current_request() is not True:
            abort(400)
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirmation = request.form.get("password_confirm", "")
        if new_password != confirmation:
            return render_template("standalone_password_change.html", csrf=csrf.token(),
                                   error="invalid_password"), 400
        admin = store.get_active_admin(active.subject_id)
        try:
            changed = bool(admin and store.change_admin_password(
                admin["username"], current_password, new_password))
        except ValueError:
            changed = False
        except Exception:
            current_app.logger.error("standalone password update unavailable")
            return "O serviço de autenticação está indisponível.", 503
        if not changed:
            return render_template("standalone_password_change.html", csrf=csrf.token(),
                                   error="invalid_password"), 400
        gateway_host = current_app.extensions.get("47flare.application_gateway.host")
        if gateway_host is not None:
            gateway_host.revoke_binding(session.get("standalone_gateway_binding"))
        sessions.invalidate()
        return redirect("/dashboard/login?password_changed=1", code=303)

    @bp.post("/dashboard/login")
    def login_submit():
        return _submit_login()

    @bp.post("/dashboard/client/login")
    def legacy_client_login_submit():
        return _submit_login()

    def _submit_login():
        if csrf.validate_current_request() is not True:
            abort(400)
        external_oauth_return = session.get("external_oauth_return")
        if (not isinstance(external_oauth_return, str)
                or not external_oauth_return.startswith("/oauth/authorize?")
                or external_oauth_return.startswith("//")):
            external_oauth_return = None
        username = request.form.get("username", request.form.get("email", ""))
        password = request.form.get("password", "")
        if len(username) > 254 or len(password) > _PASSWORD_MAX:
            _dummy_verify(password)
            return _invalid_credentials(csrf)
        try:
            authenticated = store.authenticate_identity(
                username, password, request.remote_addr,
                client_store=(client_access.store if client_access else None),
                allow_test_users=True)
        except Exception:
            current_app.logger.error("standalone identity authentication unavailable")
            return "O serviço de autenticação está indisponível.", 503
        if authenticated is None:
            store.emit("auth.login", {"actor_hash": "anonymous", "result": "denied"})
            return _invalid_credentials(csrf)
        if authenticated.identity.role == "client":
            identity_value = authenticated.identity
            try:
                if client_access is None or not client_access.establish_identity(
                        identity_value.subject_id,
                        expected_session_version=authenticated.client_session_version,
                        auth_method="password"):
                    store.emit("auth.login", {"actor_hash": "anonymous", "result": "denied"})
                    return _invalid_credentials(csrf)
            except Exception:
                current_app.logger.error("standalone client session establishment failed")
                return "O serviço de autenticação está indisponível.", 503
            store.emit("auth.login", {
                "actor_hash": identity_value.subject_id, "result": "authenticated"})
            if client_access.password_change_required():
                return redirect("/dashboard/client/password", code=303)
            contexts = client_access.contexts()
            if not contexts:
                if gateway_host is not None:
                    gateway_host.revoke_binding(session.get("standalone_gateway_binding"))
                session.clear()
                abort(403)
            if external_oauth_return:
                session["external_oauth_return"] = external_oauth_return
                return redirect(external_oauth_return, code=303)
            if len(contexts) == 1:
                client_access.select(contexts[0]["account_id"])
                return redirect("/dashboard/client/", code=303)
            return redirect("/dashboard/select-account", code=303)
        identity_value = authenticated.identity
        try:
            sessions.establish(identity_value)
            if external_oauth_return:
                session["external_oauth_return"] = external_oauth_return
            _activate_gateway_binding(session, identity_value.subject_id,
                                      identity_value.role,
                                      session.get("standalone_session_version"))
            store.emit("auth.login", {
                "actor_hash": identity_value.subject_id, "result": "authenticated"})
        except Exception:
            sessions.invalidate()
            current_app.logger.error("standalone session establishment failed")
            return "O serviço de autenticação está indisponível.", 503
        if external_oauth_return:
            return redirect(external_oauth_return, code=303)
        return redirect("/dashboard/", code=303)

    @bp.post("/dashboard/logout")
    def logout_submit():
        if csrf.validate_current_request() is not True:
            abort(400)
        was_client = isinstance(session.get("standalone_client_id"), str)
        if was_client and client_access is not None:
            try:
                client_access.store.revoke_client_session_on_logout(
                    session.get("standalone_client_id"),
                    session.get("standalone_client_session_id"))
            except Exception:
                current_app.logger.error("standalone client logout session update failed")
        gateway_host = current_app.extensions.get("47flare.application_gateway.host")
        if gateway_host is not None:
            gateway_host.revoke_binding(session.get("standalone_gateway_binding"))
        admin_id = session.get("standalone_admin_id")
        if admin_id is not None:
            expected_session_version = session.get("standalone_session_version")
            if (not isinstance(admin_id, str) or not re.fullmatch(r"[0-9a-f]{32}", admin_id)
                    or type(expected_session_version) is not int
                    or expected_session_version < 1):
                sessions.invalidate()
                current_app.logger.error("standalone logout identity is invalid")
                return redirect("/dashboard/login", code=303)
            try:
                # The signed cookie supplies only the target key. The store
                # checks the live role and epoch before advancing authority.
                revoked = store.revoke_admin_sessions(
                    admin_id, expected_session_version=expected_session_version)
            except Exception:
                sessions.invalidate()
                current_app.logger.error("standalone logout revocation failed")
                return "O serviço de autenticação está indisponível.", 503
        else:
            revoked = False
        sessions.invalidate()
        store.emit("auth.local_logout", {
            "actor_hash": admin_id if isinstance(admin_id, str) else "anonymous",
            "result": "revoked" if revoked else "already_invalid"})
        return redirect("/dashboard/login", code=303)

    return bp


def _invalid_credentials(csrf):
    requested_language = request.form.get("language") or request.args.get("lang")
    language = requested_language if requested_language in {"pt", "en"} else (
        request.accept_languages.best_match(["pt", "en"]) or "pt")
    response = current_app.make_response((render_template(
        "standalone_login.html", csrf=csrf.token(), language=language,
        password_changed=False, activated=False,
        error="invalid_credentials",
        google_enabled=current_app.extensions.get("47flare.google_oidc.enabled") is True), 401))
    response.headers["Cache-Control"] = "no-store"
    return response
