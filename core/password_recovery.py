"""Public, single-use password recovery for standalone Core identities.

Only identities with an active local-password credential are eligible. The
module uses the existing Core identity tables, password hasher, sessions
epochs, CSRF provider and transactional mail transport; it is not an auth
provider of its own.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parseaddr
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from urllib.parse import quote, urlsplit

from flask import Blueprint, abort, current_app, jsonify, request


TOKEN_TTL_SECONDS = 30 * 60
SOURCE_WINDOW_SECONDS = 15 * 60
IDENTITY_WINDOW_SECONDS = 30 * 60
SOURCE_LIMIT = 20
IDENTITY_LIMIT = 5
RESET_SOURCE_LIMIT = 30
PASSWORD_MAX = 1024


@dataclass(frozen=True)
class RecoveryRequest:
    token: str
    recipient: str
    principal_kind: str
    principal_id: str


class PasswordRecoveryStore:
    """Additive recovery state and atomic operations over the Core SQLite."""

    def __init__(self, database_path, *, key: bytes, clock=None,
                 authorization_coordinator=None):
        self.path = database_path
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("password_recovery_key_invalid")
        self.key = key
        self.clock = clock or time.time
        self.authorization_coordinator = authorization_coordinator

    def _connect(self):
        if self.path.is_symlink() or not self.path.is_file():
            raise RuntimeError("password_recovery_store_unavailable")
        if self.authorization_coordinator is not None:
            from .authorization_coordinator import coordinated_sqlite_connect
            db = coordinated_sqlite_connect(
                self.path, coordinator=self.authorization_coordinator,
                timeout=5, isolation_level=None)
        else:
            db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def initialize_schema(self):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS core_password_recovery_schema (
                version INTEGER NOT NULL CHECK(version=1))""")
            version = db.execute(
                "SELECT version FROM core_password_recovery_schema LIMIT 1").fetchone()
            if version and version[0] != 1:
                raise RuntimeError("password_recovery_schema_unsupported")
            if not version:
                db.execute("INSERT INTO core_password_recovery_schema(version) VALUES(1)")
            db.execute("""CREATE TABLE IF NOT EXISTS core_password_recovery_tokens (
                token_hash TEXT PRIMARY KEY,
                principal_kind TEXT NOT NULL CHECK(principal_kind IN ('admin','client')),
                principal_id TEXT NOT NULL,
                expires_at REAL NOT NULL,
                consumed_at REAL,
                created_at REAL NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS core_password_recovery_principal_idx "
                       "ON core_password_recovery_tokens(principal_kind,principal_id,consumed_at)")
            db.execute("""CREATE TABLE IF NOT EXISTS core_password_recovery_limits (
                bucket_hash TEXT PRIMARY KEY,
                attempts INTEGER NOT NULL CHECK(attempts > 0),
                window_started REAL NOT NULL)""")
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _keyed_hash(self, label: str, value: str) -> str:
        return hmac.new(self.key, (label + value).encode("utf-8"), hashlib.sha256).hexdigest()

    def _audit(self, db, event: str, principal_kind: str, principal_id: str, result: str,
               actor: str = "system:password-recovery"):
        # The audit schema has no result column; keep the identity pseudonymous.
        actor = actor if isinstance(actor, str) and 1 <= len(actor) <= 200 else "system:password-recovery"
        ref = self._keyed_hash("audit:", principal_kind + ":" + principal_id)
        db.execute("INSERT INTO core_admin_audit"
                   "(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,?,?,?)",
                   (datetime.fromtimestamp(self.clock(), timezone.utc).isoformat(timespec="seconds"),
                    actor, event + "." + result, "identity", ref))

    def _admit(self, db, bucket: str, window: int, limit: int, now: float) -> bool:
        row = db.execute("SELECT attempts,window_started FROM core_password_recovery_limits "
                         "WHERE bucket_hash=?", (bucket,)).fetchone()
        if row is None or now - float(row["window_started"]) >= window:
            db.execute("INSERT INTO core_password_recovery_limits(bucket_hash,attempts,window_started) "
                       "VALUES(?,1,?) ON CONFLICT(bucket_hash) DO UPDATE SET "
                       "attempts=1,window_started=excluded.window_started", (bucket, now))
            return True
        if int(row["attempts"]) >= limit:
            return False
        db.execute("UPDATE core_password_recovery_limits SET attempts=attempts+1 "
                   "WHERE bucket_hash=?", (bucket,))
        return True

    def begin(self, email: str, remote_addr: str | None, *, actor=None) -> RecoveryRequest | None:
        from .administration import _email

        raw = email if isinstance(email, str) else ""
        normalized = None
        try:
            normalized = _email(raw)
        except ValueError:
            pass
        source = remote_addr if isinstance(remote_addr, str) and len(remote_addr) <= 128 else "unknown"
        email_key = normalized if normalized is not None else raw.strip().casefold()[:254]
        source_bucket = self._keyed_hash("source:", source)
        identity_bucket = self._keyed_hash("identity:", email_key)
        now = float(self.clock())
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            admitted = self._admit(db, source_bucket, SOURCE_WINDOW_SECONDS, SOURCE_LIMIT, now)
            admitted = self._admit(db, identity_bucket, IDENTITY_WINDOW_SECONDS,
                                   IDENTITY_LIMIT, now) and admitted
            if not admitted:
                db.commit()
                return None
            if normalized is None:
                self._audit(db, "auth.password_recovery_requested", "unknown", "unknown", "accepted", actor)
                db.commit()
                return None

            admins = db.execute("SELECT admin_id,username FROM standalone_admins "
                "WHERE username=? COLLATE NOCASE AND active=1 AND role='superadmin'",
                (normalized,)).fetchall()
            clients = db.execute("""SELECT u.id,u.email FROM core_users u
                JOIN core_client_credentials c ON c.user_id=u.id
                JOIN core_authentication_methods m ON m.user_id=u.id AND m.provider='local_password'
                WHERE u.email=? COLLATE NOCASE AND u.role='client' AND u.status='active'""",
                (normalized,)).fetchall()
            # Ambiguous or non-local identities fail closed without disclosure.
            candidates = ([('admin', str(row['admin_id']), str(row['username'])) for row in admins]
                          + [('client', str(row['id']), str(row['email'])) for row in clients])
            if len(candidates) != 1:
                self._audit(db, "auth.password_recovery_requested", "unknown", "unknown", "accepted", actor)
                db.commit()
                return None
            kind, principal_id, recipient = candidates[0]
            db.execute("UPDATE core_password_recovery_tokens SET consumed_at=? "
                       "WHERE principal_kind=? AND principal_id=? AND consumed_at IS NULL",
                       (now, kind, principal_id))
            db.execute("INSERT INTO core_password_recovery_tokens "
                       "(token_hash,principal_kind,principal_id,expires_at,created_at) VALUES(?,?,?,?,?)",
                       (token_hash, kind, principal_id, now + TOKEN_TTL_SECONDS, now))
            self._audit(db, "auth.password_recovery_requested", kind, principal_id, "issued", actor)
            db.commit()
            return RecoveryRequest(token, recipient, kind, principal_id)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def cancel(self, token: str) -> None:
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE core_password_recovery_tokens SET consumed_at=? "
                       "WHERE token_hash=? AND consumed_at IS NULL", (float(self.clock()), digest))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def consume(self, token: str, new_password: str,
                remote_addr: str | None = None) -> bool:
        from .local_auth import _hash_password
        if (not isinstance(token, str) or not 32 <= len(token) <= 128
                or not re.fullmatch(r"[A-Za-z0-9_-]+", token)
                or not isinstance(new_password, str) or len(new_password) > PASSWORD_MAX
                or "\x00" in new_password):
            return False
        try:
            digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        except UnicodeError:
            return False
        now = float(self.clock())
        source = remote_addr if isinstance(remote_addr, str) and len(remote_addr) <= 128 else "unknown"
        source_bucket = self._keyed_hash("reset-source:", source)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if not self._admit(db, source_bucket, SOURCE_WINDOW_SECONDS,
                               RESET_SOURCE_LIMIT, now):
                db.commit()
                return False
            row = db.execute("SELECT principal_kind,principal_id FROM core_password_recovery_tokens "
                "WHERE token_hash=? AND consumed_at IS NULL AND expires_at>?", (digest, now)).fetchone()
            if row is None:
                db.commit()
                return False
            try:
                # Hash only after a currently valid bearer token is found.
                encoded = _hash_password(new_password)
            except (ValueError, UnicodeError):
                db.commit()
                return False
            kind, principal_id = row["principal_kind"], row["principal_id"]
            if kind == "admin":
                changed = db.execute("UPDATE standalone_admins SET password_hash=?,"
                    "session_version=session_version+1,updated_at=? "
                    "WHERE admin_id=? AND active=1 AND role='superadmin'",
                    (encoded, datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds"),
                     principal_id)).rowcount
            else:
                changed = db.execute("""UPDATE core_client_credentials SET password_hash=?,
                    session_version=session_version+1,must_change_password=0,updated_at=?
                    WHERE user_id=? AND EXISTS(SELECT 1 FROM core_users WHERE id=? AND role='client' AND status='active')
                    AND EXISTS(SELECT 1 FROM core_authentication_methods WHERE user_id=? AND provider='local_password')""",
                    (encoded, datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds"),
                     principal_id, principal_id, principal_id)).rowcount
            if changed != 1:
                db.execute("UPDATE core_password_recovery_tokens SET consumed_at=? "
                           "WHERE token_hash=? AND consumed_at IS NULL", (now, digest))
                db.commit()
                return False
            db.execute("UPDATE core_password_recovery_tokens SET consumed_at=? "
                       "WHERE principal_kind=? AND principal_id=? AND consumed_at IS NULL",
                       (now, kind, principal_id))
            self._audit(db, "auth.password_reset", kind, principal_id, "completed")
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()


def configured_public_origin(environment=None) -> str | None:
    env = os.environ if environment is None else environment
    configured = env.get("FLAREBO_PASSWORD_RESET_BASE_URL", "").strip()
    if not configured:
        host = env.get("FLAREBO_STANDALONE_PUBLIC_HOST", "").strip().lower()
        configured = "https://" + host if host else ""
    try:
        parsed = urlsplit(configured)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.port not in (None, 443)
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                or parsed.hostname != parsed.hostname.lower()):
            return None
        return "https://" + parsed.hostname
    except ValueError:
        return None


def register_password_recovery(app, *, store, csrf, mailer, public_origin,
                               email_language_resolver=None):
    bp = Blueprint("standalone_password_recovery", __name__)
    app.extensions["47flare.password_recovery.store"] = store
    app.extensions["47flare.password_recovery.public_origin"] = public_origin
    app.extensions["47flare.password_recovery.enabled"] = bool(
        public_origin and getattr(mailer, "configured", False))

    def private_json(payload, status=200):
        response = jsonify(payload)
        response.status_code = status
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @bp.get("/auth/password-reset/csrf")
    def reset_csrf():
        if not public_origin:
            return private_json({"error": "temporarily_unavailable"}, 503)
        return private_json({"csrf_token": csrf.token()})

    @bp.post("/auth/password-recovery")
    def request_recovery():
        if csrf.validate_current_request() is not True:
            abort(400)
        payload = request.get_json(silent=True) if request.is_json else request.form
        if isinstance(payload, dict):
            email = payload.get("email", "")
        elif not request.is_json:
            email = request.form.get("email", "")
        else:
            email = ""
        if not isinstance(email, str) or len(email) > 254:
            email = ""
        if not public_origin or not getattr(mailer, "configured", False):
            return private_json({"status": "accepted",
                                 "message": "Se a conta puder recuperar password, receberá uma ligação por email."}, 202)
        try:
            issued = store.begin(email, request.remote_addr)
            if issued is not None:
                reset_url = public_origin + "/dashboard/reset-password#token=" + quote(issued.token, safe="")
                language = (email_language_resolver(
                    issued.principal_kind, issued.principal_id,
                    request.headers.get("Accept-Language", ""))
                    if email_language_resolver is not None else "pt")
                submission = mailer.send_password_reset(recipient=issued.recipient,
                                                        reset_url=reset_url,
                                                        language=language)
                if getattr(submission, "state", None) != "sent":
                    store.cancel(issued.token)
                    current_app.logger.warning("password recovery email submission unavailable")
        except Exception:
            current_app.logger.error("password recovery request failed")
        return private_json({"status": "accepted",
                             "message": "Se a conta puder recuperar password, receberá uma ligação por email."}, 202)

    @bp.post("/auth/password-reset")
    def submit_reset():
        if csrf.validate_current_request() is not True:
            abort(400)
        payload = request.get_json(silent=True) if request.is_json else request.form
        if isinstance(payload, dict):
            token, password = payload.get("token", ""), payload.get("new_password", "")
        elif not request.is_json:
            token, password = request.form.get("token", ""), request.form.get("new_password", "")
        else:
            token, password = "", ""
        try:
            success = store.consume(token, password, request.remote_addr)
        except Exception:
            current_app.logger.error("password reset operation unavailable")
            return private_json({"error": "temporarily_unavailable"}, 503)
        if not success:
            return private_json({"error": "reset_link_invalid_or_expired"}, 400)
        return private_json({"status": "password_updated"}, 200)

    app.register_blueprint(bp)
    return bp
