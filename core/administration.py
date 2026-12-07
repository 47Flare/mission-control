"""Persistent standalone Core identities, activation, grants and inventory.

Client credentials are established only through the hashed one-use activation
flow. This store never bootstraps or rotates the separate Superadmin password.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import re
import sqlite3
from uuid import uuid4
import hashlib
import secrets
from datetime import timedelta


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _text(value, limit=160):
    if not isinstance(value, str):
        raise ValueError("invalid_input")
    value = " ".join(value.strip().split())
    if not value or len(value) > limit or any(ord(ch) < 32 for ch in value):
        raise ValueError("invalid_input")
    return value


def _optional_text(value, limit, *, multiline=False):
    if not isinstance(value, str):
        raise ValueError("invalid_input")
    value = value.strip()
    allowed = "\n\t" if multiline else ""
    if (len(value) > limit or
            any(ord(ch) < 32 and ch not in allowed for ch in value)):
        raise ValueError("invalid_input")
    return value


def _email(value, *, required=True):
    if not isinstance(value, str) or len(value) > 254:
        raise ValueError("email_invalid")
    value = value.strip()
    if not value:
        if not required:
            return None
        raise ValueError("email_required")
    if len(value) < 6 or value.count("@") != 1 or any(ch.isspace() for ch in value):
        raise ValueError("email_invalid")
    local, domain = value.rsplit("@", 1)
    if (not local or len(local) > 64 or local.startswith(".") or local.endswith(".")
            or ".." in local or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+", local)
            or len(domain) > 253 or domain.startswith(".") or domain.endswith(".")):
        raise ValueError("email_invalid")
    try:
        domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("email_invalid") from exc
    labels = domain.split(".")
    if len(labels) < 2 or any(not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError("email_invalid")
    # Preserve provider-specific semantics (dots and plus tags are significant).
    return local.casefold() + "@" + domain


class AdministrationStore:
    """SQLite records colocated with standalone authentication state."""

    def __init__(self, database_path, *, dev_test_users_host_enabled=False,
                 authorization_coordinator=None):
        self.path = database_path
        self.dev_test_users_host_enabled = dev_test_users_host_enabled is True
        self.authorization_coordinator = authorization_coordinator

    def _connect(self):
        if self.path.is_symlink() or not self.path.is_file():
            raise RuntimeError("standalone_database_unavailable")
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

    def require_schema(self):
        db = self._connect()
        try:
            row = db.execute("SELECT version FROM core_admin_schema LIMIT 1").fetchone()
            if row is None or row[0] != 10:
                raise RuntimeError("core_admin_schema_not_initialized")
        except sqlite3.OperationalError as exc:
            raise RuntimeError("core_admin_schema_not_initialized") from exc
        finally:
            db.close()

    def migrate_supported_schema(self):
        """Apply the single supported additive runtime migration (v7 to v8).

        Standalone instance initialization remains responsible for creating a
        database. At service startup we only upgrade an existing, recognized
        schema while the caller holds the Core composition lock.
        """
        db = self._connect()
        try:
            exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='core_admin_schema'").fetchone()
            if exists is None:
                raise RuntimeError("core_admin_schema_not_initialized")
            row = db.execute("SELECT version FROM core_admin_schema LIMIT 1").fetchone()
            if row is None:
                raise RuntimeError("core_admin_schema_not_initialized")
            version = row[0]
        finally:
            db.close()
        if version == 10:
            return False
        if version not in {7, 8, 9}:
            raise RuntimeError("core_admin_schema_migration_unsupported")
        self.initialize_schema()
        self.require_schema()
        return True

    def synchronize_local_admins(self):
        """Link existing local-auth principals without changing credentials."""
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            admins = db.execute(
                "SELECT admin_id,username,active,created_at,updated_at FROM standalone_admins"
            ).fetchall()
            for admin in admins:
                db.execute("""INSERT OR IGNORE INTO core_users
                    (id,username,display_name,email,role,local_admin_id,status,created_at,updated_at)
                    VALUES(?,?,?,NULL,'superadmin',?,?,?,?)""",
                    (admin["admin_id"],admin["username"],admin["username"],
                     admin["admin_id"],"active" if admin["active"] else "disabled",
                     admin["created_at"],admin["updated_at"]))
                if db.execute("SELECT 1 FROM core_superadmin_state WHERE user_id=?",
                              (admin["admin_id"],)).fetchone() is None:
                    db.execute("INSERT INTO core_superadmin_state(user_id,origin,created_by,created_at) "
                               "VALUES(?,'bootstrap','system',?)",
                               (admin["admin_id"], admin["created_at"]))
                db.execute("""INSERT OR IGNORE INTO core_authentication_methods
                    (id,user_id,provider,provider_subject,created_at)
                    VALUES(?,?,'local_password',?,?)""",
                    ("auth_"+admin["admin_id"],admin["admin_id"],
                     admin["admin_id"],admin["created_at"]))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _dev_test_users_enabled_db(db):
        row = db.execute("SELECT setting_value FROM core_admin_settings WHERE setting_key='dev_test_users_enabled'").fetchone()
        return bool(row and row[0] == "1")

    def dev_test_users_enabled(self):
        if not self.dev_test_users_host_enabled:
            return False
        db = self._connect()
        try:
            return self._dev_test_users_enabled_db(db)
        finally:
            db.close()

    def set_dev_test_users_enabled(self, actor, enabled):
        actor = _text(actor, 200)
        if not self.dev_test_users_host_enabled or type(enabled) is not bool:
            raise ValueError("dev_test_users_unavailable")
        now = _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            previous = self._dev_test_users_enabled_db(db)
            db.execute("""INSERT INTO core_admin_settings(setting_key,setting_value,updated_by,updated_at)
                VALUES('dev_test_users_enabled',?,?,?) ON CONFLICT(setting_key) DO UPDATE SET
                setting_value=excluded.setting_value,updated_by=excluded.updated_by,updated_at=excluded.updated_at""",
                ("1" if enabled else "0", actor, now))
            if previous and not enabled:
                user_ids = [row[0] for row in db.execute(
                    "SELECT id FROM core_users WHERE is_test=1 AND status='active'")]
                db.execute("UPDATE core_users SET status='disabled',updated_at=? WHERE is_test=1 AND status='active'", (now,))
                db.execute("UPDATE core_client_credentials SET session_version=session_version+1,updated_at=? WHERE user_id IN (SELECT id FROM core_users WHERE is_test=1)", (now,))
                db.execute("UPDATE core_user_permission_grants SET revoked_at=? WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM core_users WHERE is_test=1)", (now,))
                db.execute("UPDATE core_plugin_permission_grants SET revoked_at=? WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM core_users WHERE is_test=1)", (now,))
                for user_id in user_ids:
                    db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'dev_test_user.disabled','user',?)", (now, actor, user_id))
            event = "dev_test_users.enabled" if enabled else "dev_test_users.disabled"
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,?,'configuration','dev_test_users_enabled')", (now, actor, event))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _require_dev_test_users(self, db):
        if not self.dev_test_users_host_enabled or not self._dev_test_users_enabled_db(db):
            raise ValueError("dev_test_users_unavailable")

    def test_account_mark_eligible(self, account_id):
        db = self._connect()
        try:
            account = db.execute("SELECT status,is_test FROM core_accounts WHERE id=?", (account_id,)).fetchone()
            if account is None or account["status"] != "active" or account["is_test"]:
                raise ValueError("record_not_available")
            unsafe = db.execute("""SELECT 1 FROM core_memberships m JOIN core_users u ON u.id=m.user_id
                WHERE m.account_id=? AND (u.role!='client' OR u.status!='pending' OR
                EXISTS(SELECT 1 FROM core_client_credentials c WHERE c.user_id=u.id) OR
                EXISTS(SELECT 1 FROM core_authentication_methods a WHERE a.user_id=u.id) OR
                EXISTS(SELECT 1 FROM core_user_permission_grants g WHERE g.user_id=u.id AND g.revoked_at IS NULL) OR
                EXISTS(SELECT 1 FROM core_plugin_permission_grants g WHERE g.user_id=u.id AND g.revoked_at IS NULL) OR
                EXISTS(SELECT 1 FROM core_activation_deliveries d WHERE d.user_id=u.id) OR
                EXISTS(SELECT 1 FROM core_activation_tokens t WHERE t.user_id=u.id AND t.consumed_at IS NULL)) LIMIT 1""", (account_id,)).fetchone()
            if unsafe:
                raise ValueError("account_test_mark_conflict")
            return True
        finally:
            db.close()

    def test_user_pending_eligible(self, user_id):
        db = self._connect()
        try:
            row = db.execute("""SELECT u.id,u.role,u.status,u.email,u.is_test,u.local_admin_id,
                (SELECT COUNT(*) FROM core_memberships m WHERE m.user_id=u.id) AS membership_count,
                EXISTS(SELECT 1 FROM core_client_credentials c WHERE c.user_id=u.id) AS has_credentials,
                EXISTS(SELECT 1 FROM core_authentication_methods a WHERE a.user_id=u.id) AS has_auth,
                EXISTS(SELECT 1 FROM core_user_permission_grants g WHERE g.user_id=u.id AND g.revoked_at IS NULL) AS has_core_grants,
                EXISTS(SELECT 1 FROM core_plugin_permission_grants g WHERE g.user_id=u.id AND g.revoked_at IS NULL) AS has_plugin_grants,
                EXISTS(SELECT 1 FROM core_activation_deliveries d WHERE d.user_id=u.id) AS has_delivery,
                EXISTS(SELECT 1 FROM core_activation_tokens t WHERE t.user_id=u.id AND t.consumed_at IS NULL) AS has_token
                FROM core_users u WHERE u.id=?""", (user_id,)).fetchone()
            if (row is None or row["role"] != "client" or row["status"] != "pending"
                    or not row["email"] or row["is_test"] or row["local_admin_id"] is not None
                    or row["membership_count"] != 1 or row["has_credentials"] or row["has_auth"]
                    or row["has_core_grants"] or row["has_plugin_grants"] or row["has_delivery"]
                    or row["has_token"]):
                raise ValueError("test_user_not_eligible")
            membership = db.execute("SELECT a.status,a.is_test FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id WHERE m.user_id=?", (user_id,)).fetchone()
            if membership is None or membership["status"] != "active":
                raise ValueError("test_user_membership_invalid")
            return True
        finally:
            db.close()

    def provision_dev_test_user(self, actor, *, account_id, display_name, email, password,
                                user_id=None):
        """Create or activate one Core client identity on a marked test account.

        Only the password hash is persisted. The temporary password is never
        included in audit data or returned from this method.
        """
        from .local_auth import _hash_password
        actor, account_id = _text(actor, 200), _text(account_id, 64)
        display_name, email = _text(display_name), _email(email, required=True)
        if not isinstance(password, str) or not 14 <= len(password) <= 1024 or "\x00" in password:
            raise ValueError("password_invalid")
        if user_id is not None:
            user_id = _text(user_id, 64)
        password_hash = _hash_password(password)
        now = _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._require_dev_test_users(db)
            account = db.execute("SELECT status,is_test FROM core_accounts WHERE id=?", (account_id,)).fetchone()
            if account is None or account["status"] != "active" or account["is_test"] != 1:
                raise ValueError("test_account_required")
            if user_id is None:
                user_id = "usr_" + uuid4().hex
                db.execute("""INSERT INTO core_users
                    (id,username,display_name,email,role,local_admin_id,status,created_at,updated_at,is_test)
                    VALUES(?,NULL,?,?, 'client',NULL,'active',?,?,1)""",
                    (user_id, display_name, email, now, now))
                db.execute("INSERT INTO core_memberships(user_id,account_id,role,created_at) VALUES(?,?,'member',?)",
                           (user_id, account_id, now))
                event = "dev_test_user.created"
            else:
                user = db.execute("SELECT role,status,is_test,local_admin_id,email FROM core_users WHERE id=?", (user_id,)).fetchone()
                if (user is None or user["role"] != "client" or user["status"] not in {"pending", "disabled"}
                        or (user["is_test"] == 1 and user["status"] != "disabled") or user["local_admin_id"] is not None
                        or user["email"] != email):
                    raise ValueError("test_user_not_eligible")
                memberships = db.execute("SELECT account_id,role FROM core_memberships WHERE user_id=?", (user_id,)).fetchall()
                if len(memberships) != 1 or memberships[0]["account_id"] != account_id:
                    raise ValueError("test_user_membership_invalid")
                existing_test_credential = user["status"] == "disabled" and user["is_test"] == 1
                if ((db.execute("SELECT 1 FROM core_client_credentials WHERE user_id=?", (user_id,)).fetchone()
                        and not existing_test_credential)
                        or (db.execute("SELECT 1 FROM core_authentication_methods WHERE user_id=?", (user_id,)).fetchone()
                            and not existing_test_credential)
                        or db.execute("SELECT 1 FROM core_user_permission_grants WHERE user_id=? AND revoked_at IS NULL", (user_id,)).fetchone()
                        or db.execute("SELECT 1 FROM core_plugin_permission_grants WHERE user_id=? AND revoked_at IS NULL", (user_id,)).fetchone()
                        or db.execute("SELECT 1 FROM core_activation_deliveries WHERE user_id=?", (user_id,)).fetchone()
                        or db.execute("SELECT 1 FROM core_activation_tokens WHERE user_id=? AND consumed_at IS NULL", (user_id,)).fetchone()):
                    raise ValueError("test_user_not_eligible")
                db.execute("UPDATE core_users SET display_name=?,status='active',is_test=1,updated_at=? WHERE id=?",
                           (display_name, now, user_id))
                db.execute("UPDATE core_memberships SET role='member' WHERE user_id=? AND account_id=?",
                           (user_id, account_id))
                event = "dev_test_user.reactivated" if existing_test_credential else "dev_test_user.activated"
            db.execute("""INSERT INTO core_client_credentials(user_id,password_hash,session_version,updated_at,must_change_password)
                VALUES(?,?,1,?,1) ON CONFLICT(user_id) DO UPDATE SET password_hash=excluded.password_hash,
                session_version=core_client_credentials.session_version+1,updated_at=excluded.updated_at,must_change_password=1""",
                (user_id, password_hash, now))
            db.execute("INSERT OR IGNORE INTO core_authentication_methods(id,user_id,provider,provider_subject,created_at) VALUES(?,?,'local_password',?,?)",
                       ("auth_" + user_id, user_id, user_id, now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,?,?,?)",
                       (now, actor, event, "user", user_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'dev_test_user.membership_created','membership',?)",
                       (now, actor, user_id + ":" + account_id))
            db.commit()
            return user_id
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise ValueError("email_already_registered") from exc
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def reset_dev_test_user_password(self, actor, user_id, password):
        """Set a usable local password for one active synthetic client in DEV.

        This deliberately does not create a session or modify memberships,
        grants, package assignments, or service quotas. Incrementing the
        credential session version invalidates every previously issued client
        session. Only the password hash and an audit event are persisted.
        """
        from .local_auth import _hash_password
        actor, user_id = _text(actor, 200), _text(user_id, 64)
        if (not isinstance(password, str) or not 14 <= len(password) <= 1024
                or "\x00" in password):
            raise ValueError("password_invalid")
        password_hash = _hash_password(password)
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._require_dev_test_users(db)
            user = db.execute("""SELECT role,status,is_test,local_admin_id
                FROM core_users WHERE id=?""", (user_id,)).fetchone()
            if (user is None or user["role"] != "client" or user["status"] != "active"
                    or user["is_test"] != 1 or user["local_admin_id"] is not None):
                raise ValueError("test_user_not_active")
            memberships = db.execute("""SELECT m.role,a.status,a.is_test
                FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                WHERE m.user_id=?""", (user_id,)).fetchall()
            if (len(memberships) != 1 or memberships[0]["role"] != "member"
                    or memberships[0]["status"] != "active"
                    or memberships[0]["is_test"] != 1):
                raise ValueError("test_user_membership_invalid")
            changed = db.execute("""UPDATE core_client_credentials
                SET password_hash=?,must_change_password=0,
                    session_version=session_version+1,updated_at=?
                WHERE user_id=?""", (password_hash, now, user_id)).rowcount
            if changed != 1:
                raise ValueError("test_user_not_active")
            db.execute("""INSERT INTO core_admin_audit
                (occurred_at,actor_id,event,entity_type,entity_id)
                VALUES(?,?,'dev_test_user.password_reset','user',?)""",
                (now, actor, user_id))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def mark_test_account(self, actor, account_id):
        actor, account_id = _text(actor, 200), _text(account_id, 64)
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._require_dev_test_users(db)
            account = db.execute("SELECT status,is_test FROM core_accounts WHERE id=?", (account_id,)).fetchone()
            if account is None or account["status"] != "active":
                raise ValueError("record_not_available")
            if account["is_test"] == 1:
                raise ValueError("account_already_test")
            unsafe_member = db.execute("""SELECT 1 FROM core_memberships m JOIN core_users u ON u.id=m.user_id
                WHERE m.account_id=? AND (u.role!='client' OR u.status!='pending' OR
                EXISTS(SELECT 1 FROM core_client_credentials c WHERE c.user_id=u.id) OR
                EXISTS(SELECT 1 FROM core_authentication_methods a WHERE a.user_id=u.id) OR
                EXISTS(SELECT 1 FROM core_user_permission_grants g WHERE g.user_id=u.id AND g.revoked_at IS NULL) OR
                EXISTS(SELECT 1 FROM core_plugin_permission_grants g WHERE g.user_id=u.id AND g.revoked_at IS NULL) OR
                EXISTS(SELECT 1 FROM core_activation_deliveries d WHERE d.user_id=u.id) OR
                EXISTS(SELECT 1 FROM core_activation_tokens t WHERE t.user_id=u.id AND t.consumed_at IS NULL)) LIMIT 1""", (account_id,)).fetchone()
            if unsafe_member:
                raise ValueError("account_test_mark_conflict")
            db.execute("UPDATE core_accounts SET is_test=1,updated_at=? WHERE id=?", (now, account_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'account.marked_test','account',?)",
                       (now, actor, account_id))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def create_dev_test_account(self, actor, name):
        """Create an explicitly synthetic account atomically in DEV."""
        actor, name, now = _text(actor, 200), _text(name), _now()
        account_id = "acc_" + uuid4().hex
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._require_dev_test_users(db)
            db.execute("INSERT INTO core_accounts(id,name,status,created_at,updated_at,is_test) "
                       "VALUES(?,?,'active',?,?,1)", (account_id, name, now, now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?,'dev_test_account.created','account',?)", (now, actor, account_id))
            db.commit()
            return account_id
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise ValueError("account_name_already_exists") from exc
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def disable_dev_test_user(self, actor, user_id):
        actor, user_id = _text(actor, 200), _text(user_id, 64)
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT role,is_test,status FROM core_users WHERE id=?", (user_id,)).fetchone()
            if row is None or row["role"] != "client" or row["is_test"] != 1:
                raise ValueError("test_user_not_found")
            if row["status"] == "disabled":
                raise ValueError("test_user_not_active")
            db.execute("UPDATE core_users SET status='disabled',updated_at=? WHERE id=?", (now, user_id))
            db.execute("UPDATE core_client_credentials SET session_version=session_version+1,updated_at=? WHERE user_id=?", (now, user_id))
            db.execute("UPDATE core_user_permission_grants SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", (now, user_id))
            db.execute("UPDATE core_plugin_permission_grants SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", (now, user_id))
            self._revoke_unconsumed_activation_tokens(db, user_id, actor, now)
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'dev_test_user.disabled','user',?)",
                       (now, actor, user_id))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def client_password_change_required(self, user_id):
        db = self._connect()
        try:
            row = db.execute("SELECT c.must_change_password,u.is_test FROM core_client_credentials c JOIN core_users u ON u.id=c.user_id WHERE c.user_id=? AND u.status='active'", (user_id,)).fetchone()
            return bool(row and row["must_change_password"] and (not row["is_test"] or self.dev_test_users_enabled()))
        finally:
            db.close()

    def change_client_password(self, user_id, current_password, new_password):
        from .local_auth import _hash_password, _verify_password
        if not isinstance(new_password, str) or not 14 <= len(new_password) <= 1024 or "\x00" in new_password:
            raise ValueError("password_invalid")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT c.password_hash,c.must_change_password,u.is_test,u.status
                FROM core_client_credentials c JOIN core_users u ON u.id=c.user_id WHERE c.user_id=? AND u.role='client'""", (user_id,)).fetchone()
            if (row is None or row["status"] != "active"
                    or (row["is_test"] and not self._dev_test_users_enabled_db(db))
                    or not _verify_password(current_password, row["password_hash"])):
                raise ValueError("password_change_unavailable")
            if row["must_change_password"] != 1:
                raise ValueError("password_change_unavailable")
            changed = db.execute("UPDATE core_client_credentials SET password_hash=?,must_change_password=0,session_version=session_version+1,updated_at=? WHERE user_id=? AND must_change_password=1",
                                 (_hash_password(new_password), now, user_id)).rowcount
            if changed != 1:
                raise ValueError("password_change_unavailable")
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'auth.client_test_password_rotated','user',?)",
                       (now, user_id, user_id))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def initialize_schema(self):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS core_admin_schema (version INTEGER NOT NULL)")
            version = db.execute("SELECT version FROM core_admin_schema LIMIT 1").fetchone()
            if version and version[0] > 10:
                raise RuntimeError("core_admin_schema_newer_than_code")
            statements = ("""
            CREATE TABLE IF NOT EXISTS core_accounts (
              id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL
                CHECK(status IN ('active','disabled')), created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL)""", """
            CREATE TABLE IF NOT EXISTS core_users (
              id TEXT PRIMARY KEY, username TEXT COLLATE NOCASE UNIQUE,
              display_name TEXT NOT NULL, email TEXT COLLATE NOCASE UNIQUE,
              role TEXT NOT NULL CHECK(role IN ('superadmin','client')),
              local_admin_id TEXT UNIQUE,
              status TEXT NOT NULL CHECK(status IN ('pending','active','disabled')),
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""", """
            CREATE TABLE IF NOT EXISTS core_authentication_methods (
              id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES core_users(id),
              provider TEXT NOT NULL CHECK(provider IN ('local_password','google','webauthn')),
              provider_subject TEXT NOT NULL, created_at TEXT NOT NULL,
              UNIQUE(provider,provider_subject))""", """
            CREATE TABLE IF NOT EXISTS core_memberships (
              user_id TEXT NOT NULL REFERENCES core_users(id),
              account_id TEXT NOT NULL REFERENCES core_accounts(id),
              role TEXT NOT NULL CHECK(role IN ('member','manager')),
              created_at TEXT NOT NULL, PRIMARY KEY(user_id,account_id))""", """
            CREATE TABLE IF NOT EXISTS core_client_credentials (
              user_id TEXT PRIMARY KEY REFERENCES core_users(id) ON DELETE CASCADE,
              password_hash TEXT NOT NULL, session_version INTEGER NOT NULL DEFAULT 1,
              updated_at TEXT NOT NULL)""", """
            CREATE TABLE IF NOT EXISTS core_activation_tokens (
              token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES core_users(id) ON DELETE CASCADE,
              expires_at TEXT NOT NULL, consumed_at TEXT, created_at TEXT NOT NULL)""", """
            CREATE TABLE IF NOT EXISTS core_activation_deliveries (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              user_id TEXT NOT NULL REFERENCES core_users(id) ON DELETE CASCADE,
              token_hash TEXT NOT NULL UNIQUE REFERENCES core_activation_tokens(token_hash) ON DELETE CASCADE,
              status TEXT NOT NULL CHECK(status IN ('sending','sent','failed','uncertain')),
              error_code TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
              sent_at TEXT)""", """
            CREATE TABLE IF NOT EXISTS core_user_permission_grants (
              user_id TEXT NOT NULL REFERENCES core_users(id) ON DELETE CASCADE,
              account_id TEXT NOT NULL REFERENCES core_accounts(id) ON DELETE CASCADE,
              capability TEXT NOT NULL CHECK(capability IN ('servers:view')),
              resource_id TEXT NOT NULL DEFAULT '*', granted_by TEXT NOT NULL,
              granted_at TEXT NOT NULL, revoked_at TEXT,
              PRIMARY KEY(user_id,account_id,capability,resource_id))""", """
            CREATE TABLE IF NOT EXISTS core_servers (
              id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES core_accounts(id),
              name TEXT NOT NULL, endpoint TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""", """
            CREATE TABLE IF NOT EXISTS core_admin_audit (
              id INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at TEXT NOT NULL,
              actor_id TEXT NOT NULL, event TEXT NOT NULL, entity_type TEXT NOT NULL,
              entity_id TEXT NOT NULL)""", """
            CREATE TABLE IF NOT EXISTS core_dashboard_preference_configs (
              principal TEXT NOT NULL, context_id TEXT NOT NULL, access_id TEXT NOT NULL,
              configured INTEGER NOT NULL DEFAULT 0 CHECK(configured IN (0,1)),
              PRIMARY KEY(principal,context_id,access_id))""", """
            CREATE TABLE IF NOT EXISTS core_dashboard_pins (
              principal TEXT NOT NULL, context_id TEXT NOT NULL, access_id TEXT NOT NULL,
              tool_path TEXT NOT NULL, position INTEGER NOT NULL,
              PRIMARY KEY(principal,context_id,access_id,tool_path))""", """
            CREATE TABLE IF NOT EXISTS core_oauth_state (
              state_hash TEXT PRIMARY KEY, nonce TEXT NOT NULL, binding_hash TEXT NOT NULL,
              issued_at REAL NOT NULL, expires_at REAL NOT NULL)""")
            for statement in statements:
                db.execute(statement)
            account_columns = {row[1] for row in db.execute("PRAGMA table_info(core_accounts)")}
            if "is_test" not in account_columns:
                db.execute("ALTER TABLE core_accounts ADD COLUMN is_test INTEGER NOT NULL DEFAULT 0 CHECK(is_test IN (0,1))")
            user_columns = {row[1] for row in db.execute("PRAGMA table_info(core_users)")}
            if "is_test" not in user_columns:
                db.execute("ALTER TABLE core_users ADD COLUMN is_test INTEGER NOT NULL DEFAULT 0 CHECK(is_test IN (0,1))")
            credential_columns = {row[1] for row in db.execute("PRAGMA table_info(core_client_credentials)")}
            if "must_change_password" not in credential_columns:
                db.execute("ALTER TABLE core_client_credentials ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0 CHECK(must_change_password IN (0,1))")
            db.execute("""CREATE TABLE IF NOT EXISTS core_admin_settings (
                setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL, updated_by TEXT NOT NULL,
                updated_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS core_superadmin_state (
              user_id TEXT PRIMARY KEY REFERENCES core_users(id), origin TEXT NOT NULL
                CHECK(origin IN ('bootstrap','promoted','invited')),
              created_by TEXT NOT NULL, created_at TEXT NOT NULL,
              revoked_by TEXT, revoked_at TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS core_superadmin_invites (
              token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES core_users(id),
              expires_at TEXT NOT NULL, consumed_at TEXT, created_by TEXT NOT NULL,
              created_at TEXT NOT NULL)""")
            # Core 2.0 domain foundation: immutable package versions, account
            # subscriptions, account-scoped services and explicit overrides.
            for statement in ("""
                CREATE TABLE IF NOT EXISTS core_packages (
                  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                  description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL
                    CHECK(status IN ('active','inactive')), created_at TEXT NOT NULL,
                  updated_at TEXT NOT NULL)""", """
                CREATE TABLE IF NOT EXISTS core_package_versions (
                  package_id TEXT NOT NULL REFERENCES core_packages(id),
                  version INTEGER NOT NULL CHECK(version > 0), definition_json TEXT NOT NULL,
                  created_by TEXT NOT NULL, created_at TEXT NOT NULL,
                  PRIMARY KEY(package_id,version))""", """
                CREATE TABLE IF NOT EXISTS core_account_packages (
                  id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES core_accounts(id),
                  package_id TEXT NOT NULL, package_version INTEGER NOT NULL,
                  status TEXT NOT NULL CHECK(status IN ('active','suspended','ended')),
                  starts_at TEXT NOT NULL, ends_at TEXT, created_by TEXT NOT NULL,
                  created_at TEXT NOT NULL,
                  FOREIGN KEY(package_id,package_version)
                    REFERENCES core_package_versions(package_id,version),
                  UNIQUE(account_id,package_id))""", """
                CREATE TABLE IF NOT EXISTS core_account_services (
                  id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES core_accounts(id),
                  name TEXT NOT NULL, service_type TEXT NOT NULL,
                  status TEXT NOT NULL CHECK(status IN ('linked','unprovisioned','active','suspended','ended')),
                  plugin_id TEXT, reference TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL,
                  created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""", """
                CREATE TABLE IF NOT EXISTS core_package_entitlements (
                  package_id TEXT NOT NULL, package_version INTEGER NOT NULL,
                  capability TEXT NOT NULL, resource_type TEXT NOT NULL,
                  created_at TEXT NOT NULL,
                  PRIMARY KEY(package_id,package_version,capability,resource_type),
                  FOREIGN KEY(package_id,package_version)
                    REFERENCES core_package_versions(package_id,version))""", """
                CREATE TABLE IF NOT EXISTS core_account_permission_overrides (
                  account_id TEXT NOT NULL REFERENCES core_accounts(id), capability TEXT NOT NULL,
                  resource_type TEXT NOT NULL, effect TEXT NOT NULL CHECK(effect IN ('allow','deny')),
                  reason TEXT NOT NULL, changed_by TEXT NOT NULL, changed_at TEXT NOT NULL,
                  PRIMARY KEY(account_id,capability,resource_type))""", """
                CREATE TABLE IF NOT EXISTS core_account_classifications (
                  account_id TEXT PRIMARY KEY REFERENCES core_accounts(id) ON DELETE CASCADE,
                  classification TEXT NOT NULL CHECK(classification IN ('client','laboratory')),
                  changed_by TEXT NOT NULL, changed_at TEXT NOT NULL)"""):
                db.execute(statement)
            db.execute("""CREATE TABLE IF NOT EXISTS core_plugin_permission_grants (
              user_id TEXT NOT NULL REFERENCES core_users(id) ON DELETE CASCADE,
              account_id TEXT NOT NULL REFERENCES core_accounts(id) ON DELETE CASCADE,
              capability TEXT NOT NULL, resource_id TEXT NOT NULL DEFAULT '*',
              granted_by TEXT NOT NULL, granted_at TEXT NOT NULL, revoked_at TEXT,
              PRIMARY KEY(user_id,account_id,capability,resource_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS core_user_permission_adjustments (
              user_id TEXT NOT NULL REFERENCES core_users(id) ON DELETE CASCADE,
              account_id TEXT NOT NULL REFERENCES core_accounts(id) ON DELETE CASCADE,
              capability TEXT NOT NULL, effect TEXT NOT NULL CHECK(effect='deny'),
              changed_by TEXT NOT NULL, changed_at TEXT NOT NULL,
              PRIMARY KEY(user_id,account_id,capability),
              FOREIGN KEY(user_id,account_id) REFERENCES core_memberships(user_id,account_id)
                ON DELETE CASCADE)""")
            db.execute("""CREATE TABLE IF NOT EXISTS core_service_catalog (
              id TEXT PRIMARY KEY, service_key TEXT NOT NULL UNIQUE,
              name TEXT NOT NULL, service_type TEXT NOT NULL,
              plugin_id TEXT, status TEXT NOT NULL CHECK(status IN ('active','inactive')),
              description TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL,
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(core_account_services)")}
            if "catalog_service_id" not in columns:
                db.execute("ALTER TABLE core_account_services ADD COLUMN catalog_service_id TEXT REFERENCES core_service_catalog(id)")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS core_account_services_catalog_unique "
                       "ON core_account_services(account_id,catalog_service_id) "
                       "WHERE catalog_service_id IS NOT NULL")
            db.execute("""CREATE TABLE IF NOT EXISTS core_package_service_bindings (
              assignment_id TEXT NOT NULL REFERENCES core_account_packages(id) ON DELETE CASCADE,
              account_id TEXT NOT NULL REFERENCES core_accounts(id) ON DELETE CASCADE,
              package_id TEXT NOT NULL REFERENCES core_packages(id),
              package_version INTEGER NOT NULL, catalog_service_id TEXT NOT NULL
                REFERENCES core_service_catalog(id), account_service_id TEXT NOT NULL
                REFERENCES core_account_services(id), created_association INTEGER NOT NULL
                CHECK(created_association IN (0,1)),
              PRIMARY KEY(assignment_id,package_id,catalog_service_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS core_admin_operations (
              operation_key TEXT PRIMARY KEY, actor_id TEXT NOT NULL,
              request_hash TEXT NOT NULL, result_json TEXT NOT NULL,
              created_at TEXT NOT NULL)""")
            # Per-account access is separate from global identity status, so
            # suspending one membership cannot disable the user elsewhere.
            db.execute("""CREATE TABLE IF NOT EXISTS core_membership_access (
              user_id TEXT NOT NULL, account_id TEXT NOT NULL,
              status TEXT NOT NULL CHECK(status IN ('active','suspended')),
              changed_by TEXT NOT NULL, changed_at TEXT NOT NULL,
              PRIMARY KEY(user_id,account_id),
              FOREIGN KEY(user_id,account_id) REFERENCES core_memberships(user_id,account_id)
                ON DELETE CASCADE)""")
            db.execute("""CREATE TABLE IF NOT EXISTS core_client_sessions (
              session_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES core_users(id) ON DELETE CASCADE,
              session_version INTEGER NOT NULL, auth_method TEXT NOT NULL
                CHECK(auth_method IN ('password','google','unknown')),
              created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, revoked_at TEXT)""")
            db.execute("CREATE INDEX IF NOT EXISTS core_client_sessions_user_live "
                       "ON core_client_sessions(user_id,session_version,revoked_at)")
            user_columns = {row[1] for row in db.execute("PRAGMA table_info(core_users)")}
            if "last_login_at" not in user_columns:
                db.execute("ALTER TABLE core_users ADD COLUMN last_login_at TEXT")
            if "last_login_method" not in user_columns:
                db.execute("ALTER TABLE core_users ADD COLUMN last_login_method TEXT")
            if not version:
                db.execute("INSERT INTO core_admin_schema(version) VALUES(10)")
            elif version[0] < 10:
                db.execute("UPDATE core_admin_schema SET version=10")
            db.commit()
            try:
                self.path.chmod(0o600)
            except OSError:
                pass
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def snapshot(self):
        db = self._connect()
        try:
            result = {key: [dict(row) for row in db.execute(query)] for key, query in {
                "accounts": """SELECT a.*,c.classification AS admin_classification,
                    c.changed_at AS classification_changed_at
                    FROM core_accounts a LEFT JOIN core_account_classifications c
                      ON c.account_id=a.id ORDER BY a.name COLLATE NOCASE""",
                "users": """SELECT u.*,
                    COALESCE((SELECT group_concat(provider, ', ') FROM core_authentication_methods m WHERE m.user_id=u.id),'') AS authentication_methods,
                    EXISTS(SELECT 1 FROM core_client_credentials c WHERE c.user_id=u.id) AS has_client_credentials,
                    EXISTS(SELECT 1 FROM core_user_permission_grants g WHERE g.user_id=u.id AND g.revoked_at IS NULL) AS has_active_grants,
                    (SELECT COUNT(*) FROM core_memberships m WHERE m.user_id=u.id) AS membership_count
                    FROM core_users u WHERE role='client' ORDER BY display_name COLLATE NOCASE""",
                "memberships": "SELECT m.*,COALESCE(ma.status,'active') AS membership_status,u.display_name,u.status AS user_status,a.name AS account_name,(SELECT COUNT(*) FROM core_memberships mm JOIN core_users uu ON uu.id=mm.user_id LEFT JOIN core_membership_access maa ON maa.user_id=mm.user_id AND maa.account_id=mm.account_id WHERE mm.account_id=m.account_id AND mm.role='manager' AND uu.status='active' AND COALESCE(maa.status,'active')='active') AS active_manager_count FROM core_memberships m JOIN core_users u ON u.id=m.user_id JOIN core_accounts a ON a.id=m.account_id LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id ORDER BY a.name,u.display_name",
                "grants": "SELECT g.*,u.display_name,a.name AS account_name FROM core_user_permission_grants g JOIN core_users u ON u.id=g.user_id JOIN core_accounts a ON a.id=g.account_id WHERE g.revoked_at IS NULL ORDER BY a.name,u.display_name,g.capability",
                "servers": "SELECT s.*,a.name AS account_name FROM core_servers s JOIN core_accounts a ON a.id=s.account_id ORDER BY s.name",
                "audit": "SELECT * FROM core_admin_audit ORDER BY id DESC LIMIT 100",
                "superadmins": "SELECT u.id,u.display_name,u.email,u.role,u.status,s.origin,s.created_at,s.revoked_at "
                               "FROM core_users u JOIN core_superadmin_state s ON s.user_id=u.id "
                               "ORDER BY s.created_at",
                "packages": "SELECT p.*, (SELECT MAX(version) FROM core_package_versions v WHERE v.package_id=p.id) AS latest_version FROM core_packages p ORDER BY p.name COLLATE NOCASE",
                "account_packages": "SELECT ap.*,a.name AS account_name,p.name AS package_name FROM core_account_packages ap JOIN core_accounts a ON a.id=ap.account_id JOIN core_packages p ON p.id=ap.package_id ORDER BY a.name,p.name",
                "account_services": "SELECT s.*,a.name AS account_name FROM core_account_services s JOIN core_accounts a ON a.id=s.account_id ORDER BY a.name,s.name",
                "service_catalog": "SELECT * FROM core_service_catalog ORDER BY name COLLATE NOCASE",
                "package_entitlements": "SELECT e.*,p.name AS package_name FROM core_package_entitlements e JOIN core_packages p ON p.id=e.package_id ORDER BY p.name,e.package_version,e.capability",
                "permission_overrides": "SELECT o.*,a.name AS account_name FROM core_account_permission_overrides o JOIN core_accounts a ON a.id=o.account_id ORDER BY a.name,o.capability",
            }.items()}
            account_languages = {
                row["setting_key"][len("account_email_language:"):]: row["setting_value"]
                for row in db.execute("SELECT setting_key,setting_value FROM core_admin_settings "
                                      "WHERE setting_key LIKE 'account_email_language:%'")
                if row["setting_value"] in {"pt", "en"}
            }
            for account in result["accounts"]:
                account["email_language"] = account_languages.get(account["id"], "pt")
            import json
            for package in result["packages"]:
                version_row = db.execute("SELECT definition_json FROM core_package_versions WHERE package_id=? AND version=?",
                                         (package["id"], package["latest_version"])).fetchone()
                try:
                    definition = json.loads(version_row[0]) if version_row else {}
                except (TypeError, ValueError):
                    definition = {}
                package["latest_capabilities"] = definition.get("capabilities", [])
                package["latest_features"] = definition.get("features", [])
                package["latest_service_limits"] = definition.get("service_limits", {})
                package["latest_default_permissions"] = definition.get("default_permissions", [])
                package["latest_default_service_keys"] = definition.get("default_service_keys", [])
                package["latest_contract_terms"] = definition.get("contract_terms", {})
                package["latest_service_catalog_ids"] = definition.get("service_catalog_ids", [])
                package["latest_permission_defaults"] = definition.get(
                    "permission_defaults", {"manager": [], "member": []})
            result["grants"].extend(dict(row) for row in db.execute("""SELECT g.*,u.display_name,a.name AS account_name
                FROM core_plugin_permission_grants g JOIN core_users u ON u.id=g.user_id
                JOIN core_accounts a ON a.id=g.account_id WHERE g.revoked_at IS NULL
                ORDER BY a.name,u.display_name,g.capability"""))
            deliveries = [dict(row) for row in db.execute("""SELECT d.user_id,d.status,d.error_code,
                d.created_at,d.sent_at,t.expires_at,t.consumed_at
                FROM core_activation_deliveries d JOIN core_activation_tokens t
                  ON t.token_hash=d.token_hash
                JOIN (SELECT user_id,MAX(id) AS id FROM core_activation_deliveries GROUP BY user_id) latest
                  ON latest.id=d.id ORDER BY d.id""")]
            now = datetime.now(timezone.utc)
            for row in deliveries:
                try:
                    row["can_revoke"] = (row["status"] != "sending"
                                          and row["consumed_at"] is None
                                          and datetime.fromisoformat(row["expires_at"]) > now)
                except (TypeError, ValueError):
                    row["can_revoke"] = False
            result["activation_delivery_by_user"] = {row["user_id"]: row for row in deliveries}
            return result
        finally:
            db.close()

    @staticmethod
    def _account_email_language_key(account_id):
        return "account_email_language:" + _text(account_id, 64)

    def account_email_language(self, account_id):
        account_id = _text(account_id, 64)
        db = self._connect()
        try:
            if not db.execute("SELECT 1 FROM core_accounts WHERE id=? AND status='active'",
                              (account_id,)).fetchone():
                return "pt"
            row = db.execute("SELECT setting_value FROM core_admin_settings WHERE setting_key=?",
                             (self._account_email_language_key(account_id),)).fetchone()
            return row[0] if row and row[0] in {"pt", "en"} else "pt"
        finally:
            db.close()

    def account_email_language_for_user(self, user_id):
        user_id = _text(user_id, 64)
        db = self._connect()
        try:
            account_ids = [row[0] for row in db.execute(
                "SELECT a.id FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id "
                "WHERE m.user_id=? AND a.status='active' ORDER BY a.id", (user_id,))]
            languages = set()
            for account_id in account_ids:
                row = db.execute("SELECT setting_value FROM core_admin_settings WHERE setting_key=?",
                                 (self._account_email_language_key(account_id),)).fetchone()
                languages.add(row[0] if row and row[0] in {"pt", "en"} else "pt")
            return next(iter(languages)) if len(languages) == 1 else None
        finally:
            db.close()

    def account_access_contacts(self, account_id):
        """Read access state only for contacts of the requested account."""
        account_id = _text(account_id, 64)
        db = self._connect()
        try:
            rows = db.execute("""SELECT u.id,u.display_name,u.email,u.role AS user_role,
                u.status AS user_status,m.role AS membership_role,
                COALESCE(ma.status,'active') AS membership_status,
                u.last_login_at,u.last_login_method,
                EXISTS(SELECT 1 FROM core_authentication_methods verified_am
                       WHERE verified_am.user_id=u.id
                         AND verified_am.provider IN ('local_password','google')) AS email_verified,
                (SELECT COUNT(*) FROM core_client_sessions cs
                   JOIN core_client_credentials cc ON cc.user_id=cs.user_id
                  WHERE cs.user_id=u.id AND cs.session_version=cc.session_version
                    AND cs.revoked_at IS NULL) AS active_session_count,
                COALESCE((SELECT group_concat(provider, ',') FROM core_authentication_methods am
                          WHERE am.user_id=u.id),'') AS authentication_methods,
                EXISTS(SELECT 1 FROM core_authentication_methods am
                       WHERE am.user_id=u.id AND am.provider='local_password') AS has_local_password,
                EXISTS(SELECT 1 FROM core_authentication_methods am
                       WHERE am.user_id=u.id AND am.provider IN ('local_password','webauthn')) AS has_alternative_auth,
                EXISTS(SELECT 1 FROM core_client_credentials c WHERE c.user_id=u.id) AS has_credentials,
                d.status AS invitation_status,d.error_code AS invitation_error,
                t.expires_at AS invitation_expires_at,t.consumed_at AS invitation_consumed_at
                FROM core_memberships m JOIN core_users u ON u.id=m.user_id
                JOIN core_accounts a ON a.id=m.account_id
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                LEFT JOIN (SELECT d1.* FROM core_activation_deliveries d1
                    JOIN (SELECT user_id,MAX(id) AS id FROM core_activation_deliveries GROUP BY user_id) latest
                    ON latest.id=d1.id) d ON d.user_id=u.id
                LEFT JOIN core_activation_tokens t ON t.token_hash=d.token_hash
                WHERE m.account_id=? AND a.status='active' AND u.role='client'
                ORDER BY u.display_name COLLATE NOCASE,u.id""", (account_id,)).fetchall()
            contacts = [dict(row) for row in rows]
            now = datetime.now(timezone.utc)
            for contact in contacts:
                if contact["user_status"] != "pending" and contact["invitation_consumed_at"] is not None:
                    contact["invitation_state"] = "accepted"
                    contact["invitation_valid"] = False
                elif contact["invitation_consumed_at"] is not None:
                    contact["invitation_state"] = (
                        "revoked" if contact["invitation_error"] == "activation_revoked"
                        else "invalidated")
                    contact["invitation_valid"] = False
                elif contact["user_status"] != "pending":
                    contact["invitation_state"] = "accepted" if contact["invitation_consumed_at"] else "not_required"
                    contact["invitation_valid"] = False
                elif contact["invitation_status"] == "sending":
                    contact["invitation_state"] = "sending"
                    contact["invitation_valid"] = False
                elif contact["invitation_status"] == "uncertain":
                    contact["invitation_state"] = "uncertain"
                    contact["invitation_valid"] = False
                elif contact["invitation_status"] == "failed":
                    contact["invitation_state"] = "failed"
                    contact["invitation_valid"] = False
                else:
                    try:
                        expires = datetime.fromisoformat(contact["invitation_expires_at"])
                        if expires.tzinfo is None:
                            expires = expires.replace(tzinfo=timezone.utc)
                        valid = (contact["invitation_status"] == "sent" and expires > now)
                    except (TypeError, ValueError):
                        valid = False
                    contact["invitation_state"] = "valid" if valid else (
                        "expired" if contact["invitation_expires_at"] else "not_sent")
                    contact["invitation_valid"] = valid
            return contacts
        finally:
            db.close()

    def permission_details_for_user(self, account_id, user_id, capabilities):
        """Describe explicit grants, package availability, overrides and live result."""
        account_id, user_id = _text(account_id, 64), _text(user_id, 64)
        if not isinstance(capabilities, (tuple, list, set, frozenset)):
            raise ValueError("capability_invalid")
        caps = sorted({self._capability(value) for value in capabilities})
        db = self._connect()
        try:
            member = db.execute("""SELECT 1 FROM core_memberships m
                JOIN core_users u ON u.id=m.user_id JOIN core_accounts a ON a.id=m.account_id
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE m.user_id=? AND m.account_id=? AND u.role='client'
                  AND u.status IN ('active','pending')
                  AND a.status='active' AND COALESCE(ma.status,'active')='active'""",
                (user_id, account_id)).fetchone()
            if member is None:
                raise ValueError("membership_required")
            member_role = db.execute("SELECT role FROM core_memberships WHERE user_id=? AND account_id=?",
                                     (user_id, account_id)).fetchone()["role"]
            explicit_rows = db.execute("""SELECT capability,resource_id FROM (
                  SELECT capability,resource_id FROM core_user_permission_grants
                   WHERE user_id=? AND account_id=? AND revoked_at IS NULL
                  UNION ALL
                  SELECT capability,resource_id FROM core_plugin_permission_grants
                   WHERE user_id=? AND account_id=? AND revoked_at IS NULL)""",
                (user_id, account_id, user_id, account_id)).fetchall()
            explicit = {(row["capability"], row["resource_id"]) for row in explicit_rows}
            override_rows = db.execute("SELECT capability,resource_type,effect FROM core_account_permission_overrides WHERE account_id=?",
                                        (account_id,)).fetchall()
            overrides = {(row["capability"], row["resource_type"]): row["effect"]
                         for row in override_rows}
            assignment_count = db.execute("SELECT COUNT(*) FROM core_account_packages WHERE account_id=?",
                                          (account_id,)).fetchone()[0]
            available = set()
            if assignment_count:
                now = _now()
                available = {(row["capability"], row["resource_type"])
                             for row in db.execute("""SELECT e.capability,e.resource_type
                    FROM core_account_packages ap JOIN core_packages p ON p.id=ap.package_id
                    JOIN core_package_entitlements e ON e.package_id=ap.package_id
                      AND e.package_version=ap.package_version
                    WHERE ap.account_id=? AND ap.status='active' AND p.status='active'
                      AND ap.starts_at<=? AND (ap.ends_at IS NULL OR ap.ends_at>?)""",
                    (account_id, now, now))}
            overrides_for_account = overrides
            user_adjustments = {row["capability"]: row["effect"] for row in db.execute(
                "SELECT capability,effect FROM core_user_permission_adjustments "
                "WHERE user_id=? AND account_id=?", (user_id, account_id))}
            inherited = set()
            for definition_row in db.execute("""SELECT v.definition_json FROM core_account_packages ap
                JOIN core_packages p ON p.id=ap.package_id AND p.status='active'
                JOIN core_package_versions v ON v.package_id=ap.package_id AND v.version=ap.package_version
                WHERE ap.account_id=? AND ap.status='active' AND ap.starts_at<=?
                  AND (ap.ends_at IS NULL OR ap.ends_at>?)""", (account_id, _now(), _now())):
                try:
                    definition = __import__("json").loads(definition_row["definition_json"])
                    defaults = definition.get("permission_defaults", {"manager": [], "member": []})
                except (TypeError, ValueError):
                    defaults = {}
                if isinstance(defaults, dict):
                    inherited.update(defaults.get(member_role, ()))
        finally:
            db.close()
        result = []
        for capability in caps:
            explicit_scopes = sorted(scope for cap, scope in explicit if cap == capability)
            package_available = (not assignment_count or
                (capability, "*") in available or
                (capability, capability.split(":", 1)[0]) in available)
            override = overrides_for_account.get((capability, "*"))
            if override is None:
                override = overrides_for_account.get((capability, capability.split(":", 1)[0]))
            result.append({
                "capability": capability,
                "explicit_scopes": explicit_scopes,
                "scope_results": [
                    {"resource_id": scope,
                     "effective": self.has_permission(user_id, account_id, capability,
                                                      None if scope == "*" else scope)}
                    for scope in explicit_scopes
                ],
                "package_available": bool(package_available),
                "override": override,
                "inherited": capability in inherited,
                "user_adjustment": user_adjustments.get(
                    capability, "allow" if any(cap == capability for cap, _scope in explicit) else "inherit"),
                "effective": self.has_permission(user_id, account_id, capability),
            })
        return result

    def register_client_session(self, user_id, session_id, session_version, auth_method):
        user_id = _text(user_id, 64)
        if (not isinstance(session_id, str) or not 32 <= len(session_id) <= 160
                or type(session_version) is not int
                or auth_method not in {"password", "google", "unknown"}):
            raise ValueError("client_session_invalid")
        now = _now()
        digest = hashlib.sha256(session_id.encode("ascii", "strict")).hexdigest()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("""SELECT c.session_version FROM core_client_credentials c
                JOIN core_users u ON u.id=c.user_id WHERE c.user_id=? AND c.session_version=?
                  AND u.role='client' AND u.status='active'""",
                (user_id, session_version)).fetchone()
            if current is None:
                raise ValueError("client_session_stale")
            db.execute("INSERT INTO core_client_sessions(session_hash,user_id,session_version,auth_method,created_at,last_seen_at) VALUES(?,?,?,?,?,?)",
                       (digest, user_id, session_version, auth_method, now, now))
            if auth_method in {"password", "google"}:
                db.execute("UPDATE core_users SET last_login_at=?,last_login_method=? WHERE id=?",
                           (now, auth_method, user_id))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def adopt_legacy_client_session(self, user_id, session_version, session_id):
        """Bind a pre-ledger signed session once, without extending its epoch."""
        self.register_client_session(user_id, session_id, session_version, "unknown")

    def revoke_client_session_on_logout(self, user_id, session_id):
        if not isinstance(user_id, str) or not isinstance(session_id, str):
            return False
        digest = hashlib.sha256(session_id.encode("ascii", "ignore")).hexdigest()
        now, db = _now(), self._connect()
        try:
            changed = db.execute("UPDATE core_client_sessions SET revoked_at=? WHERE session_hash=? AND user_id=? AND revoked_at IS NULL",
                                 (now, digest, user_id)).rowcount
            if changed:
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'auth.client_logout','session',?)",
                           (now, user_id, user_id))
            return changed == 1
        finally:
            db.close()

    def list_client_sessions(self, account_id, user_id):
        account_id, user_id = _text(account_id, 64), _text(user_id, 64)
        db = self._connect()
        try:
            if not db.execute("""SELECT 1 FROM core_memberships m
                JOIN core_accounts a ON a.id=m.account_id
                WHERE m.user_id=? AND m.account_id=? AND a.status='active'""",
                (user_id, account_id)).fetchone():
                raise ValueError("membership_required")
            return [dict(row) for row in db.execute("""SELECT cs.session_hash,cs.auth_method,
                cs.created_at,cs.last_seen_at,cs.revoked_at
                FROM core_client_sessions cs JOIN core_client_credentials c ON c.user_id=cs.user_id
                WHERE cs.user_id=? AND cs.session_version=c.session_version AND cs.revoked_at IS NULL
                ORDER BY cs.last_seen_at DESC LIMIT 50""", (user_id,))]
        finally:
            db.close()

    def revoke_client_session(self, actor, account_id, user_id, session_hash):
        actor, account_id, user_id = _text(actor, 200), _text(account_id, 64), _text(user_id, 64)
        if not isinstance(session_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", session_hash):
            raise ValueError("client_session_not_available")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            member = db.execute("SELECT 1 FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id WHERE m.user_id=? AND m.account_id=? AND a.status='active'",
                                (user_id, account_id)).fetchone()
            if member is None:
                raise ValueError("membership_required")
            changed = db.execute("""UPDATE core_client_sessions SET revoked_at=?
                WHERE session_hash=? AND user_id=? AND revoked_at IS NULL
                  AND session_version=(SELECT session_version FROM core_client_credentials WHERE user_id=?)""",
                (now, session_hash, user_id, user_id)).rowcount
            if changed != 1:
                raise ValueError("client_session_not_available")
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'auth.client_session_revoked','session',?)",
                       (now, actor, user_id))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def set_membership_status(self, actor, account_id, user_id, status):
        actor, account_id, user_id = (_text(actor, 200), _text(account_id, 64), _text(user_id, 64))
        if status not in {"active", "suspended"}:
            raise ValueError("membership_status_invalid")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            member = db.execute("""SELECT m.role,u.status AS user_status,COALESCE(ma.status,'active') AS access_status
                FROM core_memberships m JOIN core_users u ON u.id=m.user_id
                JOIN core_accounts a ON a.id=m.account_id
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE m.user_id=? AND m.account_id=? AND a.status='active' AND u.role='client'""",
                (user_id, account_id)).fetchone()
            if member is None:
                raise ValueError("membership_required")
            if status == "suspended" and member["role"] == "manager" and member["user_status"] == "active":
                other = db.execute("""SELECT COUNT(*) FROM core_memberships m
                    JOIN core_users u ON u.id=m.user_id
                    LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                    WHERE m.account_id=? AND m.role='manager' AND u.status='active'
                      AND m.user_id!=? AND COALESCE(ma.status,'active')='active'""",
                    (account_id, user_id)).fetchone()[0]
                if other < 1:
                    raise ValueError("last_account_manager")
            db.execute("""INSERT INTO core_membership_access(user_id,account_id,status,changed_by,changed_at)
                VALUES(?,?,?,?,?) ON CONFLICT(user_id,account_id) DO UPDATE SET
                status=excluded.status,changed_by=excluded.changed_by,changed_at=excluded.changed_at""",
                (user_id, account_id, status, actor, now))
            event = "membership.suspended" if status == "suspended" else "membership.reactivated"
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,?,?,?)",
                       (now, actor, event, "membership", user_id + ":" + account_id))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def account_manager_permissions(self, user_id, account_id):
        """Return only effective, currently granted permissions of an account manager."""
        user_id, account_id = _text(user_id, 64), _text(account_id, 64)
        db = self._connect()
        try:
            manager = db.execute("""SELECT 1 FROM core_memberships m
                JOIN core_users u ON u.id=m.user_id JOIN core_accounts a ON a.id=m.account_id
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE m.user_id=? AND m.account_id=? AND m.role='manager'
                AND u.role='client' AND u.status='active' AND a.status='active'
                AND COALESCE(ma.status,'active')='active'""",
                (user_id, account_id)).fetchone()
            if manager is None:
                return None
            rows = db.execute("""SELECT capability FROM core_plugin_permission_grants
                WHERE user_id=? AND account_id=? AND revoked_at IS NULL
                UNION SELECT capability FROM core_user_permission_grants
                WHERE user_id=? AND account_id=? AND revoked_at IS NULL""",
                (user_id, account_id, user_id, account_id)).fetchall()
        finally:
            db.close()
        # Reuse the same package ceiling and deny overrides as normal requests.
        return tuple(sorted(row["capability"] for row in rows
                            if self.has_permission(user_id, account_id, row["capability"])))

    def account_membership_role(self, user_id, account_id):
        """Return a role only for an active identity and membership in an active account."""
        user_id, account_id = _text(user_id, 64), _text(account_id, 64)
        db = self._connect()
        try:
            row = db.execute("""SELECT m.role FROM core_memberships m
                JOIN core_users u ON u.id=m.user_id JOIN core_accounts a ON a.id=m.account_id
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE m.user_id=? AND m.account_id=? AND u.role='client'
                AND u.status='active' AND a.status='active'
                AND COALESCE(ma.status,'active')='active'""", (user_id, account_id)).fetchone()
            return row["role"] if row else None
        finally:
            db.close()

    def unlink_google_identity(self, actor, account_id, user_id):
        """Revoke one client's Google method without deleting its global identity.

        A local password is required as a recovery path. The client session epoch
        is advanced atomically so all sessions and Gateway bindings become stale.
        """
        actor, account_id, user_id = (_text(actor, 200), _text(account_id, 64),
                                      _text(user_id, 64))
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            user = db.execute("""SELECT u.role,u.status,COALESCE(ma.status,'active') AS membership_status,
                EXISTS(SELECT 1 FROM core_authentication_methods am
                       WHERE am.user_id=u.id AND am.provider IN ('local_password','webauthn')) AS has_alternative
                FROM core_users u JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE u.id=? AND m.account_id=? AND a.status='active'""",
                (user_id, account_id)).fetchone()
            if (user is None or user["role"] != "client" or user["status"] != "active"
                    or user["membership_status"] != "active"):
                raise ValueError("membership_required")
            if not user["has_alternative"]:
                raise ValueError("auth_recovery_method_required")
            linked = db.execute("DELETE FROM core_authentication_methods WHERE user_id=? AND provider='google'",
                                (user_id,)).rowcount
            if linked != 1:
                raise ValueError("google_identity_not_linked")
            db.execute("UPDATE core_client_credentials SET session_version=session_version+1,updated_at=? WHERE user_id=?",
                       (now, user_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?, 'auth.google_unlinked','user',?)", (now, actor, user_id))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def link_google_identity_for_account(self, actor, account_id, user_id,
                                         google_subject, verified_email):
        """Link a verified Google identity to an active client in one account.

        The caller must have performed Superadmin reauthentication and OAuth
        state validation. This method independently checks the actor, target
        membership, email binding and subject uniqueness before auditing.
        """
        actor, account_id, user_id = (_text(actor, 200), _text(account_id, 64),
                                      _text(user_id, 64))
        verified_email = _email(verified_email)
        if (not isinstance(google_subject, str) or not 1 <= len(google_subject) <= 255
                or any(ord(ch) < 33 for ch in google_subject)):
            raise ValueError("google_subject_invalid")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            admin = db.execute("SELECT 1 FROM standalone_admins WHERE admin_id=? "
                               "AND active=1 AND role='superadmin'", (actor,)).fetchone()
            if admin is None:
                raise ValueError("superadmin_required")
            target = db.execute("""SELECT u.email,u.role,u.status,
                COALESCE(ma.status,'active') AS membership_status FROM core_users u
                JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE u.id=? AND m.account_id=? AND a.status='active'""",
                (user_id, account_id)).fetchone()
            if (target is None or target["role"] != "client" or target["status"] != "active"
                    or target["membership_status"] != "active"):
                raise ValueError("membership_required")
            if _email(target["email"] or "", required=False) != verified_email:
                raise ValueError("google_email_must_match_authenticated_user")
            subject_owner = db.execute("SELECT user_id FROM core_authentication_methods "
                                       "WHERE provider='google' AND provider_subject=?",
                                       (google_subject,)).fetchone()
            if subject_owner is not None:
                if subject_owner["user_id"] == user_id:
                    db.commit()
                    return True
                raise ValueError("google_identity_already_linked")
            if db.execute("SELECT 1 FROM core_authentication_methods WHERE provider='google' "
                          "AND user_id=?", (user_id,)).fetchone():
                raise ValueError("google_identity_already_linked")
            db.execute("INSERT INTO core_authentication_methods"
                       "(id,user_id,provider,provider_subject,created_at) "
                       "VALUES(?,?,'google',?,?)",
                       ("google_" + uuid4().hex, user_id, google_subject, now))
            db.execute("INSERT INTO core_admin_audit"
                       "(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?, 'auth.google_linked','user',?)",
                       (now, actor, user_id))
            db.commit()
            return True
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise ValueError("google_identity_already_linked") from exc
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def authentication_history(self, user_id, account_id=None):
        """Return allowlisted identity and selected-account access events only."""
        user_id = _text(user_id, 64)
        account_id = _text(account_id, 64) if account_id else None
        identity_events = (
            "auth.google_linked", "auth.google_unlinked",
            "auth.google_verified_email_linked", "auth.client_sessions_revoked",
            "auth.password_change_required", "user.activation_email_started",
            "user.activation_email_sent", "user.activation_email_failed",
            "user.activation_email_uncertain", "user.activation_email_revoked",
            "user.activation_issued", "user.activated", "user.activated_by_admin",
            "user.disabled", "user.recovered_pending",
        )
        db = self._connect()
        try:
            if account_id is None:
                placeholders = ",".join("?" for _ in identity_events)
                query = f"""SELECT occurred_at,event FROM core_admin_audit
                    WHERE entity_type='user' AND entity_id=? AND event IN ({placeholders})
                    ORDER BY id DESC LIMIT 50"""
                params = (user_id, *identity_events)
            else:
                account_events = ("membership.created", "membership.revoked",
                    "membership.suspended", "membership.reactivated",
                    "membership.role_updated", "permission.granted", "permission.revoked",
                    "permission.adjustment_denied", "permission.adjustment_allowed",
                    "permission.adjustment_reset",
                    "auth.password_change_required")
                identity_marks = ",".join("?" for _ in identity_events)
                account_marks = ",".join("?" for _ in account_events)
                member_ref = user_id + ":" + account_id
                query = f"""SELECT occurred_at,event FROM core_admin_audit
                    WHERE (entity_type='user' AND entity_id=? AND event IN ({identity_marks}))
                       OR (entity_type='membership' AND entity_id=? AND event IN ({account_marks}))
                       OR (entity_type='permission' AND entity_id LIKE ? AND event IN
                           ('permission.granted','permission.revoked'))
                       OR (entity_type='user_permission' AND substr(entity_id,1,?)=? AND event IN
                           ('permission.adjustment_denied','permission.adjustment_allowed',
                            'permission.adjustment_reset'))
                    ORDER BY id DESC LIMIT 50"""
                params = (user_id, *identity_events, member_ref, *account_events,
                          member_ref + ":%", len(member_ref) + 1,
                          member_ref + ":")
            return [dict(row) for row in db.execute(query, params)]
        finally:
            db.close()

    def authentication_providers(self, user_id):
        user_id = _text(user_id, 64)
        db = self._connect()
        try:
            return tuple(row[0] for row in db.execute(
                "SELECT provider FROM core_authentication_methods WHERE user_id=? ORDER BY provider",
                (user_id,)))
        finally:
            db.close()

    def revoke_client_sessions(self, actor, account_id, user_id):
        """Invalidate all client sessions, scoped to an active account membership."""
        actor, account_id, user_id = (_text(actor, 200), _text(account_id, 64),
                                      _text(user_id, 64))
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT u.role,u.status,c.session_version
                FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                JOIN core_users u ON u.id=m.user_id
                JOIN core_client_credentials c ON c.user_id=u.id
                WHERE m.account_id=? AND m.user_id=? AND a.status='active'
                AND u.role='client' AND u.status='active'""", (account_id, user_id)).fetchone()
            if row is None:
                raise ValueError("membership_required")
            changed = db.execute("UPDATE core_client_credentials SET session_version=session_version+1,updated_at=? WHERE user_id=? AND session_version=?",
                                 (now, user_id, row["session_version"])).rowcount
            if changed != 1:
                raise ValueError("conflict_or_reference_invalid")
            db.execute("UPDATE core_client_sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                       (now, user_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'auth.client_sessions_revoked','user',?)",
                       (now, actor, user_id))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def set_superadmin_email(self, user_id, email, *, event="superadmin.login_email_changed",
                             expected_login=None):
        """Change the login address without changing the permanent principal ID."""
        email = _email(email)
        now = _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT local_admin_id,role FROM core_users WHERE id=?",
                             (user_id,)).fetchone()
            if row is None or row["role"] != "superadmin" or row["local_admin_id"] != user_id:
                raise ValueError("superadmin_not_found")
            current = db.execute("SELECT username FROM standalone_admins WHERE admin_id=?",
                                 (user_id,)).fetchone()
            if current is None or (expected_login is not None and current["username"] != expected_login):
                raise ValueError("superadmin_login_does_not_match")
            db.execute("UPDATE core_users SET username=?,email=?,updated_at=? WHERE id=?",
                       (email, email, now, user_id))
            changed = db.execute("UPDATE standalone_admins SET username=?,session_version=session_version+1,updated_at=? WHERE admin_id=?",
                                 (email, now, user_id)).rowcount
            if changed != 1:
                raise ValueError("superadmin_not_found")
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?,?,?,?)", (now,user_id,event,"user",user_id))
            db.commit()
            return email
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def promote_superadmin(self, actor, user_id):
        from .local_auth import _now_iso
        now = _now_iso()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            user = db.execute("SELECT * FROM core_users WHERE id=?", (user_id,)).fetchone()
            credential = db.execute("SELECT password_hash FROM core_client_credentials WHERE user_id=?",
                                    (user_id,)).fetchone()
            if (user is None or user["role"] != "client" or user["status"] != "active"
                    or not user["email"] or credential is None):
                raise ValueError("promotable_user_required")
            db.execute("INSERT INTO standalone_admins(admin_id,username,password_hash,role,active,"
                       "session_version,created_at,updated_at) VALUES(?,?,?,'superadmin',1,1,?,?)",
                       (user_id,user["email"],credential["password_hash"],now,now))
            db.execute("UPDATE core_users SET role='superadmin',local_admin_id=?,updated_at=? WHERE id=?",
                       (user_id,now,user_id))
            db.execute("UPDATE core_client_credentials SET session_version=session_version+1,updated_at=? WHERE user_id=?",
                       (now,user_id))
            db.execute("INSERT INTO core_superadmin_state(user_id,origin,created_by,created_at) "
                       "VALUES(?,'promoted',?,?) ON CONFLICT(user_id) DO UPDATE SET "
                       "origin='promoted',created_by=excluded.created_by,created_at=excluded.created_at,"
                       "revoked_by=NULL,revoked_at=NULL", (user_id,actor,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?, 'superadmin.promoted','user',?)", (now,actor,user_id))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def issue_superadmin_invite(self, actor, email, display_name):
        email, display_name = _email(email), _text(display_name)
        raw = secrets.token_urlsafe(32)
        digest = hashlib.sha256(raw.encode("ascii")).hexdigest()
        now_dt = datetime.now(timezone.utc)
        now, expires = now_dt.isoformat(timespec="seconds"), (now_dt + timedelta(hours=48)).isoformat(timespec="seconds")
        user_id = "usr_" + uuid4().hex
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO core_users(id,username,display_name,email,role,local_admin_id,status,created_at,updated_at) "
                       "VALUES(?,NULL,?,?,'superadmin',NULL,'pending',?,?)",
                       (user_id,display_name,email,now,now))
            db.execute("INSERT INTO core_superadmin_state(user_id,origin,created_by,created_at) "
                       "VALUES(?,'invited',?,?)", (user_id,actor,now))
            db.execute("INSERT INTO core_superadmin_invites(token_hash,user_id,expires_at,consumed_at,created_by,created_at) "
                       "VALUES(?,?,?,NULL,?,?)", (digest,user_id,expires,actor,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?, 'superadmin.invited','user',?)", (now,actor,user_id))
            db.commit()
            return user_id, raw
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def activate_superadmin_invite(self, token, password):
        from .local_auth import _hash_password
        if not isinstance(token,str) or len(token)>256:
            return False
        try:
            digest=hashlib.sha256(token.encode("ascii")).hexdigest()
        except UnicodeError:
            return False
        # Reject random invalid tokens before the intentionally expensive
        # password hash, while rechecking atomically before consumption below.
        probe=self._connect()
        try:
            candidate=probe.execute("SELECT 1 FROM core_superadmin_invites i JOIN core_users u ON u.id=i.user_id "
                "WHERE i.token_hash=? AND i.consumed_at IS NULL AND i.expires_at>? "
                "AND u.role='superadmin' AND u.status='pending'",(digest,_now())).fetchone()
        finally:
            probe.close()
        if candidate is None:
            return False
        try:
            password_hash=_hash_password(password)
        except ValueError:
            return False
        now=_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT i.user_id,u.email FROM core_superadmin_invites i JOIN core_users u ON u.id=i.user_id "
                           "WHERE i.token_hash=? AND i.consumed_at IS NULL AND i.expires_at>? "
                           "AND u.role='superadmin' AND u.status='pending'",(digest,now)).fetchone()
            if row is None:
                db.rollback(); return False
            if db.execute("UPDATE core_superadmin_invites SET consumed_at=? WHERE token_hash=? AND consumed_at IS NULL",
                          (now,digest)).rowcount != 1:
                db.rollback(); return False
            user_id,email=row["user_id"],row["email"]
            db.execute("INSERT INTO standalone_admins(admin_id,username,password_hash,role,active,session_version,created_at,updated_at) "
                       "VALUES(?,?,?,'superadmin',1,1,?,?)",(user_id,email,password_hash,now,now))
            db.execute("UPDATE core_users SET local_admin_id=?,status='active',updated_at=? WHERE id=?",
                       (user_id,now,user_id))
            db.execute("INSERT INTO core_authentication_methods(id,user_id,provider,provider_subject,created_at) "
                       "VALUES(?,?,'local_password',?,?)",("auth_"+user_id,user_id,user_id,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?,'superadmin.activated','user',?)",(now,user_id,user_id))
            db.commit(); return True
        except sqlite3.IntegrityError:
            db.rollback(); return False
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def revoke_superadmin_invite(self, actor, user_id):
        now=_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            invite=db.execute("SELECT 1 FROM core_users u JOIN core_superadmin_state s ON s.user_id=u.id "
                "JOIN core_superadmin_invites i ON i.user_id=u.id WHERE u.id=? AND u.role='superadmin' "
                "AND u.status='pending' AND s.origin='invited' AND s.revoked_at IS NULL "
                "AND i.consumed_at IS NULL AND i.expires_at>? LIMIT 1",(user_id,now)).fetchone()
            if invite is None:
                raise ValueError("superadmin_invite_not_active")
            db.execute("UPDATE core_superadmin_invites SET consumed_at=? WHERE user_id=? AND consumed_at IS NULL",
                       (now,user_id))
            db.execute("UPDATE core_users SET status='disabled',updated_at=? WHERE id=?",(now,user_id))
            db.execute("UPDATE core_superadmin_state SET revoked_by=?,revoked_at=? WHERE user_id=?",
                       (actor,now,user_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?, 'superadmin.invite_revoked','user',?)",(now,actor,user_id))
            db.commit()
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def revoke_superadmin(self, actor, user_id):
        now=_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if actor == user_id:
                raise ValueError("self_revocation_forbidden")
            active=db.execute("SELECT COUNT(*) FROM standalone_admins WHERE active=1 AND role='superadmin'").fetchone()[0]
            user=db.execute("SELECT role,status FROM core_users WHERE id=?",(user_id,)).fetchone()
            origin=db.execute("SELECT origin FROM core_superadmin_state WHERE user_id=? AND revoked_at IS NULL",(user_id,)).fetchone()
            admin=db.execute("SELECT password_hash FROM standalone_admins WHERE admin_id=? AND active=1",(user_id,)).fetchone()
            if user is None or user["role"]!="superadmin" or origin is None or admin is None:
                raise ValueError("superadmin_not_active")
            if active <= 1:
                raise ValueError("last_superadmin_required")
            if origin["origin"] == "promoted":
                db.execute("INSERT INTO core_client_credentials(user_id,password_hash,session_version,updated_at) "
                           "VALUES(?,?,2,?) ON CONFLICT(user_id) DO UPDATE SET password_hash=excluded.password_hash,session_version=core_client_credentials.session_version+1,updated_at=excluded.updated_at",
                           (user_id,admin["password_hash"],now))
                db.execute("UPDATE core_users SET role='client',local_admin_id=NULL,status='active',updated_at=? WHERE id=?",
                           (now,user_id))
                db.execute("DELETE FROM standalone_admins WHERE admin_id=?",(user_id,))
            else:
                db.execute("UPDATE standalone_admins SET active=0,session_version=session_version+1,updated_at=? WHERE admin_id=?",
                           (now,user_id))
                db.execute("UPDATE core_users SET status='disabled',updated_at=? WHERE id=?",(now,user_id))
            db.execute("UPDATE core_superadmin_state SET revoked_by=?,revoked_at=? WHERE user_id=?",
                       (actor,now,user_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?, 'superadmin.revoked','user',?)",(now,actor,user_id))
            db.commit()
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def link_google_identity(self, user_id, google_subject, email):
        """Link a verified Google sub only after authenticated, CSRF-protected initiation."""
        email = _email(email)
        if (not isinstance(google_subject,str) or not 1 <= len(google_subject) <= 255
                or any(ord(ch) < 33 for ch in google_subject)):
            raise ValueError("google_subject_invalid")
        now=_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            user=db.execute("SELECT email,role,status FROM core_users WHERE id=?",(user_id,)).fetchone()
            if (user is None or user["status"]!="active" or user["role"] not in {"superadmin","client"}
                    or _email(user["email"] or "",required=False) != email):
                raise ValueError("google_email_must_match_authenticated_user")
            existing=db.execute("SELECT user_id FROM core_authentication_methods WHERE provider='google' AND provider_subject=?",
                                (google_subject,)).fetchone()
            if existing and existing["user_id"] != user_id:
                raise ValueError("google_identity_already_linked")
            if existing is None:
                db.execute("INSERT INTO core_authentication_methods(id,user_id,provider,provider_subject,created_at) "
                           "VALUES(?,?,'google',?,?)",("google_"+uuid4().hex,user_id,google_subject,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?,'auth.google_linked','user',?)",(now,user_id,user_id))
            db.commit(); return True
        except (sqlite3.IntegrityError,ValueError):
            db.rollback(); raise
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def resolve_or_link_verified_google(self, google_subject, email):
        """Resolve a verified subject or atomically link a unique active email."""
        if (not isinstance(google_subject, str) or not 1 <= len(google_subject) <= 255
                or any(ord(ch) < 33 for ch in google_subject)):
            return None
        now = _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT u.id,u.role,u.status FROM core_authentication_methods m JOIN core_users u ON u.id=m.user_id WHERE m.provider='google' AND m.provider_subject=?", (google_subject,)).fetchone()
            if existing:
                try:
                    current_email = _email(email)
                except ValueError:
                    db.rollback()
                    return None
                matches = db.execute("SELECT id FROM core_users WHERE email=? COLLATE NOCASE", (current_email,)).fetchall()
                if len(matches) > 1 or (matches and matches[0]['id'] != existing['id']):
                    db.rollback()
                    return None
                db.commit()
                return {"user_id": existing['id'], "role": existing['role']} if existing['status'] == 'active' and existing['role'] in {'superadmin', 'client'} else None
            try:
                email = _email(email)
            except ValueError:
                db.rollback()
                return None
            users = db.execute("SELECT id,role,status FROM core_users WHERE email=? COLLATE NOCASE", (email,)).fetchall()
            if len(users) != 1 or users[0]['status'] != 'active' or users[0]['role'] not in {'superadmin', 'client'}:
                db.rollback()
                return None
            user = users[0]
            user_id = user['id']
            if db.execute("SELECT 1 FROM core_authentication_methods WHERE provider='google' AND user_id=?", (user_id,)).fetchone():
                db.rollback()
                return None
            if user['role'] == 'superadmin' and not db.execute("SELECT 1 FROM standalone_admins WHERE admin_id=? AND active=1 AND role='superadmin'", (user_id,)).fetchone():
                db.rollback()
                return None
            db.execute("INSERT INTO core_authentication_methods(id,user_id,provider,provider_subject,created_at) VALUES(?,?,'google',?,?)", ('google_'+uuid4().hex, user_id, google_subject, now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'auth.google_verified_email_linked','user',?)", (now, user_id, user_id))
            db.commit()
            return {'user_id': user_id, 'role': user['role']}
        except sqlite3.IntegrityError:
            db.rollback()
            return None
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def resolve_google_subject(self, google_subject):
        """Resolve only a previously linked stable provider sub; email is never a lookup key."""
        db=self._connect()
        try:
            row=db.execute("SELECT u.id,u.role,u.status FROM core_authentication_methods m "
                "JOIN core_users u ON u.id=m.user_id WHERE m.provider='google' AND m.provider_subject=?",
                (google_subject,)).fetchone()
            if row is None or row["status"]!="active" or row["role"] not in {"superadmin","client"}:
                return None
            return {"user_id":row["id"],"role":row["role"]}
        finally:
            db.close()

    def prepare_activation_email(self, user_id, actor, *, force_resend=False):
        """Reserve one invite email and token before an SMTP side effect.

        Only a token hash is persisted. Concurrent submissions observe the
        committed ``sending`` state and cannot enqueue a second message.
        """
        from datetime import timedelta
        user_id = _text(user_id, 64)
        actor = _text(actor, 200)
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat(timespec="seconds")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            user = db.execute("SELECT id,display_name,email,status,role,is_test FROM core_users WHERE id=?",
                              (user_id,)).fetchone()
            if not user or user["role"] != "client" or user["status"] != "pending":
                raise ValueError("user_not_pending")
            if user["is_test"]:
                raise ValueError("dev_test_user_invite_forbidden")
            if not user["email"]:
                raise ValueError("email_required")
            if not db.execute("""SELECT 1 FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE m.user_id=? AND a.status='active' AND a.is_test=0
                  AND COALESCE(ma.status,'active')='active' LIMIT 1""", (user_id,)).fetchone():
                raise ValueError("active_membership_required")

            latest = db.execute("""SELECT d.id,d.status,d.created_at,t.expires_at,t.consumed_at
                FROM core_activation_deliveries d JOIN core_activation_tokens t
                  ON t.token_hash=d.token_hash
                WHERE d.user_id=? ORDER BY d.id DESC LIMIT 1""", (user_id,)).fetchone()
            if latest and latest["status"] == "sending":
                try:
                    started = datetime.fromisoformat(latest["created_at"])
                except (TypeError, ValueError):
                    started = now_dt - timedelta(hours=1)
                if now_dt - started < timedelta(minutes=15):
                    db.commit()
                    return {"state": "sending"}
                db.execute("UPDATE core_activation_deliveries SET status='uncertain',error_code='stale_attempt',updated_at=? WHERE id=? AND status='sending'",
                           (now, latest["id"]))
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'user.activation_email_uncertain','user',?)",
                           (now, actor, user_id))
                db.commit()
                return {"state": "uncertain"}
            if latest and latest["status"] == "sent" and latest["consumed_at"] is None and not force_resend:
                try:
                    not_expired = datetime.fromisoformat(latest["expires_at"]) > now_dt
                except (TypeError, ValueError):
                    not_expired = False
                if not_expired:
                    db.commit()
                    return {"state": "already_sent"}
            if latest and latest["status"] in {"uncertain", "failed"} and not force_resend:
                db.commit()
                return {"state": latest["status"]}

            import hashlib
            import secrets
            raw = secrets.token_urlsafe(32)
            digest = hashlib.sha256(raw.encode("ascii")).hexdigest()
            expires = (now_dt + timedelta(hours=48)).isoformat(timespec="seconds")
            db.execute("UPDATE core_activation_tokens SET consumed_at=? WHERE user_id=? AND consumed_at IS NULL",
                       (now, user_id))
            db.execute("INSERT INTO core_activation_tokens VALUES(?,?,?,NULL,?)",
                       (digest, user_id, expires, now))
            cur = db.execute("""INSERT INTO core_activation_deliveries
                (user_id,token_hash,status,error_code,created_at,updated_at,sent_at)
                VALUES(?,?,'sending',NULL,?,?,NULL)""", (user_id,digest,now,now))
            delivery_id = cur.lastrowid
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'user.activation_email_started','user',?)",
                       (now, actor, user_id))
            db.commit()
            return {"state": "queued", "delivery_id": delivery_id, "token": raw,
                    "recipient": user["email"], "display_name": user["display_name"],
                    "expires_at": expires}
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def finish_activation_email(self, delivery_id, state, error_code=None, actor="system:mail"):
        if state not in {"sent", "failed", "uncertain"}:
            raise ValueError("delivery_state_invalid")
        allowed_errors = {None, "smtp_rejected", "smtp_recipient_rejected",
                          "smtp_result_uncertain", "smtp_not_configured", "message_invalid"}
        if error_code not in allowed_errors:
            error_code = "smtp_result_uncertain"
        now = _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT user_id FROM core_activation_deliveries WHERE id=? AND status='sending'",
                             (delivery_id,)).fetchone()
            if row is None:
                db.rollback()
                return False
            sent_at = now if state == "sent" else None
            changed = db.execute("UPDATE core_activation_deliveries SET status=?,error_code=?,updated_at=?,sent_at=? WHERE id=? AND status='sending'",
                                 (state,error_code,now,sent_at,delivery_id)).rowcount
            if changed != 1:
                db.rollback()
                return False
            if state == "failed":
                db.execute("UPDATE core_activation_tokens SET consumed_at=? WHERE token_hash=(SELECT token_hash FROM core_activation_deliveries WHERE id=?) AND consumed_at IS NULL",
                           (now, delivery_id))
            event = {"sent": "user.activation_email_sent",
                     "failed": "user.activation_email_failed",
                     "uncertain": "user.activation_email_uncertain"}[state]
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,?,'user',?)",
                       (now,_text(actor,200),event,row["user_id"]))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _revoke_unconsumed_activation_tokens(db, user_id, actor, now):
        """Revoke outstanding activation links inside the caller's transaction."""
        if db.execute("SELECT 1 FROM core_activation_deliveries WHERE user_id=? AND status='sending' LIMIT 1",
                      (user_id,)).fetchone():
            raise ValueError("activation_in_progress")
        token_count = db.execute(
            "SELECT COUNT(*) FROM core_activation_tokens WHERE user_id=? AND consumed_at IS NULL",
            (user_id,)).fetchone()[0]
        if not token_count:
            return 0
        db.execute("UPDATE core_activation_deliveries SET error_code='activation_revoked',updated_at=? "
                   "WHERE user_id=? AND status!='sending' AND token_hash IN "
                   "(SELECT token_hash FROM core_activation_tokens WHERE user_id=? AND consumed_at IS NULL)",
                   (now, user_id, user_id))
        db.execute("UPDATE core_activation_tokens SET consumed_at=? WHERE user_id=? AND consumed_at IS NULL",
                   (now, user_id))
        db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                   "VALUES(?,?, 'user.activation_email_revoked','user',?)",
                   (now, actor, user_id))
        return token_count

    def revoke_activation_invite(self, user_id, actor):
        """Invalidate all outstanding client activation links without changing identity state."""
        user_id = _text(user_id, 64)
        actor = _text(actor, 200)
        now = _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            user = db.execute("SELECT role,status FROM core_users WHERE id=?", (user_id,)).fetchone()
            if user is None or user["role"] != "client" or user["status"] != "pending":
                raise ValueError("user_not_pending")
            if not self._revoke_unconsumed_activation_tokens(db, user_id, actor, now):
                raise ValueError("activation_not_revocable")
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def issue_activation(self, user_id, actor):
        """Create a one-use activation token; return the raw token once to caller."""
        from datetime import timedelta
        import hashlib
        import secrets
        user_id = _text(user_id, 64)
        actor = _text(actor, 200)
        raw = secrets.token_urlsafe(32)
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat(timespec="seconds")
        expires = (now_dt + timedelta(hours=48)).isoformat(timespec="seconds")
        digest = hashlib.sha256(raw.encode("ascii")).hexdigest()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            user = db.execute("SELECT status,role,email,is_test FROM core_users WHERE id=?", (user_id,)).fetchone()
            if not user or user["role"] != "client" or user["status"] != "pending" or not user["email"]:
                raise ValueError("user_not_pending")
            if user["is_test"]:
                raise ValueError("dev_test_user_invite_forbidden")
            if not db.execute("""SELECT 1 FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE m.user_id=? AND a.status='active' AND a.is_test=0
                  AND COALESCE(ma.status,'active')='active' LIMIT 1""", (user_id,)).fetchone():
                raise ValueError("active_membership_required")
            db.execute("UPDATE core_activation_tokens SET consumed_at=? WHERE user_id=? AND consumed_at IS NULL", (now,user_id))
            db.execute("INSERT INTO core_activation_tokens VALUES(?,?,?,NULL,?)", (digest,user_id,expires,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'user.activation_issued','user',?)",(now,actor,user_id))
            db.commit()
            return raw
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def activate_client_google(self, token_digest, google_subject, email):
        """Consume an invitation and link its verified Google identity atomically."""
        import re
        import secrets
        from .local_auth import _hash_password
        if (not isinstance(token_digest, str) or not re.fullmatch(r'[0-9a-f]{64}', token_digest)
                or not isinstance(google_subject, str) or not 1 <= len(google_subject) <= 255
                or any(ord(ch) < 33 for ch in google_subject)):
            return None
        try:
            email = _email(email)
        except ValueError:
            return None
        now = _now()
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute("""SELECT t.user_id, u.email FROM core_activation_tokens t
                JOIN core_users u ON u.id=t.user_id AND u.role='client' AND u.status='pending' AND u.is_test=0
                JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id AND a.status='active' AND a.is_test=0
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE t.token_hash=? AND t.consumed_at IS NULL AND t.expires_at>?
                  AND COALESCE(ma.status,'active')='active' LIMIT 1""", (token_digest, now)).fetchone()
            if (row is None or _email(row['email']) != email or db.execute(
                    "SELECT 1 FROM core_authentication_methods WHERE provider='google' AND provider_subject=?", (google_subject,)).fetchone()):
                db.rollback()
                return None
            user_id = row['user_id']
            changed = db.execute('UPDATE core_activation_tokens SET consumed_at=? WHERE token_hash=? AND consumed_at IS NULL', (now, token_digest)).rowcount
            if changed != 1:
                db.rollback()
                return None
            # A random, never-disclosed password hash maintains the existing
            # session epoch without creating a usable password credential.
            db.execute('INSERT INTO core_client_credentials(user_id,password_hash,session_version,updated_at) VALUES(?,?,1,?)', (user_id, _hash_password(secrets.token_urlsafe(48)), now))
            db.execute("INSERT INTO core_authentication_methods(id,user_id,provider,provider_subject,created_at) VALUES(?,?,'google',?,?)", ('google_'+uuid4().hex, user_id, google_subject, now))
            db.execute("UPDATE core_users SET status='active',updated_at=? WHERE id=? AND status='pending'", (now, user_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'user.google_activated','user',?)", (now, user_id, user_id))
            db.commit()
            return user_id
        except sqlite3.IntegrityError:
            db.rollback()
            return None
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def activate_client(self, token, password):
        import hashlib
        from .local_auth import _hash_password
        if not isinstance(token, str) or len(token) > 256:
            return False
        try:
            digest = hashlib.sha256(token.encode("ascii")).hexdigest()
            if (not isinstance(password,str) or not 14<=len(password)<=1024
                    or "\x00" in password):
                return False
        except (ValueError, UnicodeError):
            return False
        now = _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT t.user_id FROM core_activation_tokens t
                JOIN core_users u ON u.id=t.user_id AND u.role='client' AND u.status='pending'
                JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id AND a.status='active' AND a.is_test=0
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE t.token_hash=? AND t.consumed_at IS NULL AND t.expires_at>?
                  AND COALESCE(ma.status,'active')='active'""", (digest,now)).fetchone()
            if row is None:
                db.rollback()
                return False
            encoded = _hash_password(password)
            changed = db.execute("UPDATE core_activation_tokens SET consumed_at=? WHERE token_hash=? AND consumed_at IS NULL",(now,digest)).rowcount
            if changed != 1:
                db.rollback()
                return False
            user_id = row["user_id"]
            db.execute("INSERT INTO core_client_credentials(user_id,password_hash,session_version,updated_at) VALUES(?,?,1,?)",(user_id,encoded,now))
            db.execute("UPDATE core_users SET status='active',updated_at=? WHERE id=? AND status='pending'",(now,user_id))
            db.execute("INSERT INTO core_authentication_methods(id,user_id,provider,provider_subject,created_at) VALUES(?,?,'local_password',?,?)",("auth_"+user_id,user_id,user_id,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'user.activated','user',?)",(now,user_id,user_id))
            db.commit()
            return True
        except sqlite3.IntegrityError:
            db.rollback()
            return False
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def authenticate_client(self, email, password, *, auth_store, remote_addr):
        from .local_auth import _dummy_verify, _verify_password
        normalized = email.strip().casefold() if isinstance(email,str) and len(email)<=254 else ""
        admitted, keys = auth_store._reserve_auth_attempt(normalized, remote_addr)
        db=self._connect()
        try:
            test_enabled = 1 if self.dev_test_users_enabled() else 0
            row=db.execute("""SELECT u.id,u.status,c.password_hash,c.session_version FROM core_users u
                JOIN core_client_credentials c ON c.user_id=u.id WHERE u.email=? COLLATE NOCASE AND u.role='client'
                AND (u.is_test=0 OR ?=1)""",(normalized,test_enabled)).fetchone()
        finally:
            db.close()
        if not admitted or row is None:
            _dummy_verify(password)
            if admitted:
                auth_store._record_auth_failure(normalized)
            return None
        valid_password = _verify_password(password,row["password_hash"])
        if row["status"]!="active" or not valid_password:
            auth_store._record_auth_failure(normalized)
            return None
        auth_store._clear_attempts(keys)
        return (row["id"],int(row["session_version"]))

    def client_identity(self, user_id, session_version, account_id=None):
        db=self._connect()
        try:
            test_enabled = 1 if self.dev_test_users_enabled() else 0
            row=db.execute("""SELECT u.id,c.session_version FROM core_users u JOIN core_client_credentials c ON c.user_id=u.id
                WHERE u.id=? AND u.role='client' AND u.status='active' AND (u.is_test=0 OR ?=1)""",(user_id,test_enabled)).fetchone()
            if row is None or row["session_version"] != session_version: return None
            return row["id"]
        finally: db.close()

    def validate_client_session(self, user_id, session_version, session_id, *, max_age_seconds=None):
        if not isinstance(session_id, str) or not 32 <= len(session_id) <= 160:
            return False
        digest = hashlib.sha256(session_id.encode("ascii", "ignore")).hexdigest()
        db = self._connect()
        try:
            row = db.execute("""SELECT cs.created_at,cs.last_seen_at FROM core_client_sessions cs
                JOIN core_client_credentials c ON c.user_id=cs.user_id
                JOIN core_users u ON u.id=c.user_id
                WHERE cs.session_hash=? AND cs.user_id=? AND cs.session_version=?
                  AND c.session_version=? AND cs.revoked_at IS NULL AND u.status='active'""",
                (digest, user_id, session_version, session_version)).fetchone()
            if row is None:
                return False
            try:
                last_seen = datetime.fromisoformat(row["last_seen_at"])
                if last_seen.tzinfo is None:
                    last_seen = last_seen.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                return False
            if max_age_seconds is not None:
                if type(max_age_seconds) not in {int, float} or max_age_seconds <= 0:
                    return False
                try:
                    created = datetime.fromisoformat(row["created_at"])
                    if created.tzinfo is None:
                        created = created.replace(tzinfo=timezone.utc)
                except (TypeError, ValueError):
                    return False
                if (datetime.now(timezone.utc) - created).total_seconds() > max_age_seconds:
                    now = _now()
                    db.execute("UPDATE core_client_sessions SET revoked_at=? WHERE session_hash=? AND revoked_at IS NULL",
                               (now, digest))
                    db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'auth.client_session_expired','session',?)",
                               (now, user_id, user_id))
                    return False
            if (datetime.now(timezone.utc) - last_seen).total_seconds() >= 60:
                db.execute("UPDATE core_client_sessions SET last_seen_at=? WHERE session_hash=? AND revoked_at IS NULL",
                           (_now(), digest))
            return True
        finally:
            db.close()

    def client_contexts(self,user_id):
        db=self._connect()
        try:
            test_enabled = 1 if self.dev_test_users_enabled() else 0
            return [dict(r) for r in db.execute("""SELECT a.id AS account_id,a.name FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                JOIN core_users u ON u.id=m.user_id WHERE m.user_id=? AND u.status='active' AND a.status='active'
                AND COALESCE((SELECT ma.status FROM core_membership_access ma WHERE ma.user_id=m.user_id AND ma.account_id=m.account_id),'active')='active'
                AND u.is_test=a.is_test AND (u.is_test=0 OR ?=1) AND (a.is_test=0 OR ?=1) ORDER BY a.name""",(user_id,test_enabled,test_enabled))]
        finally: db.close()

    def client_identity_label(self, user_id):
        """Return the active client's display label for account selection."""
        db = self._connect()
        try:
            test_enabled = 1 if self.dev_test_users_enabled() else 0
            row = db.execute("""SELECT u.display_name,u.email FROM core_users u
                WHERE u.id=? AND u.role='client' AND u.status='active'
                  AND (u.is_test=0 OR ?=1)""", (user_id, test_enabled)).fetchone()
            if row is None:
                return None
            return row["email"] or row["display_name"]
        finally:
            db.close()

    def validate_client_session_hash(self, user_id, session_version, session_hash,
                                     *, max_age_seconds=None):
        """Revalidate a bearer grant's hashed browser-session binding.

        External OAuth consumers persist only the digest already used by the
        client-session ledger; this method never requires or returns its raw ID.
        """
        if (not isinstance(session_hash, str)
                or re.fullmatch(r"[0-9a-f]{64}", session_hash) is None
                or type(session_version) is not int or session_version < 1):
            return False
        db = self._connect()
        try:
            row = db.execute("""SELECT cs.created_at,cs.last_seen_at
                FROM core_client_sessions cs
                JOIN core_client_credentials c ON c.user_id=cs.user_id
                JOIN core_users u ON u.id=c.user_id
                WHERE cs.session_hash=? AND cs.user_id=? AND cs.session_version=?
                  AND c.session_version=? AND cs.revoked_at IS NULL
                  AND u.role='client' AND u.status='active'""",
                (session_hash, user_id, session_version, session_version)).fetchone()
            if row is None:
                return False
            try:
                created = datetime.fromisoformat(row["created_at"])
                last_seen = datetime.fromisoformat(row["last_seen_at"])
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                if last_seen.tzinfo is None:
                    last_seen = last_seen.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                return False
            now_dt = datetime.now(timezone.utc)
            if (max_age_seconds is not None and
                    (type(max_age_seconds) not in {int, float} or max_age_seconds <= 0
                     or (now_dt - created).total_seconds() > max_age_seconds)):
                now = _now()
                db.execute("UPDATE core_client_sessions SET revoked_at=? "
                           "WHERE session_hash=? AND revoked_at IS NULL",
                           (now, session_hash))
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                           "VALUES(?,?, 'auth.client_session_expired','session',?)",
                           (now, user_id, user_id))
                return False
            if (now_dt - last_seen).total_seconds() >= 60:
                db.execute("UPDATE core_client_sessions SET last_seen_at=? "
                           "WHERE session_hash=? AND revoked_at IS NULL",
                           (_now(), session_hash))
            return True
        finally:
            db.close()

    def select_client_account(self,user_id,account_id):
        db=self._connect()
        try:
            test_enabled = 1 if self.dev_test_users_enabled() else 0
            return db.execute("""SELECT a.id AS account_id,a.name FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                JOIN core_users u ON u.id=m.user_id WHERE m.user_id=? AND m.account_id=? AND u.status='active' AND a.status='active'
                AND COALESCE((SELECT ma.status FROM core_membership_access ma WHERE ma.user_id=m.user_id AND ma.account_id=m.account_id),'active')='active'
                AND u.is_test=a.is_test AND (u.is_test=0 OR ?=1) AND (a.is_test=0 OR ?=1)""",(user_id,account_id,test_enabled,test_enabled)).fetchone()
        finally: db.close()

    def grant_permission(self,actor,user_id,account_id,capability,*,resource_id="*"):
        capability=self._capability(capability)
        now=_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("""SELECT 1 FROM core_users u JOIN core_memberships m ON m.user_id=u.id JOIN core_accounts a ON a.id=m.account_id
                WHERE u.id=? AND u.role='client' AND u.status='active' AND m.account_id=? AND a.status='active'
                AND COALESCE((SELECT ma.status FROM core_membership_access ma WHERE ma.user_id=m.user_id AND ma.account_id=m.account_id),'active')='active'""",(user_id,account_id)).fetchone(): raise ValueError("membership_required")
            table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
            db.execute(f"""INSERT INTO {table}(user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at)
                VALUES(?,?,?,?,?,?,NULL) ON CONFLICT(user_id,account_id,capability,resource_id) DO UPDATE SET granted_by=excluded.granted_by,granted_at=excluded.granted_at,revoked_at=NULL""",(user_id,account_id,capability,resource_id,actor,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'permission.granted','permission',?)",(now,actor,user_id+":"+account_id+":"+capability))
            db.commit()
        except Exception: db.rollback(); raise
        finally: db.close()

    def revoke_permission(self,actor,user_id,account_id,capability,*,resource_id="*"):
        capability=self._capability(capability)
        table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
        now=_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed=db.execute(f"UPDATE {table} SET revoked_at=? WHERE user_id=? AND account_id=? AND capability=? AND resource_id=? AND revoked_at IS NULL",(now,user_id,account_id,capability,resource_id)).rowcount
            if changed:
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'permission.revoked','permission',?)",(now,actor,user_id+":"+account_id+":"+capability))
            db.commit(); return changed==1
        except Exception: db.rollback(); raise
        finally: db.close()

    def permission_grant_revision(self, user_id, account_id):
        """Stable revision for account-wide and resource-scoped grants."""
        db = self._connect()
        try:
            return self._permission_grant_revision_db(db, user_id, account_id)
        finally:
            db.close()

    @staticmethod
    def _permission_grant_revision_db(db, user_id, account_id):
        import hashlib, json
        rows = []
        for table in ("core_user_permission_grants", "core_plugin_permission_grants"):
            rows.extend(tuple(row) for row in db.execute(
                f"SELECT capability,resource_id FROM {table} WHERE user_id=? AND account_id=? AND revoked_at IS NULL",
                (user_id, account_id)))
        adjustments = [tuple(row) for row in db.execute(
            "SELECT capability,effect FROM core_user_permission_adjustments "
            "WHERE user_id=? AND account_id=? ORDER BY capability", (user_id, account_id))]
        prefix = user_id + ":" + account_id + ":"
        last_permission_audit = db.execute("""SELECT COALESCE(MAX(id),0) FROM core_admin_audit
            WHERE entity_type='permission' AND event IN ('permission.granted','permission.revoked')
              AND substr(entity_id,1,?)=?""", (len(prefix), prefix)).fetchone()[0]
        last_adjustment_audit = db.execute("""SELECT COALESCE(MAX(id),0) FROM core_admin_audit
            WHERE entity_type='user_permission' AND substr(entity_id,1,?)=?""",
            (len(prefix), prefix)).fetchone()[0]
        payload = json.dumps([sorted(rows), adjustments, last_permission_audit,
                              last_adjustment_audit], separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(payload.encode("ascii")).hexdigest()

    def set_account_permission_grants(self, actor, user_id, account_id, managed, desired,
                                      expected_revision):
        """Atomically reconcile only account-wide grants for an explicit set of capabilities."""
        actor = _text(actor, 200)
        user_id, account_id = _text(user_id, 64), _text(account_id, 64)
        if (not isinstance(managed, (list, tuple, set, frozenset))
                or not isinstance(desired, (list, tuple, set, frozenset))):
            raise ValueError("capability_invalid")
        managed = {self._capability(value) for value in managed}
        desired = {self._capability(value) for value in desired}
        if len(managed) > 100 or not desired <= managed:
            raise ValueError("capability_invalid")
        if not isinstance(expected_revision, str) or len(expected_revision) != 64:
            raise ValueError("permission_state_changed")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            member = db.execute("""SELECT u.status AS user_status,u.role AS identity_role,
                m.role AS membership_role,u.is_test AS user_test,
                a.status AS account_status,a.is_test AS account_test,
                COALESCE(ma.status,'active') AS membership_status
                FROM core_users u JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE u.id=? AND m.account_id=?""", (user_id, account_id)).fetchone()
            if (member is None or member["identity_role"] != "client" or member["user_status"] != "active"
                    or member["account_status"] != "active" or member["membership_status"] != "active"):
                raise ValueError("membership_required")
            if member["user_test"] != member["account_test"]:
                raise ValueError("test_identity_account_restricted")
            if member["user_test"] and (not self.dev_test_users_host_enabled
                                        or not self._dev_test_users_enabled_db(db)):
                raise ValueError("test_identity_account_restricted")
            current_rows = []
            for table in ("core_user_permission_grants", "core_plugin_permission_grants"):
                current_rows.extend(tuple(row) for row in db.execute(
                    f"SELECT capability,resource_id FROM {table} WHERE user_id=? AND account_id=? AND revoked_at IS NULL",
                    (user_id, account_id)))
            current_adjustments = [tuple(row) for row in db.execute(
                "SELECT capability,effect FROM core_user_permission_adjustments "
                "WHERE user_id=? AND account_id=? ORDER BY capability", (user_id, account_id))]
            import hashlib, json
            prefix = user_id + ":" + account_id + ":"
            last_permission_audit = db.execute("""SELECT COALESCE(MAX(id),0) FROM core_admin_audit
                WHERE entity_type='permission' AND event IN ('permission.granted','permission.revoked')
                  AND substr(entity_id,1,?)=?""", (len(prefix), prefix)).fetchone()[0]
            last_adjustment_audit = db.execute("""SELECT COALESCE(MAX(id),0) FROM core_admin_audit
                WHERE entity_type='user_permission' AND substr(entity_id,1,?)=?""",
                (len(prefix), prefix)).fetchone()[0]
            revision = hashlib.sha256(json.dumps([sorted(current_rows), current_adjustments,
                last_permission_audit, last_adjustment_audit],
                separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
            if revision != expected_revision:
                raise ValueError("permission_state_changed")

            role = member["membership_role"]
            defaults = set()
            for definition_row in db.execute("""SELECT v.definition_json FROM core_account_packages ap
                JOIN core_packages p ON p.id=ap.package_id AND p.status='active'
                JOIN core_package_versions v ON v.package_id=ap.package_id AND v.version=ap.package_version
                WHERE ap.account_id=? AND ap.status='active' AND ap.starts_at<=?
                  AND (ap.ends_at IS NULL OR ap.ends_at>?)""", (account_id, now, now)):
                definition = self._package_definition(definition_row["definition_json"])
                role_defaults = definition.get("permission_defaults", {})
                if isinstance(role_defaults, dict):
                    defaults.update(role_defaults.get(role, ()))
            service_for = {"servers:view": None}
            for capability in managed:
                plugin = capability.partition(":")[0]
                service_for[capability] = "maily" if plugin == "email" else plugin
            changed = []
            for capability in sorted(managed):
                table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
                account_grant = db.execute(
                    f"SELECT revoked_at FROM {table} WHERE user_id=? AND account_id=? AND capability=? AND resource_id='*'",
                    (user_id, account_id, capability)).fetchone()
                is_granted = account_grant is not None and account_grant["revoked_at"] is None
                deny_row = db.execute("SELECT 1 FROM core_user_permission_adjustments "
                    "WHERE user_id=? AND account_id=? AND capability=? AND effect='deny'",
                    (user_id, account_id, capability)).fetchone()
                want = capability in desired
                inherited = capability in defaults
                if want and deny_row:
                    db.execute("DELETE FROM core_user_permission_adjustments WHERE user_id=? AND account_id=? AND capability=?",
                               (user_id, account_id, capability))
                    changed.append((capability, "adjustment_reset"))
                    deny_row = None
                if want and not is_granted:
                    if capability != "servers:view":
                        plugin = service_for[capability]
                        if not db.execute("""SELECT 1 FROM core_account_services s
                            JOIN core_service_catalog c ON c.id=s.catalog_service_id
                            WHERE s.account_id=? AND s.plugin_id=? AND s.status IN ('active','unprovisioned')
                              AND c.status='active' AND c.plugin_id=? LIMIT 1""",
                                          (account_id, plugin, plugin)).fetchone():
                            raise ValueError("service_unavailable")
                    package_count = db.execute(
                        "SELECT COUNT(*) FROM core_account_packages WHERE account_id=?", (account_id,)).fetchone()[0]
                    if package_count and not db.execute("""SELECT 1 FROM core_account_packages ap
                        JOIN core_packages p ON p.id=ap.package_id AND p.status='active'
                        JOIN core_package_entitlements e ON e.package_id=ap.package_id AND e.package_version=ap.package_version
                        WHERE ap.account_id=? AND ap.status='active' AND ap.starts_at<=?
                          AND (ap.ends_at IS NULL OR ap.ends_at>?) AND e.capability IN (?, '*')
                          AND e.resource_type IN ('*', ?) LIMIT 1""",
                        (account_id, now, now, capability, capability.partition(":")[0])).fetchone():
                        raise ValueError("capability_not_in_package")
                    if db.execute("SELECT 1 FROM core_account_permission_overrides WHERE account_id=? AND capability=? AND resource_type='*' AND effect='deny'",
                                  (account_id, capability)).fetchone():
                        raise ValueError("permission_denied_by_account")
                    if not inherited:
                        db.execute(f"""INSERT INTO {table}(user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at)
                            VALUES(?,?,?,'*',?,?,NULL) ON CONFLICT(user_id,account_id,capability,resource_id)
                            DO UPDATE SET granted_by=excluded.granted_by,granted_at=excluded.granted_at,revoked_at=NULL""",
                            (user_id, account_id, capability, actor, now))
                        changed.append((capability, "permission.granted"))
                elif not want:
                    if inherited and not deny_row:
                        db.execute("INSERT INTO core_user_permission_adjustments "
                            "(user_id,account_id,capability,effect,changed_by,changed_at) "
                            "VALUES(?,?,?,'deny',?,?) ON CONFLICT(user_id,account_id,capability) "
                            "DO UPDATE SET effect='deny',changed_by=excluded.changed_by,changed_at=excluded.changed_at",
                            (user_id, account_id, capability, actor, now))
                        changed.append((capability, "adjustment_denied"))
                    elif not inherited and is_granted:
                        db.execute(f"UPDATE {table} SET revoked_at=? WHERE user_id=? AND account_id=? AND capability=? AND resource_id='*' AND revoked_at IS NULL",
                                   (now, user_id, account_id, capability))
                        changed.append((capability, "permission.revoked"))
            for capability, event in changed:
                audit_event = ("permission.adjustment_denied" if event == "adjustment_denied"
                               else "permission.adjustment_reset" if event == "adjustment_reset"
                               else event)
                entity_type = "user_permission" if event.startswith("adjustment_") else "permission"
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,?,?,?)",
                           (now, actor, audit_event, entity_type, user_id + ":" + account_id + ":" + capability))
            db.commit()
            return len(changed)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def set_user_permission_adjustment(self, actor, user_id, account_id, capability,
                                       effect, expected_revision):
        """Set allow/deny/inherit for one user without changing the package."""
        actor, user_id, account_id = _text(actor, 200), _text(user_id, 64), _text(account_id, 64)
        capability = self._capability(capability)
        if effect not in {"allow", "deny", "inherit"}:
            raise ValueError("permission_effect_invalid")
        if not isinstance(expected_revision, str) or len(expected_revision) != 64:
            raise ValueError("permission_state_changed")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            member = db.execute("""SELECT u.status AS user_status,m.role,u.is_test AS user_test,
                a.status AS account_status,a.is_test AS account_test,
                COALESCE(ma.status,'active') AS membership_status
                FROM core_users u JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id
                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                WHERE u.id=? AND m.account_id=?""", (user_id, account_id)).fetchone()
            if (member is None or member["role"] not in {"manager", "member"}
                    or member["user_status"] != "active" or member["account_status"] != "active"
                    or member["membership_status"] != "active"):
                raise ValueError("membership_required")
            if member["user_test"] != member["account_test"]:
                raise ValueError("test_identity_account_restricted")
            if member["user_test"] and (not self.dev_test_users_host_enabled
                                        or not self._dev_test_users_enabled_db(db)):
                raise ValueError("test_identity_account_restricted")
            if self._permission_grant_revision_db(db, user_id, account_id) != expected_revision:
                raise ValueError("permission_state_changed")
            assignment_count = db.execute("SELECT COUNT(*) FROM core_account_packages WHERE account_id=?",
                                          (account_id,)).fetchone()[0]
            entitled = db.execute("""SELECT 1 FROM core_account_packages ap
                JOIN core_packages p ON p.id=ap.package_id AND p.status='active'
                JOIN core_package_entitlements e ON e.package_id=ap.package_id
                  AND e.package_version=ap.package_version
                WHERE ap.account_id=? AND ap.status='active' AND ap.starts_at<=?
                  AND (ap.ends_at IS NULL OR ap.ends_at>?) AND e.capability IN (?, '*')
                  AND e.resource_type IN ('*',?) LIMIT 1""",
                (account_id, now, now, capability, capability.partition(":")[0])).fetchone()
            if assignment_count and not entitled and effect == "allow":
                raise ValueError("capability_not_in_package")
            account_denied = db.execute("SELECT 1 FROM core_account_permission_overrides "
                "WHERE account_id=? AND capability=? AND resource_type IN ('*',?) AND effect='deny' LIMIT 1",
                (account_id, capability, capability.partition(":")[0])).fetchone()
            if effect == "allow" and account_denied:
                raise ValueError("permission_denied_by_account")
            plugin = capability.partition(":")[0]
            plugin = "maily" if plugin == "email" else plugin
            if effect == "allow" and capability != "servers:view" and not db.execute("""SELECT 1
                FROM core_account_services s JOIN core_service_catalog c ON c.id=s.catalog_service_id
                WHERE s.account_id=? AND s.plugin_id=? AND s.status IN ('active','unprovisioned') AND c.status='active'
                  AND c.plugin_id=? LIMIT 1""", (account_id, plugin, plugin)).fetchone():
                raise ValueError("service_unavailable")
            defaults = set()
            for row in db.execute("""SELECT v.definition_json FROM core_account_packages ap
                JOIN core_packages p ON p.id=ap.package_id AND p.status='active'
                JOIN core_package_versions v ON v.package_id=ap.package_id AND v.version=ap.package_version
                WHERE ap.account_id=? AND ap.status='active' AND ap.starts_at<=?
                  AND (ap.ends_at IS NULL OR ap.ends_at>?)""", (account_id, now, now)):
                definition = self._package_definition(row["definition_json"])
                role_defaults = definition.get("permission_defaults", {})
                if isinstance(role_defaults, dict):
                    defaults.update(role_defaults.get(member["role"], ()))
            grant_table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
            if effect == "deny":
                db.execute("""INSERT INTO core_user_permission_adjustments
                    (user_id,account_id,capability,effect,changed_by,changed_at)
                    VALUES(?,?,?,'deny',?,?) ON CONFLICT(user_id,account_id,capability)
                    DO UPDATE SET effect='deny',changed_by=excluded.changed_by,changed_at=excluded.changed_at""",
                    (user_id, account_id, capability, actor, now))
                audit_event = "permission.adjustment_denied"
            elif effect == "inherit":
                db.execute("DELETE FROM core_user_permission_adjustments WHERE user_id=? AND account_id=? AND capability=?",
                           (user_id, account_id, capability))
                db.execute(f"UPDATE {grant_table} SET revoked_at=? WHERE user_id=? AND account_id=? "
                           "AND capability=? AND revoked_at IS NULL", (now, user_id, account_id, capability))
                audit_event = "permission.adjustment_reset"
            else:
                db.execute("DELETE FROM core_user_permission_adjustments WHERE user_id=? AND account_id=? AND capability=?",
                           (user_id, account_id, capability))
                if capability not in defaults:
                    db.execute(f"""INSERT INTO {grant_table}
                        (user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at)
                        VALUES(?,?,?,'*',?,?,NULL) ON CONFLICT(user_id,account_id,capability,resource_id)
                        DO UPDATE SET granted_by=excluded.granted_by,granted_at=excluded.granted_at,revoked_at=NULL""",
                        (user_id, account_id, capability, actor, now))
                audit_event = "permission.adjustment_allowed"
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?,?,?,?)", (now, actor, audit_event, "user_permission",
                       user_id + ":" + account_id + ":" + capability))
            db.commit()
            return effect
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def revoke_plugin_permission_grants(self, capabilities, actor):
        actor = _text(actor, 200)
        if not isinstance(capabilities, (list, tuple, set, frozenset)):
            raise ValueError("capability_invalid")
        normalized = sorted({self._capability(value) for value in capabilities
                             if value != "core:authenticated"})
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            for capability in normalized:
                rows = db.execute("SELECT DISTINCT user_id,account_id FROM core_plugin_permission_grants WHERE capability=? AND revoked_at IS NULL",(capability,)).fetchall()
                db.execute("UPDATE core_plugin_permission_grants SET revoked_at=? WHERE capability=? AND revoked_at IS NULL",(now,capability))
                for row in rows:
                    db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'permission.revoked','permission',?)",(now,actor,row["user_id"]+":"+row["account_id"]+":"+capability))
            db.commit()
        except Exception: db.rollback(); raise
        finally: db.close()

    def has_permission(self,user_id,account_id,capability,resource_id=None):
        capability=self._capability(capability)
        db=self._connect()
        try:
            member = db.execute("SELECT m.role FROM core_users u JOIN core_memberships m ON m.user_id=u.id JOIN core_accounts a ON a.id=m.account_id WHERE u.id=? AND u.role='client' AND u.status='active' AND m.account_id=? AND a.status='active' AND COALESCE((SELECT ma.status FROM core_membership_access ma WHERE ma.user_id=m.user_id AND ma.account_id=m.account_id),'active')='active'",(user_id,account_id)).fetchone()
            if not member:
                return False
            override = db.execute("SELECT effect FROM core_account_permission_overrides WHERE account_id=? AND capability=? AND resource_type IN (?, '*') ORDER BY CASE effect WHEN 'deny' THEN 0 ELSE 1 END, CASE resource_type WHEN ? THEN 0 ELSE 1 END LIMIT 1", (account_id,capability,resource_id or "*",resource_id or "*")).fetchone()
            if override is not None and override[0] == "deny":
                return False
            user_override = db.execute("SELECT effect FROM core_user_permission_adjustments WHERE user_id=? AND account_id=? AND capability=?",
                                       (user_id, account_id, capability)).fetchone()
            if user_override is not None and user_override[0] == "deny":
                return False
            # Once a customer has entered the package model, an active package
            # entitlement is the ceiling for every explicit user grant.
            assignment_count = db.execute("SELECT COUNT(*) FROM core_account_packages WHERE account_id=?",(account_id,)).fetchone()[0]
            if assignment_count:
                resource_type = capability.split(":",1)[0]
                entitled = db.execute("""SELECT 1 FROM core_account_packages ap
                    JOIN core_packages p ON p.id=ap.package_id AND p.status='active'
                    JOIN core_package_entitlements e ON e.package_id=ap.package_id AND e.package_version=ap.package_version
                    WHERE ap.account_id=? AND ap.status='active' AND ap.starts_at<=?
                      AND (ap.ends_at IS NULL OR ap.ends_at>?) AND e.capability=?
                      AND e.resource_type IN ('*',?) LIMIT 1""",(account_id,_now(),_now(),capability,resource_type)).fetchone()
                if not entitled:
                    return False
            grant_table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
            explicit = bool(db.execute(f"""SELECT 1 FROM {grant_table} g JOIN core_users u ON u.id=g.user_id
                JOIN core_memberships m ON m.user_id=g.user_id AND m.account_id=g.account_id
                JOIN core_accounts a ON a.id=m.account_id WHERE g.user_id=? AND g.account_id=? AND g.capability=? AND g.revoked_at IS NULL
                AND u.status='active' AND m.account_id=? AND a.status='active'
                AND (g.resource_id='*' OR g.resource_id=?)""",(user_id,account_id,capability,account_id,resource_id or "")).fetchone())
            if explicit:
                return True
            import json
            definitions = db.execute("""SELECT v.definition_json FROM core_account_packages ap
                JOIN core_packages p ON p.id=ap.package_id AND p.status='active'
                JOIN core_package_versions v ON v.package_id=ap.package_id AND v.version=ap.package_version
                WHERE ap.account_id=? AND ap.status='active' AND ap.starts_at<=?
                  AND (ap.ends_at IS NULL OR ap.ends_at>?)""", (account_id, _now(), _now())).fetchall()
            inherited = False
            for definition_row in definitions:
                try:
                    definition = json.loads(definition_row["definition_json"])
                    defaults = definition.get("permission_defaults", {"manager": [], "member": []})
                except (TypeError, ValueError):
                    continue
                if isinstance(defaults, dict) and capability in defaults.get(member["role"], ()):
                    inherited = True
                    break
            if not inherited:
                return False
            if capability == "servers:view":
                return True
            plugin_id = capability.partition(":")[0]
            if plugin_id == "email":
                plugin_id = "maily"
            return bool(db.execute("""SELECT 1 FROM core_account_services s
                JOIN core_service_catalog c ON c.id=s.catalog_service_id
                WHERE s.account_id=? AND s.status IN ('active','unprovisioned') AND c.status='active'
                  AND s.plugin_id=? AND c.plugin_id=? LIMIT 1""",
                (account_id, plugin_id, plugin_id)).fetchone())
        finally: db.close()

    @staticmethod
    def _capability(value):
        value = _text(value, 120)
        if not re.fullmatch(r"[a-z][a-z0-9_-]*(?::[a-z][a-z0-9_.-]*)?", value):
            raise ValueError("capability_invalid")
        return value

    def create_package(self, actor, name, description, capabilities, *, features=(),
                       service_limits=None, available_capabilities=None,
                       available_features=None, default_permissions=(),
                       default_service_keys=(), contract_terms=None,
                       permission_defaults=None,
                       available_service_keys=None, service_catalog_ids=(),
                       available_service_catalog_ids=None):
        """Create package v1; definitions are immutable and contain no secrets."""
        import json
        actor, name = _text(actor, 200), _text(name)
        description = _optional_text(description, 1000, multiline=True)
        if not isinstance(capabilities, (list, tuple)) or len(capabilities) > 100:
            raise ValueError("package_definition_invalid")
        normalized = self._available_capabilities(capabilities, available_capabilities)
        normalized_features = self._available_features(features, available_features)
        defaults = self._customer_default_permissions(
            default_permissions, normalized, available_capabilities)
        if permission_defaults is None:
            permission_defaults = {"manager": [], "member": []}
        normalized_defaults = self._normalize_permission_defaults(
            permission_defaults, normalized, available_capabilities)
        normalized_services = self._normalize_service_catalog_ids(
            service_catalog_ids, available_service_catalog_ids)
        from .service_entitlements import normalize_service_limits
        definition = {"capabilities": normalized, "features": normalized_features,
                      "service_limits": normalize_service_limits(service_limits),
                      "service_catalog_ids": normalized_services,
                      "permission_defaults": normalized_defaults}
        package_id, now = "pkg_" + uuid4().hex, _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            service_keys = self._package_services(default_service_keys, db, available_service_keys)
            terms = self._package_contract_terms(contract_terms)
            self._validate_catalog_services_db(db, normalized_services)
            definition.update({"default_permissions": defaults,
                               "default_service_keys": service_keys,
                               "contract_terms": terms})
            db.execute("INSERT INTO core_packages VALUES(?,?,?,'active',?,?)",(package_id,name,description,now,now))
            db.execute("INSERT INTO core_package_versions VALUES(?,1,?,?,?)",(package_id,json.dumps(definition,sort_keys=True,separators=(",",":")),actor,now))
            db.executemany("INSERT INTO core_package_entitlements VALUES(?,1,?,'*',?)",[(package_id,c,now) for c in normalized])
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'package.created','package',?)",(now,actor,package_id))
            db.commit(); return package_id
        except sqlite3.IntegrityError as exc:
            db.rollback(); raise ValueError("package_name_already_exists") from exc
        except Exception: db.rollback(); raise
        finally: db.close()

    def create_package_version(self, actor, package_id, capabilities, *, features=None,
                               service_limits=None,
                               available_capabilities=None, available_features=None,
                               default_permissions=None, default_service_keys=None,
                               permission_defaults=None,
                               contract_terms=None, available_service_keys=None,
                               service_catalog_ids=None, available_service_catalog_ids=None):
        """Publish a new immutable package definition without changing existing assignments."""
        import json
        actor, package_id = _text(actor, 200), _text(package_id, 64)
        if not isinstance(capabilities, (list, tuple)) or len(capabilities) > 100:
            raise ValueError("package_definition_invalid")
        normalized = self._available_capabilities(capabilities, available_capabilities)
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            package = db.execute("SELECT status FROM core_packages WHERE id=?", (package_id,)).fetchone()
            if package is None or package["status"] != "active":
                raise ValueError("record_not_available")
            previous = db.execute("SELECT definition_json FROM core_package_versions WHERE package_id=? ORDER BY version DESC LIMIT 1",
                                  (package_id,)).fetchone()
            try:
                previous_definition = json.loads(previous[0]) if previous else {}
            except (TypeError, ValueError):
                previous_definition = {}
            if features is None:
                features = previous_definition.get("features", [])
            normalized_features = self._available_features(features, available_features)
            if service_limits is None:
                service_limits = previous_definition.get("service_limits", {})
            if default_permissions is None:
                default_permissions = previous_definition.get("default_permissions", [])
            if default_service_keys is None:
                default_service_keys = previous_definition.get("default_service_keys", [])
            if contract_terms is None:
                contract_terms = previous_definition.get("contract_terms", {})
            if service_catalog_ids is None:
                service_catalog_ids = previous_definition.get("service_catalog_ids", [])
            normalized_services = self._normalize_service_catalog_ids(
                service_catalog_ids, available_service_catalog_ids)
            if permission_defaults is None:
                permission_defaults = previous_definition.get(
                    "permission_defaults", {"manager": [], "member": []})
            normalized_defaults = self._normalize_permission_defaults(
                permission_defaults, normalized, available_capabilities)
            self._validate_catalog_services_db(db, normalized_services)
            from .service_entitlements import normalize_service_limits
            normalized_limits = normalize_service_limits(service_limits)
            defaults = self._customer_default_permissions(
                default_permissions, normalized, available_capabilities)
            service_keys = self._package_services(default_service_keys, db, available_service_keys)
            terms = self._package_contract_terms(contract_terms)
            version = db.execute("SELECT COALESCE(MAX(version),0)+1 FROM core_package_versions WHERE package_id=?",(package_id,)).fetchone()[0]
            definition = {"capabilities":normalized,"features":normalized_features,
                          "service_limits":normalized_limits,
                          "default_permissions":defaults,
                          "default_service_keys":service_keys,
                          "contract_terms":terms}
            definition.update({"service_catalog_ids": normalized_services,
                               "permission_defaults": normalized_defaults})
            db.execute("INSERT INTO core_package_versions VALUES(?,?,?,?,?)",
                       (package_id, version, json.dumps(definition, sort_keys=True, separators=(",", ":")), actor, now))
            db.executemany("INSERT INTO core_package_entitlements VALUES(?,?,?,?,?)",[(package_id,version,cap,"*",now) for cap in normalized])
            db.execute("UPDATE core_packages SET updated_at=? WHERE id=?",(now,package_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'package.version_created','package',?)",(now,actor,package_id+":"+str(version)))
            db.commit(); return version
        except Exception: db.rollback(); raise
        finally: db.close()

    def assign_package(self, actor, account_id, package_id, *, require_test_account=False):
        actor, account_id, package_id = _text(actor,200), _text(account_id,64), _text(package_id,64)
        now, assignment = _now(), "ap_" + uuid4().hex
        db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if require_test_account:
                self._require_dev_test_users(db)
            row=db.execute("SELECT p.status,MAX(v.version) AS version FROM core_packages p JOIN core_package_versions v ON v.package_id=p.id WHERE p.id=? GROUP BY p.id",(package_id,)).fetchone()
            account=db.execute("SELECT status,is_test FROM core_accounts WHERE id=?",(account_id,)).fetchone()
            if (row is None or row["status"]!="active" or account is None or account["status"]!="active"
                    or (require_test_account and account["is_test"] != 1)):
                raise ValueError("test_account_required" if require_test_account else "record_not_available")
            existing = db.execute("SELECT id FROM core_account_packages WHERE account_id=? AND package_id=?",
                                  (account_id, package_id)).fetchone()
            if existing:
                db.commit()
                return existing["id"]
            version_row = db.execute("SELECT definition_json FROM core_package_versions WHERE package_id=? AND version=?",
                                     (package_id, row["version"])).fetchone()
            definition = self._package_definition(version_row[0] if version_row else "{}")
            service_ids = self._service_ids_for_package_definition(db, definition)
            db.execute("INSERT INTO core_account_packages VALUES(?,?,?,?,'active',?,NULL,?,?)",(assignment,account_id,package_id,row["version"],now,actor,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'package.assigned','account_package',?)",(now,actor,assignment))
            self._sync_package_services_db(db, actor, assignment, account_id, package_id,
                                           row["version"], service_ids, active=True, now=now)
            db.commit(); return assignment
        except sqlite3.IntegrityError as exc:
            db.rollback(); raise ValueError("package_already_assigned") from exc
        except Exception: db.rollback(); raise
        finally: db.close()

    def change_package_assignment(self, actor, assignment_id, expected_version, *,
                                  target_package_id=None, target_version=None,
                                  require_test_account=False):
        """Move one account assignment to an immutable package version atomically."""
        actor = _text(actor, 200)
        assignment_id = _text(assignment_id, 64)
        if type(expected_version) is not int or expected_version < 1:
            raise ValueError("package_assignment_version_invalid")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if require_test_account:
                self._require_dev_test_users(db)
            current = db.execute("""SELECT ap.*,a.is_test FROM core_account_packages ap
                JOIN core_accounts a ON a.id=ap.account_id WHERE ap.id=?""",
                (assignment_id,)).fetchone()
            if current is None:
                raise ValueError("record_not_found")
            if require_test_account and current["is_test"] != 1:
                raise ValueError("test_account_required")
            if current["package_version"] != expected_version:
                raise ValueError("package_assignment_state_changed")
            package_id = _text(target_package_id or current["package_id"], 64)
            package = db.execute("SELECT status FROM core_packages WHERE id=?", (package_id,)).fetchone()
            if package is None or package["status"] != "active":
                raise ValueError("record_not_available")
            if target_version is None:
                version = db.execute("SELECT MAX(version) FROM core_package_versions WHERE package_id=?",
                                     (package_id,)).fetchone()[0]
            elif type(target_version) is int and target_version > 0:
                version = target_version
            else:
                raise ValueError("package_assignment_version_invalid")
            version_row = db.execute("SELECT definition_json FROM core_package_versions "
                                     "WHERE package_id=? AND version=?", (package_id, version)).fetchone()
            if version_row is None:
                raise ValueError("record_not_available")
            definition = self._package_definition(version_row["definition_json"])
            service_ids = self._service_ids_for_package_definition(db, definition)
            if package_id != current["package_id"] and db.execute(
                    "SELECT 1 FROM core_account_packages WHERE account_id=? AND package_id=? AND id<>?",
                    (current["account_id"], package_id, assignment_id)).fetchone():
                raise ValueError("package_already_assigned")
            changed = package_id != current["package_id"] or version != current["package_version"]
            if not changed:
                db.commit()
                return {"assignment_id": assignment_id, "package_id": package_id,
                        "package_version": version, "changed": False}
            db.execute("UPDATE core_account_packages SET package_id=?,package_version=? WHERE id=?",
                       (package_id, version, assignment_id))
            self._refresh_package_managed_services_db(db, current["account_id"], now)
            self._sync_package_services_db(db, actor, assignment_id, current["account_id"],
                package_id, version, service_ids, active=current["status"] == "active", now=now)
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?,'package.assignment_changed','account_package',?)",
                       (now, actor, assignment_id))
            db.commit()
            return {"assignment_id": assignment_id, "package_id": package_id,
                    "package_version": version, "changed": True}
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise ValueError("package_already_assigned") from exc
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _available_capabilities(values, available):
        if not isinstance(values, (list, tuple)) or len(values) > 100:
            raise ValueError("package_definition_invalid")
        normalized = sorted({AdministrationStore._capability(value) for value in values})
        allowed = None if available is None else set(available) | {"servers:view"}
        if allowed is not None and not set(normalized).issubset(allowed):
            raise ValueError("capability_unavailable")
        return normalized

    @staticmethod
    def _available_features(values, available):
        if not isinstance(values, (list, tuple)) or len(values) > 100:
            raise ValueError("package_definition_invalid")
        normalized = sorted(set(values))
        if any(not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,99}", value)
               for value in normalized):
            raise ValueError("package_definition_invalid")
        if available is not None and not set(normalized).issubset(set(available)):
            raise ValueError("feature_unavailable")
        return normalized

    @staticmethod
    def _package_services(values, db, available=None):
        """Normalize default service keys against the active Core catalog."""
        if not isinstance(values, (list, tuple)) or len(values) > 30:
            raise ValueError("package_definition_invalid")
        normalized = sorted({_text(value, 120) for value in values})
        if any(not re.fullmatch(r"[a-z][a-z0-9_.-]{0,119}", value)
               for value in normalized):
            raise ValueError("package_definition_invalid")
        owner_map = available if isinstance(available, dict) else None
        allowed = set(owner_map) if owner_map is not None else (set(available) if available is not None else None)
        if allowed is not None and not set(normalized).issubset(allowed):
            raise ValueError("service_not_available")
        if normalized:
            marks = ",".join("?" for _ in normalized)
            rows = list(db.execute(
                f"SELECT service_key,plugin_id FROM core_service_catalog WHERE status='active' "
                f"AND service_key IN ({marks})", normalized))
            found = {row["service_key"] for row in rows}
            if found != set(normalized):
                raise ValueError("service_not_available")
            if owner_map is not None and any(
                    row["plugin_id"] != owner_map.get(row["service_key"]) for row in rows):
                raise ValueError("service_not_available")
        return normalized

    @staticmethod
    def _package_contract_terms(value):
        """Strict, versioned commercial terms; unrelated service limits stay separate."""
        if value is None:
            value = {}
        if not isinstance(value, dict) or set(value) - {"storage_quota"}:
            raise ValueError("package_definition_invalid")
        quota = value.get("storage_quota")
        if quota is None:
            return {}
        if not isinstance(quota, dict) or set(quota) - {
                "mode", "bytes", "display_unit", "include_backups"}:
            raise ValueError("package_definition_invalid")
        mode = quota.get("mode")
        if mode == "monitoring_only":
            amount = quota.get("bytes")
            unit = quota.get("display_unit")
            if (type(amount) is not int or not 0 <= amount <= 2**63 - 1
                    or unit not in {"GB", "GiB"}):
                raise ValueError("package_definition_invalid")
        elif mode == "custom_per_account":
            if quota.get("bytes") is not None or quota.get("display_unit") not in {None, "GB", "GiB"}:
                raise ValueError("package_definition_invalid")
            amount, unit = None, quota.get("display_unit")
        else:
            raise ValueError("package_definition_invalid")
        include_backups = quota.get("include_backups", False)
        if type(include_backups) is not bool or include_backups:
            # Backups remain a separate bucket under the current Core contract.
            raise ValueError("package_definition_invalid")
        normalized = {"mode": mode, "bytes": amount,
                      "display_unit": unit, "include_backups": False}
        return {"storage_quota": normalized}

    @staticmethod
    def _customer_default_permissions(values, ceiling, available):
        """Allow explicit, installed client capabilities, never host/admin authority."""
        if not isinstance(values, (list, tuple)) or len(values) > 100:
            raise ValueError("package_definition_invalid")
        normalized = sorted({AdministrationStore._capability(item) for item in values})
        for permission in normalized:
            parts = permission.split(":")
            if (permission.startswith(("admin:", "settings:"))
                    or any(part in {"admin", "superadmin"} for part in parts)
                    or permission in {"sftp-manager:agents", "ticker:manage",
                                      "domain-watcher:preferences"}):
                raise ValueError("customer_default_permission_forbidden")
        if not set(normalized).issubset(set(ceiling)):
            raise ValueError("customer_default_exceeds_package_ceiling")
        if available is not None and not set(normalized).issubset(set(available)):
            raise ValueError("capability_unavailable")
        return normalized

    @staticmethod
    def _package_definition(raw):
        import json
        try:
            value = json.loads(raw)
        except (TypeError, ValueError):
            raise ValueError("package_definition_invalid")
        if not isinstance(value, dict):
            raise ValueError("package_definition_invalid")
        return value

    @staticmethod
    def _normalize_service_catalog_ids(values, available):
        if not isinstance(values, (list, tuple, set, frozenset)) or len(values) > 100:
            raise ValueError("package_definition_invalid")
        normalized = sorted(set(values))
        if any(not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value)
               for value in normalized):
            raise ValueError("package_definition_invalid")
        if available is not None and not set(normalized).issubset(set(available)):
            raise ValueError("service_not_available")
        return normalized

    @classmethod
    def _normalize_permission_defaults(cls, values, capabilities, available):
        if not isinstance(values, dict) or set(values) - {"manager", "member"}:
            raise ValueError("package_definition_invalid")
        normalized = {}
        ceiling = set(capabilities)
        allowed = None if available is None else set(available) | {"servers:view"}
        for role in ("manager", "member"):
            entries = values.get(role, [])
            if not isinstance(entries, (list, tuple, set, frozenset)) or len(entries) > 100:
                raise ValueError("package_definition_invalid")
            items = sorted({cls._capability(value) for value in entries})
            if not set(items).issubset(ceiling):
                raise ValueError("permission_default_exceeds_package")
            if allowed is not None and not set(items).issubset(allowed):
                raise ValueError("capability_unavailable")
            cls._customer_default_permissions(items, ceiling, allowed)
            normalized[role] = items
        return normalized

    @staticmethod
    def _validate_catalog_services_db(db, service_ids):
        for service_id in service_ids:
            row = db.execute("SELECT status FROM core_service_catalog WHERE id=?",
                              (service_id,)).fetchone()
            if row is None or row["status"] != "active":
                raise ValueError("service_not_available")

    @classmethod
    def _service_ids_for_package_definition(cls, db, definition):
        ids = set(cls._normalize_service_catalog_ids(
            definition.get("service_catalog_ids", []), None))
        keys = cls._package_services(definition.get("default_service_keys", []), db)
        if keys:
            marks = ",".join("?" for _ in keys)
            rows = db.execute(
                f"SELECT id,service_key FROM core_service_catalog WHERE status='active' "
                f"AND service_key IN ({marks})", keys).fetchall()
            if {row["service_key"] for row in rows} != set(keys):
                raise ValueError("service_not_available")
            ids.update(row["id"] for row in rows)
        normalized = sorted(ids)
        cls._validate_catalog_services_db(db, normalized)
        return normalized

    @staticmethod
    def _refresh_package_managed_services_db(db, account_id, now):
        rows = db.execute("""SELECT DISTINCT b.catalog_service_id,b.account_service_id
            FROM core_package_service_bindings b WHERE b.account_id=?
              AND b.created_association=1""", (account_id,)).fetchall()
        for row in rows:
            live = db.execute("""SELECT 1 FROM core_package_service_bindings b
                JOIN core_account_packages ap ON ap.id=b.assignment_id
                JOIN core_packages p ON p.id=ap.package_id AND p.status='active'
                WHERE b.account_id=? AND b.catalog_service_id=? AND b.package_id=ap.package_id
                  AND b.package_version=ap.package_version AND ap.status='active'
                  AND ap.starts_at<=? AND (ap.ends_at IS NULL OR ap.ends_at>?) LIMIT 1""",
                (account_id, row["catalog_service_id"], now, now)).fetchone()
            target_status = "unprovisioned" if live else "suspended"
            current = db.execute("SELECT status FROM core_account_services WHERE id=?",
                                  (row["account_service_id"],)).fetchone()
            if current and current["status"] != target_status:
                db.execute("UPDATE core_account_services SET status=?,updated_at=? WHERE id=? "
                           "AND status IN ('active','unprovisioned','suspended')",
                           (target_status, now, row["account_service_id"]))
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                           "VALUES(?,? ,?,'account_service',?)",
                           (now, "system:package_entitlement", "service." + target_status,
                            row["account_service_id"]))

    @staticmethod
    def _sync_package_services_db(db, actor, assignment_id, account_id, package_id,
                                  package_version, service_ids, *, active, now):
        existing = {row["catalog_service_id"]: row for row in db.execute(
            "SELECT * FROM core_package_service_bindings WHERE assignment_id=? AND package_id=?",
            (assignment_id, package_id))}
        desired = set(service_ids)
        for service_id in sorted(set(existing) - desired):
            # Keep the immutable binding as provenance. Its version will no
            # longer match the assignment after a downgrade, so it grants no
            # availability and can safely be reactivated by a later upgrade.
            continue
        for service_id in sorted(desired):
            if service_id in existing:
                db.execute("UPDATE core_package_service_bindings SET package_version=? "
                           "WHERE assignment_id=? AND package_id=? AND catalog_service_id=?",
                           (package_version, assignment_id, package_id, service_id))
                continue
            catalog = db.execute("SELECT * FROM core_service_catalog WHERE id=? AND status='active'",
                                 (service_id,)).fetchone()
            if catalog is None:
                raise ValueError("service_not_available")
            association = db.execute("SELECT * FROM core_account_services "
                                     "WHERE account_id=? AND catalog_service_id=?",
                                     (account_id, service_id)).fetchone()
            created = association is None
            if created:
                association_id = "svc_" + uuid4().hex
                status = "unprovisioned" if active else "suspended"
                db.execute("""INSERT INTO core_account_services
                    (id,account_id,name,service_type,status,plugin_id,reference,created_by,
                     created_at,updated_at,catalog_service_id)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (association_id, account_id, catalog["name"], catalog["service_type"],
                     status, catalog["plugin_id"], "", actor, now, now, service_id))
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                           "VALUES(?,?,'service.associated','account_service',?)",
                           (now, actor, association_id))
            else:
                association_id = association["id"]
            db.execute("""INSERT INTO core_package_service_bindings
                (assignment_id,account_id,package_id,package_version,catalog_service_id,
                 account_service_id,created_association) VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(assignment_id,package_id,catalog_service_id) DO UPDATE SET
                  package_version=excluded.package_version""",
                (assignment_id, account_id, package_id, package_version, service_id,
                 association_id, int(created)))
        AdministrationStore._refresh_package_managed_services_db(db, account_id, now)

    def active_package_summaries(self, query="", *, limit=20, offset=0):
        """Return bounded, non-sensitive summaries of active package versions."""
        query = _optional_text(query, 80)
        if (type(limit) is not int or not 1 <= limit <= 50
                or type(offset) is not int or not 0 <= offset <= 5000):
            raise ValueError("package_search_invalid")
        escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        db = self._connect()
        try:
            rows = db.execute("""SELECT p.name,v.version FROM core_packages p
                JOIN core_package_versions v ON v.package_id=p.id
                WHERE p.status='active'
                  AND v.version=(SELECT MAX(v2.version) FROM core_package_versions v2
                                 WHERE v2.package_id=p.id)
                  AND p.name LIKE ? ESCAPE '\\' COLLATE NOCASE
                ORDER BY p.name COLLATE NOCASE LIMIT ? OFFSET ?""",
                ("%" + escaped + "%", limit + 1, offset)).fetchall()
            items = [{"package_name": row["name"], "package_version": row["version"]}
                     for row in rows[:limit]]
            result = {"items": items}
            if len(rows) > limit:
                result["next_offset"] = offset + limit
            return result
        finally:
            db.close()

    def active_package_match_exact(self, name):
        """Resolve one active package name to its current immutable version."""
        name = _text(name, 160)
        db = self._connect()
        try:
            rows = db.execute("""SELECT p.id,p.name,v.version FROM core_packages p
                JOIN core_package_versions v ON v.package_id=p.id
                WHERE p.status='active' AND p.name=? COLLATE NOCASE
                  AND v.version=(SELECT MAX(v2.version) FROM core_package_versions v2
                                 WHERE v2.package_id=p.id)""", (name,)).fetchall()
            return dict(rows[0]) if len(rows) == 1 else None
        finally:
            db.close()

    def customer_creation_receipt(self, operation_key, actor,
                                  authorization_binding_digest=None):
        """Read a completed idempotent customer operation for Core reconciliation."""
        if (not isinstance(operation_key, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", operation_key)):
            return None
        actor = _text(actor, 200)
        db = self._connect()
        try:
            row = db.execute("""SELECT actor_id,result_json FROM core_admin_operations
                WHERE operation_key=?""", (operation_key,)).fetchone()
            if row is None or row["actor_id"] != actor:
                return None
            result = json.loads(row["result_json"])
            recorded_binding = result.pop("_core_authorization_binding_digest", None)
            if (not isinstance(authorization_binding_digest, str)
                    or recorded_binding != authorization_binding_digest):
                return {"status": "conflict"}
            return {
                "status": ("already_created" if result.get("replayed") is True
                           else "created"),
                "account_name": result["account_name"],
                "package_name": result.get("package_name", ""),
                "package_version": result["package_version"],
                "user_status": result["user_status"],
            }
        except (KeyError, TypeError, ValueError):
            return None
        finally:
            db.close()

    def create_customer_operation(self, actor, operation_key, values, *, available_capabilities=(),
                                  available_features=(), available_service_keys=None,
                                  available_service_catalog_ids=None,
                                  expected_package_version=None,
                                  authorization_binding_digest=None):
        """Atomically create an account, its manager, package and service links.

        The signed-session CSRF token is checked by the route. The independent
        idempotency key makes browser retries safe, while request hashes prevent
        a key from being reused for a different customer payload.
        """
        import json
        actor = _text(actor, 200)
        if not isinstance(operation_key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", operation_key):
            raise ValueError("operation_key_invalid")
        account_name = _text(values.get("account_name"))
        display_name = _text(values.get("display_name"))
        email = _email(values.get("email", ""))
        package_id = values.get("package_id", "")
        custom_name = values.get("custom_package_name", "")
        capabilities = self._available_capabilities(
            values.get("capabilities", []), available_capabilities)
        requested_defaults = values.get("default_permissions")
        if requested_defaults is not None and not isinstance(requested_defaults, (list, tuple)):
            raise ValueError("package_definition_invalid")
        requested_defaults = (None if requested_defaults is None else
                              sorted({self._capability(item) for item in requested_defaults}))
        features = self._available_features(values.get("features", []), available_features)
        if not isinstance(package_id, str) or len(package_id) > 64:
            raise ValueError("record_not_available")
        if (expected_package_version is not None
                and (type(expected_package_version) is not int
                     or not 1 <= expected_package_version <= 1_000_000)):
            raise ValueError("package_version_invalid")
        if (authorization_binding_digest is not None
                and (not isinstance(authorization_binding_digest, str)
                     or not re.fullmatch(r"[0-9a-f]{64}", authorization_binding_digest))):
            raise ValueError("authorization_binding_invalid")
        if not isinstance(custom_name, str):
            raise ValueError("package_name_invalid")
        custom_name = _text(custom_name) if not package_id else ""
        service_ids = values.get("service_ids", [])
        if not isinstance(service_ids, (list, tuple)) or len(service_ids) > 30:
            raise ValueError("service_selection_invalid")
        service_ids = sorted({_text(item, 64) for item in service_ids})
        service_ids = self._normalize_service_catalog_ids(service_ids, available_service_catalog_ids)
        new_service = values.get("new_service") or None
        if new_service is not None:
            if not isinstance(new_service, dict):
                raise ValueError("service_invalid")
            new_service = {
                "name": _text(new_service.get("name")),
                "service_type": _text(new_service.get("service_type"), 80),
                "plugin_id": _optional_text(new_service.get("plugin_id") or "", 80) or None,
                "reference": _optional_text(new_service.get("reference") or "", 254),
            }
            if new_service["plugin_id"] and not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", new_service["plugin_id"]):
                raise ValueError("plugin_id_invalid")
        if package_id and features:
            raise ValueError("package_selection_conflict")
        request_body = {
            "account_name": account_name, "display_name": display_name, "email": email,
            "package_id": package_id or None, "custom_package_name": custom_name or None,
            "capabilities": capabilities if not package_id else [],
            "default_permissions": requested_defaults,
            "features": features if not package_id else [],
            "service_ids": service_ids, "new_service": new_service,
        }
        if expected_package_version is not None:
            request_body["expected_package_version"] = expected_package_version
        if authorization_binding_digest is not None:
            request_body["authorization_binding_digest"] = authorization_binding_digest
        canonical = json.dumps(request_body, sort_keys=True, separators=(",", ":"))
        request_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        now = _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            existing_operation = db.execute(
                "SELECT actor_id,request_hash,result_json FROM core_admin_operations WHERE operation_key=?",
                (operation_key,)).fetchone()
            if existing_operation:
                if existing_operation["actor_id"] != actor or existing_operation["request_hash"] != request_hash:
                    raise ValueError("operation_key_conflict")
                result = json.loads(existing_operation["result_json"])
                result["replayed"] = True
                db.commit()
                result.pop("_core_authorization_binding_digest", None)
                return result

            account_id = "acc_" + uuid4().hex
            db.execute("INSERT INTO core_accounts(id,name,status,created_at,updated_at) VALUES(?,?,'active',?,?)",
                       (account_id, account_name, now, now))
            user = db.execute("SELECT id,role,status FROM core_users WHERE email=? COLLATE NOCASE",
                              (email,)).fetchone()
            if user:
                if user["role"] != "client":
                    raise ValueError("email_already_registered")
                if user["status"] == "disabled":
                    raise ValueError("user_recovery_required")
                user_id, user_status = user["id"], user["status"]
            else:
                user_id, user_status = "usr_" + uuid4().hex, "pending"
                db.execute("""INSERT INTO core_users
                  (id,username,display_name,email,role,local_admin_id,status,created_at,updated_at)
                  VALUES(?,NULL,?,?, 'client',NULL,'pending',?,?)""",
                  (user_id, display_name, email, now, now))
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'user.created','user',?)",
                           (now, actor, user_id))
            db.execute("INSERT INTO core_memberships VALUES(?,?, 'manager',?)",
                       (user_id, account_id, now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'account.created','account',?)",
                       (now, actor, account_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'membership.created','membership',?)",
                       (now, actor, user_id + ":" + account_id))

            if package_id:
                package = db.execute("""SELECT p.status,p.name,v.version,v.definition_json
                    FROM core_packages p JOIN core_package_versions v ON v.package_id=p.id
                    WHERE p.id=? ORDER BY v.version DESC LIMIT 1""", (package_id,)).fetchone()
                if package is None or package["status"] != "active":
                    raise ValueError("record_not_available")
                selected_package_id, version = package_id, package["version"]
                if (expected_package_version is not None
                        and expected_package_version != version):
                    raise ValueError("package_version_changed")
                package_definition = json.loads(package["definition_json"])
                package_ceiling = [row[0] for row in db.execute(
                    "SELECT capability FROM core_package_entitlements "
                    "WHERE package_id=? AND package_version=? AND resource_type='*'",
                    (package_id, version))]
                if requested_defaults is None:
                    requested_defaults = package_definition.get("default_permissions", [])
                default_permissions = self._customer_default_permissions(
                    requested_defaults, package_ceiling, available_capabilities)
                role_defaults = self._normalize_permission_defaults(
                    package_definition.get("permission_defaults", {
                        "manager": package_definition.get("default_permissions", []),
                        "member": []}), package_ceiling, available_capabilities)
                default_permissions = self._customer_default_permissions(
                    sorted(set(default_permissions) | set(role_defaults["manager"])),
                    package_ceiling, available_capabilities)
                default_service_keys = self._package_services(
                    package_definition.get("default_service_keys", []), db, available_service_keys)
                package_service_ids = self._service_ids_for_package_definition(db, package_definition)
                contract_terms = self._package_contract_terms(
                    values.get("contract_terms", package_definition.get("contract_terms", {})))
                required_quota = package_definition.get("contract_terms", {}).get("storage_quota")
                selected_quota = contract_terms.get("storage_quota")
                if (isinstance(required_quota, dict)
                        and required_quota.get("mode") == "custom_per_account"
                        and not (isinstance(selected_quota, dict)
                                 and selected_quota.get("mode") == "monitoring_only"
                                 and type(selected_quota.get("bytes")) is int)):
                    raise ValueError("account_quota_required")
                service_ids_were_supplied = "service_ids" in values
                if not service_ids_were_supplied:
                    service_ids = []
            else:
                default_permissions = self._customer_default_permissions(
                    requested_defaults or (), capabilities, available_capabilities)
                default_service_keys = self._package_services(
                    values.get("default_service_keys", []), db, available_service_keys)
                contract_terms = self._package_contract_terms(values.get("contract_terms", {}))
                package_service_ids = []
                definition = json.dumps({"capabilities": capabilities, "features": features,
                                         "default_permissions": default_permissions,
                                         "default_service_keys": default_service_keys,
                                         "permission_defaults": {"manager": default_permissions,
                                                                  "member": []},
                                         "contract_terms": contract_terms}, sort_keys=True,
                                        separators=(",", ":"))
                reusable = db.execute("""SELECT p.id,p.status,v.version,v.definition_json
                    FROM core_packages p JOIN core_package_versions v ON v.package_id=p.id
                    WHERE p.name=? COLLATE NOCASE ORDER BY v.version DESC LIMIT 1""",
                    (custom_name,)).fetchone()
                if reusable:
                    if reusable["status"] != "active" or reusable["definition_json"] != definition:
                        raise ValueError("package_name_already_exists")
                    selected_package_id, version = reusable["id"], reusable["version"]
                else:
                    selected_package_id, version = "pkg_" + uuid4().hex, 1
                    db.execute("INSERT INTO core_packages VALUES(?,?,?,'active',?,?)",
                               (selected_package_id, custom_name, "Pacote personalizado da conta " + account_name,
                                now, now))
                    db.execute("INSERT INTO core_package_versions VALUES(?,1,?,?,?)",
                               (selected_package_id, definition, actor, now))
                    db.executemany("INSERT INTO core_package_entitlements VALUES(?,1,?,'*',?)",
                                   [(selected_package_id, cap, now) for cap in capabilities])
                    db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'package.created','package',?)",
                               (now, actor, selected_package_id))
            assignment_id = "ap_" + uuid4().hex
            db.execute("INSERT INTO core_account_packages VALUES(?,?,?,?,'active',?,NULL,?,?)",
                       (assignment_id, account_id, selected_package_id, version, now, actor, now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'package.assigned','account_package',?)",
                       (now, actor, assignment_id))
            if package_service_ids:
                self._sync_package_services_db(db, actor, assignment_id, account_id,
                    selected_package_id, version, package_service_ids, active=True, now=now)

            # Defaults are explicit grants to this account's initial manager,
            # bounded by the exact immutable package version. Package edits do
            # not mutate existing assignments or grants.
            for capability in default_permissions:
                table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
                db.execute(f"""INSERT INTO {table}
                    (user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at)
                    VALUES(?,?,?,'*',?,?,NULL)""",
                    (user_id, account_id, capability, actor, now))
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'permission.granted','permission',?)",
                           (now, actor, user_id + ":" + account_id + ":" + capability))

            linked_service_ids = []
            for catalog_id in (set(service_ids) - set(package_service_ids)):
                catalog = db.execute("SELECT id FROM core_service_catalog WHERE id=? AND status='active'",
                                     (catalog_id,)).fetchone()
                if catalog is None:
                    raise ValueError("service_not_available")
                linked_service_ids.append(catalog_id)
            if new_service:
                catalog_id = "sc_" + uuid4().hex
                service_key = "custom-" + uuid4().hex
                db.execute("""INSERT INTO core_service_catalog
                  (id,service_key,name,service_type,plugin_id,status,description,created_by,created_at,updated_at)
                  VALUES(?,?,?,?,?,'active','',?,?,?)""",
                  (catalog_id, service_key, new_service["name"], new_service["service_type"],
                   new_service["plugin_id"], actor, now, now))
                linked_service_ids.append(catalog_id)
            for catalog_id in linked_service_ids:
                catalog = db.execute("SELECT * FROM core_service_catalog WHERE id=?", (catalog_id,)).fetchone()
                association_id = "svc_" + uuid4().hex
                reference = new_service["reference"] if new_service and catalog_id == linked_service_ids[-1] else ""
                db.execute("""INSERT INTO core_account_services
                  (id,account_id,name,service_type,status,plugin_id,reference,created_by,created_at,updated_at,catalog_service_id)
                  VALUES(?,?,?,?, 'unprovisioned',?,?,?,?,?,?)""",
                  (association_id, account_id, catalog["name"], catalog["service_type"],
                   catalog["plugin_id"], reference, actor, now, now, catalog_id))
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'service.associated','account_service',?)",
                           (now, actor, association_id))
            result = {"account_id": account_id, "account_name": account_name,
                      "user_id": user_id,
                      "user_status": user_status, "package_id": selected_package_id,
                      "package_name": (package["name"] if package_id else custom_name),
                      "package_version": version, "assignment_id": assignment_id,
                      "service_catalog_ids": sorted(set(linked_service_ids) | set(package_service_ids)),
                      "default_permissions": default_permissions,
                      "contract_terms": contract_terms, "replayed": False}
            if authorization_binding_digest is not None:
                result["_core_authorization_binding_digest"] = authorization_binding_digest
            db.execute("INSERT INTO core_admin_operations VALUES(?,?,?,?,?)",
                       (operation_key, actor, request_hash,
                        json.dumps(result, sort_keys=True, separators=(",", ":")), now))
            db.commit()
            result.pop("_core_authorization_binding_digest", None)
            return result
        except sqlite3.IntegrityError as exc:
            db.rollback()
            detail = str(exc)
            if "core_users.email" in detail:
                raise ValueError("email_already_registered") from exc
            if "core_packages.name" in detail:
                raise ValueError("package_name_already_exists") from exc
            if "core_account_services_catalog_unique" in detail:
                raise ValueError("service_already_associated") from exc
            raise ValueError("conflict_or_reference_invalid") from exc
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def update_membership_role(self, actor, user_id, account_id, role):
        actor, user_id, account_id = _text(actor, 200), _text(user_id, 64), _text(account_id, 64)
        if role not in {"member", "manager"}:
            raise ValueError("role_invalid")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("""SELECT m.role,u.status FROM core_memberships m
                JOIN core_users u ON u.id=m.user_id JOIN core_accounts a ON a.id=m.account_id
                WHERE m.user_id=? AND m.account_id=? AND a.status='active'""",
                (user_id, account_id)).fetchone()
            if current is None:
                raise ValueError("record_not_found")
            if current["role"] == "manager" and role != "manager" and current["status"] == "active":
                other = db.execute("""SELECT COUNT(*) FROM core_memberships m
                    JOIN core_users u ON u.id=m.user_id
                    WHERE m.account_id=? AND m.role='manager' AND u.status='active' AND m.user_id!=?""",
                    (account_id, user_id)).fetchone()[0]
                if not other:
                    raise ValueError("last_account_manager")
            db.execute("UPDATE core_memberships SET role=? WHERE user_id=? AND account_id=?",
                       (role, user_id, account_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'membership.role_updated','membership',?)",
                       (now, actor, user_id + ":" + account_id))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def create_service_catalog_entry(self, actor, name, service_type, *, plugin_id=None,
                                     description="", service_key=None):
        actor, name, service_type = _text(actor,200), _text(name), _text(service_type,80)
        plugin_id = _optional_text(plugin_id or "", 80) or None
        if plugin_id and not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", plugin_id):
            raise ValueError("plugin_id_invalid")
        description = _optional_text(description, 1000, multiline=True)
        if service_key is not None:
            service_key = _text(service_key, 128)
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}\.[a-z][a-z0-9_.-]{0,63}", service_key):
                raise ValueError("service_key_invalid")
            key = service_key
        else:
            key = "custom-" + uuid4().hex
        now, service_id = _now(), "sc_" + uuid4().hex
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO core_service_catalog VALUES(?,?,?,?,?,'active',?,?,?,?)",
                       (service_id,key,name,service_type,plugin_id,description,actor,now,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'service.catalog_created','service_catalog',?)",
                       (now,actor,service_id))
            db.commit(); return service_id
        except sqlite3.IntegrityError as exc:
            db.rollback(); raise ValueError("service_catalog_conflict") from exc
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def update_service_catalog_entry(self, actor, service_id, values):
        actor, service_id = _text(actor,200), _text(service_id,64)
        name, service_type = _text(values.get("name")), _text(values.get("service_type"),80)
        plugin_id = _optional_text(values.get("plugin_id") or "",80) or None
        if plugin_id and not re.fullmatch(r"[a-z][a-z0-9-]{0,62}",plugin_id):
            raise ValueError("plugin_id_invalid")
        description = _optional_text(values.get("description", ""),1000,multiline=True)
        status = values.get("status")
        if status is not None and status not in {"active", "inactive"}:
            raise ValueError("service_state_invalid")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("UPDATE core_service_catalog SET name=?,service_type=?,plugin_id=?,description=?,status=COALESCE(?,status),updated_at=? WHERE id=?",
                                 (name,service_type,plugin_id,description,status,now,service_id)).rowcount
            if not changed:
                raise ValueError("record_not_found")
            db.execute("UPDATE core_account_services SET name=?,service_type=?,plugin_id=?,updated_at=? WHERE catalog_service_id=?",
                       (name,service_type,plugin_id,now,service_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'service.catalog_updated','service_catalog',?)",
                       (now,actor,service_id))
            db.commit()
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def set_service_catalog_status(self, actor, service_id, status):
        if status not in {"active", "inactive"}:
            raise ValueError("service_state_invalid")
        actor, service_id, now = _text(actor,200), _text(service_id,64), _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("UPDATE core_service_catalog SET status=?,updated_at=? WHERE id=?",
                                 (status,now,service_id)).rowcount
            if not changed:
                raise ValueError("record_not_found")
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,?,'service_catalog',?)",
                       (now,actor,"service.catalog_"+status,service_id))
            db.commit()
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def associate_catalog_service(self, actor, account_id, service_id, *, reference="",
                                  require_test_account=False):
        actor, account_id, service_id = _text(actor,200), _text(account_id,64), _text(service_id,64)
        reference = _optional_text(reference,254)
        now, association_id, db = _now(), "svc_"+uuid4().hex, self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if require_test_account:
                self._require_dev_test_users(db)
            account = db.execute("SELECT status,is_test FROM core_accounts WHERE id=?",
                                 (account_id,)).fetchone()
            service = db.execute("SELECT * FROM core_service_catalog WHERE id=? AND status='active'",
                                 (service_id,)).fetchone()
            if (not account or account["status"] != "active" or not service
                    or (require_test_account and account["is_test"] != 1)):
                raise ValueError("record_not_available")
            db.execute("""INSERT INTO core_account_services
              (id,account_id,name,service_type,status,plugin_id,reference,created_by,created_at,updated_at,catalog_service_id)
              VALUES(?,?,?,?,'unprovisioned',?,?,?,?,?,?)""",
              (association_id,account_id,service["name"],service["service_type"],
               service["plugin_id"],reference,actor,now,now,service_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'service.associated','account_service',?)",
                       (now,actor,association_id))
            db.commit(); return association_id
        except sqlite3.IntegrityError as exc:
            db.rollback(); raise ValueError("service_already_associated") from exc
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def update_account_service(self, actor, association_id, values):
        actor, association_id = _text(actor,200), _text(association_id,64)
        allowed_statuses = {"linked", "unprovisioned", "active", "suspended", "ended"}
        status = values.get("status")
        if status not in allowed_statuses:
            raise ValueError("service_state_invalid")
        reference = _optional_text(values.get("reference", ""),254)
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("UPDATE core_account_services SET status=?,reference=?,updated_at=? WHERE id=?",
                                 (status,reference,now,association_id)).rowcount
            if not changed:
                raise ValueError("record_not_found")
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'service.association_updated','account_service',?)",
                       (now,actor,association_id))
            db.commit()
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def remove_account_service(self, actor, association_id, *, require_test_account=False):
        actor, association_id, now = _text(actor,200), _text(association_id,64), _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if require_test_account:
                self._require_dev_test_users(db)
            row = db.execute("SELECT s.id,a.is_test FROM core_account_services s JOIN core_accounts a "
                             "ON a.id=s.account_id WHERE s.id=?",
                             (association_id,)).fetchone()
            if row is None or (require_test_account and row["is_test"] != 1):
                raise ValueError("record_not_found")
            db.execute("DELETE FROM core_account_services WHERE id=?", (association_id,))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'service.disassociated','account_service',?)",
                       (now,actor,association_id))
            db.commit()
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def deactivate_package(self, actor, package_id):
        actor, package_id, now = _text(actor,200), _text(package_id,64), _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("UPDATE core_packages SET status='inactive',updated_at=? WHERE id=? AND status='active'",
                                 (now,package_id)).rowcount
            if not changed:
                raise ValueError("record_not_available")
            assignments = db.execute("SELECT ap.id,ap.account_id,ap.package_version FROM core_account_packages ap "
                                     "WHERE ap.package_id=? AND ap.status='active'", (package_id,)).fetchall()
            for assignment in assignments:
                definition_row = db.execute("SELECT definition_json FROM core_package_versions "
                    "WHERE package_id=? AND version=?", (package_id, assignment["package_version"])).fetchone()
                service_ids = self._service_ids_for_package_definition(
                    db, self._package_definition(definition_row["definition_json"]))
                self._sync_package_services_db(db, actor, assignment["id"], assignment["account_id"],
                    package_id, assignment["package_version"], service_ids, active=False, now=now)
            db.execute("UPDATE core_account_packages SET status='suspended' WHERE package_id=? AND status='active'",
                       (package_id,))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'package.deactivated','package',?)",
                       (now,actor,package_id))
            db.commit()
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def update_package_assignment_status(self, actor, assignment_id, status, *,
                                         require_test_account=False):
        if status not in {"active", "suspended", "ended"}:
            raise ValueError("package_assignment_state_invalid")
        actor, assignment_id, now = _text(actor,200), _text(assignment_id,64), _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if require_test_account:
                self._require_dev_test_users(db)
            account = db.execute("SELECT a.is_test,ap.account_id,ap.package_id,ap.package_version,ap.status "
                                 "FROM core_account_packages ap JOIN core_accounts a "
                                 "ON a.id=ap.account_id WHERE ap.id=?", (assignment_id,)).fetchone()
            if account is None:
                raise ValueError("record_not_found")
            if require_test_account and (account is None or account["is_test"] != 1):
                raise ValueError("test_account_required")
            if status == "active" and not db.execute(
                    "SELECT 1 FROM core_packages WHERE id=? AND status='active'", (account["package_id"],)).fetchone():
                raise ValueError("record_not_available")
            definition_row = db.execute("SELECT definition_json FROM core_package_versions "
                "WHERE package_id=? AND version=?", (account["package_id"], account["package_version"])).fetchone()
            service_ids = self._service_ids_for_package_definition(
                db, self._package_definition(definition_row["definition_json"]))
            changed = db.execute("UPDATE core_account_packages SET status=? WHERE id=?",
                                 (status,assignment_id)).rowcount
            if not changed:
                raise ValueError("record_not_found")
            self._sync_package_services_db(db, actor, assignment_id, account["account_id"],
                account["package_id"], account["package_version"], service_ids,
                active=status == "active", now=now)
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,?,'account_package',?)",
                       (now,actor,"package.assignment_"+status,assignment_id))
            db.commit()
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def duplicate_package(self, actor, package_id, new_name):
        import json
        actor, package_id, new_name = _text(actor,200), _text(package_id,64), _text(new_name)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT p.description,v.definition_json FROM core_packages p
                JOIN core_package_versions v ON v.package_id=p.id
                WHERE p.id=? ORDER BY v.version DESC LIMIT 1""", (package_id,)).fetchone()
            if row is None:
                raise ValueError("record_not_found")
            package_id_new, now = "pkg_"+uuid4().hex, _now()
            db.execute("INSERT INTO core_packages VALUES(?,?,?,'active',?,?)",
                       (package_id_new,new_name,row["description"],now,now))
            db.execute("INSERT INTO core_package_versions VALUES(?,1,?,?,?)",
                       (package_id_new,row["definition_json"],actor,now))
            capabilities = __import__("json").loads(row["definition_json"]).get("capabilities", [])
            db.executemany("INSERT INTO core_package_entitlements VALUES(?,1,?,'*',?)",
                           [(package_id_new,cap,now) for cap in capabilities])
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'package.duplicated','package',?)",
                       (now,actor,package_id+":"+package_id_new))
            db.commit(); return package_id_new
        except sqlite3.IntegrityError as exc:
            db.rollback(); raise ValueError("package_name_already_exists") from exc
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def update_package(self, actor, package_id, name, description, capabilities, *,
                       features=(), service_limits=None,
                       available_capabilities=None, available_features=None,
                       default_permissions=None, default_service_keys=None,
                       contract_terms=None, available_service_keys=None,
                       service_catalog_ids=None,
                       permission_defaults=None,
                       available_service_catalog_ids=None):
        actor, package_id, name = _text(actor,200), _text(package_id,64), _text(name)
        description = _optional_text(description,1000,multiline=True)
        capabilities = self._available_capabilities(capabilities,available_capabilities)
        features = self._available_features(features,available_features)
        db, now = self._connect(), _now()
        try:
            db.execute("BEGIN IMMEDIATE")
            package = db.execute("SELECT status FROM core_packages WHERE id=?",(package_id,)).fetchone()
            if package is None or package["status"] != "active":
                raise ValueError("record_not_available")
            current = db.execute("SELECT MAX(version) FROM core_package_versions WHERE package_id=?",
                                 (package_id,)).fetchone()[0]
            if current is None:
                raise ValueError("record_not_found")
            latest = db.execute("SELECT definition_json FROM core_package_versions WHERE package_id=? AND version=?",
                                (package_id,current)).fetchone()[0]
            try:
                latest_definition = __import__("json").loads(latest)
            except (TypeError, ValueError):
                latest_definition = {}
            if service_limits is None:
                service_limits = latest_definition.get("service_limits", {})
            if default_permissions is None:
                default_permissions = latest_definition.get("default_permissions", [])
            if default_service_keys is None:
                default_service_keys = latest_definition.get("default_service_keys", [])
            if contract_terms is None:
                contract_terms = latest_definition.get("contract_terms", {})
            if service_catalog_ids is None:
                service_catalog_ids = latest_definition.get("service_catalog_ids", [])
            service_catalog_ids = self._normalize_service_catalog_ids(
                service_catalog_ids, available_service_catalog_ids)
            if permission_defaults is None:
                permission_defaults = latest_definition.get(
                    "permission_defaults", {"manager": [], "member": []})
            permission_defaults = self._normalize_permission_defaults(
                permission_defaults, capabilities, available_capabilities)
            from .service_entitlements import normalize_service_limits
            defaults = self._customer_default_permissions(
                default_permissions, capabilities, available_capabilities)
            service_keys = self._package_services(default_service_keys, db, available_service_keys)
            terms = self._package_contract_terms(contract_terms)
            definition = __import__("json").dumps({
                "capabilities":capabilities,"features":features,
                "service_limits":normalize_service_limits(service_limits),
                "default_permissions":defaults,
                "default_service_keys":service_keys,
                "contract_terms":terms,
                "service_catalog_ids":service_catalog_ids,
                "permission_defaults":permission_defaults},
                sort_keys=True,separators=(",",":"))
            db.execute("UPDATE core_packages SET name=?,description=?,updated_at=? WHERE id=?",
                       (name,description,now,package_id))
            if latest != definition:
                version = current + 1
                self._validate_catalog_services_db(db, service_catalog_ids)
                db.execute("INSERT INTO core_package_versions VALUES(?,?,?,?,?)",
                           (package_id,version,definition,actor,now))
                db.executemany("INSERT INTO core_package_entitlements VALUES(?,?,?,?,?)",
                               [(package_id,version,cap,"*",now) for cap in capabilities])
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'package.version_created','package',?)",
                           (now,actor,package_id+":"+str(version)))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'package.updated','package',?)",
                       (now,actor,package_id))
            db.commit(); return (current + 1) if latest != definition else current
        except sqlite3.IntegrityError as exc:
            db.rollback(); raise ValueError("package_name_already_exists") from exc
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def client_services(self, user_id, account_id):
        """Return only services attached to the client's current active account."""
        db = self._connect()
        try:
            if not db.execute("""SELECT 1 FROM core_users u JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id WHERE u.id=? AND u.role='client'
                AND u.status='active' AND m.account_id=? AND a.status='active'""",
                (user_id,account_id)).fetchone():
                return None
            return [dict(row) for row in db.execute("""SELECT s.id,s.name,s.service_type,s.status,
                s.plugin_id,s.reference,c.status AS catalog_status,c.description
                FROM core_account_services s LEFT JOIN core_service_catalog c ON c.id=s.catalog_service_id
                WHERE s.account_id=? ORDER BY s.name COLLATE NOCASE""",(account_id,))]
        finally:
            db.close()

    def resource_service_is_active(self, account_id, service_id, plugin_id):
        """Bind a resource write to an active account service owned by its plugin."""
        if plugin_id == "core" and service_id == "core.server_inventory":
            db = self._connect()
            try:
                return db.execute("""SELECT 1 FROM core_servers s JOIN core_accounts a
                    ON a.id=s.account_id WHERE s.account_id=? AND a.status='active' LIMIT 1""",
                    (account_id,)).fetchone() is not None
            finally:
                db.close()
        if not all(isinstance(value, str) and value for value in
                   (account_id, service_id, plugin_id)):
            return False
        db = self._connect()
        try:
            return db.execute("""SELECT 1 FROM core_account_services s
                JOIN core_service_catalog c ON c.id=s.catalog_service_id
                JOIN core_accounts a ON a.id=s.account_id
                WHERE s.id=? AND s.account_id=? AND s.plugin_id=? AND s.status='active'
                  AND c.plugin_id=? AND c.status='active' AND a.status='active'""",
                (service_id, account_id, plugin_id, plugin_id)).fetchone() is not None
        finally:
            db.close()

    def resource_service_id_for_key(self, account_id, service_key, plugin_id):
        """Resolve one active host-owned service association for a plugin event.

        Background plugin events have no browser context from which to resolve
        an association ID. The service key comes from the validated manifest
        policy; return an ID only when the active account association is
        unambiguous. This projection is internal to the host.
        """
        if not all(isinstance(value, str) and value for value in
                   (account_id, plugin_id, service_key)):
            return None
        db = self._connect()
        try:
            rows = db.execute("""SELECT s.id FROM core_account_services s
                JOIN core_service_catalog c ON c.id=s.catalog_service_id
                JOIN core_accounts a ON a.id=s.account_id
                WHERE s.account_id=? AND s.plugin_id=? AND c.plugin_id=?
                  AND c.service_key=? AND s.status='active' AND c.status='active'
                  AND a.status='active' ORDER BY s.id LIMIT 2""",
                (account_id, plugin_id, plugin_id, service_key)).fetchall()
            return rows[0][0] if len(rows) == 1 else None
        finally:
            db.close()

    def available_service_id_for_key(self, account_id, service_key, plugin_id):
        """Resolve a service included in an account, even before physical provisioning."""
        if not all(isinstance(value, str) and value for value in
                   (account_id, plugin_id, service_key)):
            return None
        db = self._connect()
        try:
            rows = db.execute("""SELECT s.id FROM core_account_services s
                JOIN core_service_catalog c ON c.id=s.catalog_service_id
                JOIN core_accounts a ON a.id=s.account_id
                WHERE s.account_id=? AND s.plugin_id=? AND c.plugin_id=?
                  AND c.service_key=? AND s.status IN ('active','unprovisioned')
                  AND c.status='active' AND a.status='active'
                ORDER BY s.id LIMIT 2""",
                (account_id, plugin_id, plugin_id, service_key)).fetchall()
            return rows[0][0] if len(rows) == 1 else None
        finally:
            db.close()

    def account_service_is_available(self, account_id, service_id, plugin_id):
        """Check account service entitlement without implying a provisioned resource."""
        if not all(isinstance(value, str) and value for
                   value in (account_id, service_id, plugin_id)):
            return False
        db = self._connect()
        try:
            return db.execute("""SELECT 1 FROM core_account_services s
                JOIN core_service_catalog c ON c.id=s.catalog_service_id
                JOIN core_accounts a ON a.id=s.account_id
                WHERE s.id=? AND s.account_id=? AND s.plugin_id=?
                  AND s.status IN ('active','unprovisioned')
                  AND c.plugin_id=? AND c.status='active' AND a.status='active'""",
                (service_id, account_id, plugin_id, plugin_id)).fetchone() is not None
        finally:
            db.close()

    def service_limits_for_account(self, account_id, service_key):
        """Return conservative numeric ceilings from active assigned package versions."""
        import json
        from .service_entitlements import normalize_service_limits
        account_id, service_key = _text(account_id, 64), _text(service_key, 128)
        now, db = _now(), self._connect()
        try:
            rows = db.execute("""SELECT v.definition_json
                FROM core_account_packages ap
                JOIN core_packages p ON p.id=ap.package_id
                JOIN core_package_versions v
                  ON v.package_id=ap.package_id AND v.version=ap.package_version
                JOIN core_accounts a ON a.id=ap.account_id
                WHERE ap.account_id=? AND ap.status='active' AND p.status='active'
                  AND a.status='active' AND ap.starts_at<=?
                  AND (ap.ends_at IS NULL OR ap.ends_at>?)""",
                (account_id, now, now)).fetchall()
            result = {}
            for row in rows:
                try:
                    definition = json.loads(row["definition_json"])
                except (TypeError, ValueError):
                    raise ValueError("package_definition_invalid")
                limits = normalize_service_limits(definition.get("service_limits", {}))
                for key, candidate in limits.get(service_key, {}).items():
                    current = result.get(key)
                    if current is not None and current["unit"] != candidate["unit"]:
                        raise ValueError("package_limit_unit_conflict")
                    if current is None or candidate["value"] < current["value"]:
                        result[key] = candidate
            return result
        finally:
            db.close()

    def account_package_entitlements(self, account_id):
        """Project active package entitlements for one already-authorized account."""
        import json
        from .service_entitlements import normalize_service_limits
        account_id = _text(account_id, 64)
        now = _now()
        db = self._connect()
        try:
            rows = db.execute("""SELECT p.id AS package_id,p.name AS package_name,
                    ap.package_version,
                    v.definition_json
                FROM core_account_packages ap
                JOIN core_packages p ON p.id=ap.package_id
                JOIN core_package_versions v
                  ON v.package_id=ap.package_id AND v.version=ap.package_version
                JOIN core_accounts a ON a.id=ap.account_id
                WHERE ap.account_id=? AND ap.status='active' AND p.status='active'
                  AND a.status='active' AND ap.starts_at<=?
                  AND (ap.ends_at IS NULL OR ap.ends_at>?)
                ORDER BY p.name COLLATE NOCASE,ap.package_version""",
                (account_id, now, now)).fetchall()
            result = []
            for row in rows:
                try:
                    definition = json.loads(row["definition_json"])
                except (TypeError, ValueError):
                    raise ValueError("package_definition_invalid") from None
                entitlements = db.execute("""SELECT capability,resource_type
                    FROM core_package_entitlements WHERE package_id=? AND package_version=?
                    ORDER BY capability,resource_type""",
                    (row["package_id"], row["package_version"])).fetchall()
                result.append({
                    "package_name": row["package_name"],
                    "version": row["package_version"],
                    "entitlements": tuple({"capability": item["capability"],
                                           "resource_type": item["resource_type"]}
                                          for item in entitlements),
                    "features": tuple(sorted({value for value in
                        definition.get("features", []) if isinstance(value, str)})),
                    "service_limits": normalize_service_limits(
                        definition.get("service_limits", {})),
                })
            return tuple(result)
        finally:
            db.close()

    def account_is_active(self, account_id):
        """Minimal host-side existence check for authorized account context resolution."""
        if not isinstance(account_id, str) or not account_id:
            return False
        db = self._connect()
        try:
            return db.execute("SELECT 1 FROM core_accounts WHERE id=? AND status='active'",
                              (account_id,)).fetchone() is not None
        finally:
            db.close()

    def account_has_memberships(self, account_id):
        """Return whether any user membership is bound to an account.

        Platform-internal accounts must be isolated from client and user
        membership paths. Suspended memberships still count, so they cannot
        silently become active later and expose the internal ledger.
        """
        if not isinstance(account_id, str) or not account_id:
            return True
        db = self._connect()
        try:
            return db.execute(
                "SELECT 1 FROM core_memberships WHERE account_id=? LIMIT 1",
                (account_id,)).fetchone() is not None
        finally:
            db.close()

    def audit_customer_storage(self, actor_id, account_id, event):
        """Record quota and measurement changes in the existing MC-LOGS sink."""
        allowed = {
            "customer_storage.quota_updated",
            "customer_storage.measurement_recorded",
            "customer_storage.measurement_requested",
            "customer_storage.measurement_failed",
        }
        if (not isinstance(actor_id, str) or not actor_id or len(actor_id) > 200
                or not isinstance(account_id, str) or not account_id or len(account_id) > 160
                or event not in allowed):
            raise ValueError("customer_storage_audit_invalid")
        db = self._connect()
        try:
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?,?,?,?)",
                       (_now(), actor_id, event, "account", account_id))
        finally:
            db.close()

    def resource_registry_servers_for_account(self, account_id):
        """Read-only source-of-truth projection; deliberately omits endpoints and notes."""
        db = self._connect()
        try:
            return tuple(dict(row) for row in db.execute("""SELECT s.id,s.account_id,s.name
                FROM core_servers s JOIN core_accounts a ON a.id=s.account_id
                WHERE s.account_id=? AND a.status='active' ORDER BY s.id""",
                (account_id,)).fetchall())
        finally:
            db.close()

    def resource_services_for_account(self, account_id):
        """Safe service projection for the server-derived active account."""
        db = self._connect()
        try:
            return tuple(dict(row) for row in db.execute("""SELECT s.id,s.name,s.service_type,
                s.status,s.plugin_id,s.catalog_service_id,c.service_key,c.status AS catalog_status,
                c.description FROM core_account_services s
                JOIN core_service_catalog c ON c.id=s.catalog_service_id
                JOIN core_accounts a ON a.id=s.account_id
                WHERE s.account_id=? AND s.status IN ('active','unprovisioned') AND c.status='active'
                  AND a.status='active' ORDER BY s.name COLLATE NOCASE""",
                (account_id,)).fetchall())
        finally:
            db.close()

    def active_accounts_for_plugin_admin(self):
        """Minimal account projection; caller must enforce Superadmin authorization."""
        db = self._connect()
        try:
            return tuple(dict(row) for row in db.execute(
                "SELECT id,name FROM core_accounts WHERE status='active' ORDER BY name COLLATE NOCASE,id"
            ).fetchall())
        finally:
            db.close()

    def active_account_summary(self, account_id):
        """Resolve one active account by ID; caller must enforce authorization."""
        account_id = _text(account_id, 64)
        db = self._connect()
        try:
            row = db.execute(
                "SELECT id,name FROM core_accounts WHERE id=? AND status='active'",
                (account_id,)).fetchone()
            return dict(row) if row is not None else None
        finally:
            db.close()

    def account_target_revision(self, account_id):
        """Return the live revision used by Core account confirmation targets."""
        if not isinstance(account_id, str) or not account_id:
            return None
        db = self._connect()
        try:
            row = db.execute("SELECT updated_at FROM core_accounts "
                             "WHERE id=? AND status='active'", (account_id,)).fetchone()
            return row["updated_at"] if row is not None else None
        finally:
            db.close()

    def resource_service_revision(self, account_id, service_id, plugin_id):
        """Stable live revision for a particular active provider service binding."""
        if not all(isinstance(value, str) and value
                   for value in (account_id, service_id, plugin_id)):
            return None
        db = self._connect()
        try:
            row = db.execute("""SELECT s.id,s.account_id,s.plugin_id,s.status,
                    s.catalog_service_id,s.updated_at,c.service_key,c.status AS catalog_status,
                    c.updated_at AS catalog_updated_at
                FROM core_account_services s
                JOIN core_service_catalog c ON c.id=s.catalog_service_id
                JOIN core_accounts a ON a.id=s.account_id
                WHERE s.id=? AND s.account_id=? AND s.plugin_id=?
                  AND s.status='active' AND c.plugin_id=? AND c.status='active'
                  AND a.status='active'""",
                (service_id, account_id, plugin_id, plugin_id)).fetchone()
            if row is None:
                return None
            material = __import__("json").dumps(
                tuple(row), ensure_ascii=True, separators=(",", ":")).encode("utf-8")
            return hashlib.sha256(material).hexdigest()
        finally:
            db.close()

    def active_account_matches_exact(self, name):
        """Return at most two exact active-name matches for a Core-owned lookup."""
        if (not isinstance(name, str) or not name or len(name) > 160
                or name != name.strip()):
            return ()
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT id,name FROM core_accounts "
                "WHERE status='active' AND name=? ORDER BY id LIMIT 2", (name,)).fetchall()
            return tuple(dict(row) for row in rows)
        finally:
            db.close()

    def active_account_target_summary(self, account_id):
        """Resolve one active account for a Core confirmation target, never a list."""
        if not isinstance(account_id, str) or not account_id or len(account_id) > 256:
            return None
        db = self._connect()
        try:
            row = db.execute("SELECT id,name,updated_at FROM core_accounts "
                             "WHERE id=? AND status='active' LIMIT 1",
                             (account_id,)).fetchone()
            if row is None:
                return None
            return {"id": row["id"], "name": row["name"],
                    "revision": row["updated_at"]}
        finally:
            db.close()

    def notification_recipients(self, account_id, permission, *, admin_recipients=None):
        """Resolve current authorized recipients inside the host, never for plugins.

        Clients must have an active membership and the current effective grant
        (including package ceilings and explicit denies). Legacy policies include
        both authorized clients and active Superadmins. Explicit ``none`` selects
        authorized clients only; ``active_superadmins`` selects that host-owned
        audience only.
        """
        if admin_recipients not in {None, "active_superadmins", "none"}:
            raise ValueError("notification_admin_audience_invalid")
        account_id = _text(account_id, 64)
        permission = self._capability(permission)
        db = self._connect()
        try:
            if not db.execute("SELECT 1 FROM core_accounts WHERE id=? AND status='active'",
                              (account_id,)).fetchone():
                return ()
            clients = tuple(dict(row) for row in db.execute("""SELECT DISTINCT u.id,
                u.email,u.status,u.role FROM core_users u JOIN core_memberships m ON m.user_id=u.id
                WHERE m.account_id=? AND u.role='client' AND u.status='active'
                ORDER BY u.id""", (account_id,)).fetchall())
            admins = (() if admin_recipients == "none" else tuple(dict(row) for row in db.execute(
                """SELECT id,email,status,role FROM core_users
                WHERE role='superadmin' AND status='active' ORDER BY id""").fetchall()))
        finally:
            db.close()
        authorized = [item for item in clients
                      if self.has_permission(item["id"], account_id, permission)]
        if admin_recipients == "active_superadmins":
            return admins
        if admin_recipients == "none":
            return tuple(authorized)
        return tuple(authorized + list(admins))

    def notification_service_active(self, account_id, plugin_id, service_key, service_id=None):
        """Confirm an active account association for a plugin-declared service key."""
        if (not all(isinstance(value, str) and value for value in
                    (account_id, plugin_id, service_key))
                or (service_id is not None and (not isinstance(service_id, str) or not service_id))):
            return False
        db = self._connect()
        try:
            query = """SELECT 1 FROM core_account_services s
                JOIN core_service_catalog c ON c.id=s.catalog_service_id
                JOIN core_accounts a ON a.id=s.account_id
                WHERE s.account_id=? AND s.plugin_id=? AND c.plugin_id=?
                  AND c.service_key=? AND s.status='active' AND c.status='active'
                  AND a.status='active'"""
            params = [account_id, plugin_id, plugin_id, service_key]
            if service_id is not None:
                query += " AND s.id=?"
                params.append(service_id)
            query += " LIMIT 1"
            return db.execute(query, tuple(params)).fetchone() is not None
        finally:
            db.close()

    def create_account_service(self, actor, account_id, name, service_type, *, status="unprovisioned", plugin_id=None, reference=""):
        actor,account_id,name,service_type=_text(actor,200),_text(account_id,64),_text(name),_text(service_type,80)
        if status not in {"linked","unprovisioned"}: raise ValueError("service_state_invalid")
        plugin_id=_optional_text(plugin_id or "",80) or None
        reference=_optional_text(reference,254)
        service,now="svc_"+uuid4().hex,_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM core_accounts WHERE id=? AND status='active'",(account_id,)).fetchone(): raise ValueError("record_not_available")
            db.execute("INSERT INTO core_account_services(id,account_id,name,service_type,status,plugin_id,reference,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",(service,account_id,name,service_type,status,plugin_id,reference,actor,now,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'service.registered','service',?)",(now,actor,service))
            db.commit(); return service
        except Exception: db.rollback(); raise
        finally: db.close()

    def set_account_permission_override(self, actor, account_id, capability, resource_type, effect, reason):
        actor,account_id=_text(actor,200),_text(account_id,64)
        capability=AdministrationStore._capability(capability); resource_type=_text(resource_type,120)
        if effect not in {"allow","deny"}: raise ValueError("permission_effect_invalid")
        reason=_optional_text(reason,500)
        if not reason: raise ValueError("permission_reason_required")
        now=_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM core_accounts WHERE id=?",(account_id,)).fetchone(): raise ValueError("record_not_found")
            db.execute("INSERT INTO core_account_permission_overrides VALUES(?,?,?,?,?,?,?) ON CONFLICT(account_id,capability,resource_type) DO UPDATE SET effect=excluded.effect,reason=excluded.reason,changed_by=excluded.changed_by,changed_at=excluded.changed_at",(account_id,capability,resource_type,effect,reason,actor,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,?, 'permission_override',?)",(now,actor,"permission.override_"+effect,account_id+":"+capability+":"+resource_type))
            db.commit()
        except Exception: db.rollback(); raise
        finally: db.close()

    def set_account_classification(self, actor, account_id, classification):
        """Set an audited display classification without changing authorization."""
        actor, account_id = _text(actor, 200), _text(account_id, 64)
        if classification not in {"client", "laboratory"}:
            raise ValueError("account_classification_invalid")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM core_accounts WHERE id=?", (account_id,)).fetchone():
                raise ValueError("record_not_found")
            previous = db.execute(
                "SELECT classification FROM core_account_classifications WHERE account_id=?",
                (account_id,)).fetchone()
            db.execute("""INSERT INTO core_account_classifications
                (account_id,classification,changed_by,changed_at) VALUES(?,?,?,?)
                ON CONFLICT(account_id) DO UPDATE SET classification=excluded.classification,
                changed_by=excluded.changed_by,changed_at=excluded.changed_at""",
                (account_id, classification, actor, now))
            db.execute("""INSERT INTO core_admin_audit
                (occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,?,?,?)""",
                (now, actor, "account.classification_changed", "account", account_id))
            db.commit()
            return {"classification": classification,
                    "previous": previous["classification"] if previous else None,
                    "changed_at": now}
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def client_servers(self,user_id,account_id,resource_id=None):
        db=self._connect()
        try:
            if resource_id:
                row=db.execute("SELECT id,name,endpoint,notes FROM core_servers WHERE id=? AND account_id=?",(resource_id,account_id)).fetchone()
                return dict(row) if row else None
            return [dict(r) for r in db.execute("SELECT id,name,endpoint,notes FROM core_servers WHERE account_id=? ORDER BY name",(account_id,))]
        finally: db.close()

    def read_dashboard_pins(self, scope):
        values = (scope.principal, scope.context_id, scope.access_id)
        db = self._connect()
        try:
            config = db.execute("""SELECT configured FROM core_dashboard_preference_configs
                WHERE principal=? AND context_id=? AND access_id=?""", values).fetchone()
            rows = db.execute("""SELECT tool_path FROM core_dashboard_pins
                WHERE principal=? AND context_id=? AND access_id=? ORDER BY position""",
                values).fetchall()
            return config is not None and config[0] == 1, tuple(row[0] for row in rows)
        finally:
            db.close()

    def update_dashboard_pin(self, scope, path, action, visible_paths, default_paths):
        if action not in {"pin", "unpin", "reset"}:
            raise ValueError("invalid_pin_action")
        if action != "reset" and path not in set(visible_paths):
            raise PermissionError("tool_not_authorized")
        values = (scope.principal, scope.context_id, scope.access_id)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            config = db.execute("""SELECT configured FROM core_dashboard_preference_configs
                WHERE principal=? AND context_id=? AND access_id=?""", values).fetchone()
            if config is None:
                db.execute("INSERT INTO core_dashboard_preference_configs VALUES(?,?,?,0)", values)
                defaults = list(dict.fromkeys(p for p in default_paths if p in visible_paths))[:4]
                db.executemany("INSERT INTO core_dashboard_pins VALUES(?,?,?,?,?)",
                               [(*values, p, i) for i, p in enumerate(defaults)])
            if action == "reset":
                db.execute("DELETE FROM core_dashboard_pins WHERE principal=? AND context_id=? AND access_id=?", values)
                defaults = list(dict.fromkeys(p for p in default_paths if p in visible_paths))[:4]
                db.executemany("INSERT INTO core_dashboard_pins VALUES(?,?,?,?,?)",
                               [(*values, p, i) for i, p in enumerate(defaults)])
            elif action == "pin":
                db.execute("""INSERT OR IGNORE INTO core_dashboard_pins
                    (principal,context_id,access_id,tool_path,position)
                    VALUES(?,?,?,?,COALESCE((SELECT MAX(position)+1 FROM core_dashboard_pins
                    WHERE principal=? AND context_id=? AND access_id=?),0))""",
                    (*values, path, *values))
            else:
                db.execute("DELETE FROM core_dashboard_pins WHERE principal=? AND context_id=? AND access_id=? AND tool_path=?",
                           (*values, path))
            db.execute("UPDATE core_dashboard_preference_configs SET configured=1 WHERE principal=? AND context_id=? AND access_id=?",
                       values)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def mutate(self, actor, action, values):
        actor = _text(actor, 200)
        db = self._connect()
        now = _now()
        try:
            db.execute("BEGIN IMMEDIATE")
            result_id = None

            def require_active(table, record_id, *, user=False):
                # Table names are fixed at each call site, never browser input.
                columns = "status,role" if user else "status"
                row = db.execute(f"SELECT {columns} FROM {table} WHERE id=?",
                                 (record_id,)).fetchone()
                if row is None or (user and row["role"] != "client") or (row["status"] != "active" and
                                   not (user and row["status"] == "pending")):
                    raise ValueError("record_not_available")

            def require_test_scope(user_id, account_id):
                pair = db.execute("""SELECT u.is_test AS user_test,a.is_test AS account_test
                    FROM core_users u CROSS JOIN core_accounts a WHERE u.id=? AND a.id=?""",
                    (user_id, account_id)).fetchone()
                if pair is None:
                    raise ValueError("membership_required")
                if pair["user_test"] and (not pair["account_test"] or not self.dev_test_users_host_enabled
                                           or not self._dev_test_users_enabled_db(db)):
                    raise ValueError("test_identity_account_restricted")
                if pair["account_test"] and (not pair["user_test"] or not self.dev_test_users_host_enabled
                                              or not self._dev_test_users_enabled_db(db)):
                    raise ValueError("test_account_identity_restricted")

            entity_id = ""
            if action == "account_create":
                entity_id, name = "acc_"+uuid4().hex, _text(values.get("name"))
                db.execute("INSERT INTO core_accounts(id,name,status,created_at,updated_at) VALUES(?,?,'active',?,?)", (entity_id,name,now,now))
                entity, event = "account", "account.created"
            elif action in ("account_update", "account_disable"):
                entity_id = _text(values.get("id"), 64)
                if action == "account_update":
                    name = _text(values.get("name"))
                    cur = db.execute("UPDATE core_accounts SET name=?,updated_at=? WHERE id=?", (name,now,entity_id))
                    if "email_language" in values:
                        email_language = values.get("email_language")
                        if not isinstance(email_language, str) or email_language not in {"pt", "en"}:
                            raise ValueError("email_language_invalid")
                        db.execute("""INSERT INTO core_admin_settings
                            (setting_key,setting_value,updated_by,updated_at) VALUES(?,?,?,?)
                            ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,
                            updated_by=excluded.updated_by,updated_at=excluded.updated_at""",
                            (self._account_email_language_key(entity_id), email_language, actor, now))
                    event = "account.updated"
                else:
                    cur = db.execute("UPDATE core_accounts SET status='disabled',updated_at=? WHERE id=?", (now,entity_id))
                    event = "account.disabled"
                if cur.rowcount != 1: raise ValueError("record_not_found")
                entity = "account"
            elif action == "user_create":
                entity_id, display = "usr_"+uuid4().hex, _text(values.get("display_name"))
                email = _email(values.get("email", ""), required=True)
                db.execute("""INSERT INTO core_users
                    (id,username,display_name,email,role,local_admin_id,status,created_at,updated_at)
                    VALUES(?,NULL,?,?, 'client',NULL,'pending',?,?)""",
                    (entity_id,display,email,now,now))
                entity, event = "user", "user.created"
            elif action in ("user_update", "user_disable"):
                entity_id = _text(values.get("id"), 64)
                if action == "user_update":
                    display, email = _text(values.get("display_name")), _email(values.get("email", ""), required=True)
                    cur = db.execute("""UPDATE core_users SET display_name=?,email=?,updated_at=?
                        WHERE id=? AND role='client' AND local_admin_id IS NULL""",
                        (display,email,now,entity_id))
                    event = "user.updated"
                else:
                    user = db.execute("SELECT status,role,is_test FROM core_users WHERE id=?",
                                      (entity_id,)).fetchone()
                    if user is None or user["role"] != "client":
                        raise ValueError("record_not_found")
                    if user["is_test"]:
                        raise ValueError("dev_test_user_management_required")
                    if user["status"] == "active":
                        managed_accounts = db.execute("""SELECT m.account_id FROM core_memberships m
                            JOIN core_accounts a ON a.id=m.account_id
                            LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                            WHERE m.user_id=? AND m.role='manager' AND a.status='active'
                              AND COALESCE(ma.status,'active')='active'""",
                            (entity_id,)).fetchall()
                        for managed in managed_accounts:
                            other_managers = db.execute("""SELECT COUNT(*) FROM core_memberships m
                                JOIN core_users u ON u.id=m.user_id
                                LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                                WHERE m.account_id=? AND m.role='manager' AND u.status='active'
                                  AND u.id!=? AND COALESCE(ma.status,'active')='active'""", (managed["account_id"],entity_id)).fetchone()[0]
                            if not other_managers:
                                raise ValueError("last_account_manager")
                    cur = db.execute("""UPDATE core_users SET status='disabled',updated_at=?
                        WHERE id=? AND role='client' AND local_admin_id IS NULL""",
                        (now,entity_id))
                    event = "user.disabled"
                if cur.rowcount != 1: raise ValueError("record_not_found")
                entity = "user"
            elif action == "user_recover_pending":
                entity_id = _text(values.get("id"), 64)
                user = db.execute("SELECT role,status,local_admin_id FROM core_users WHERE id=?",
                                  (entity_id,)).fetchone()
                if (user is None or user["role"] != "client" or user["status"] != "disabled"
                        or user["local_admin_id"] is not None):
                    raise ValueError("user_recovery_not_allowed")
                if (db.execute("SELECT 1 FROM core_authentication_methods WHERE user_id=? LIMIT 1",
                               (entity_id,)).fetchone()
                        or db.execute("SELECT 1 FROM core_client_credentials WHERE user_id=? LIMIT 1",
                                      (entity_id,)).fetchone()
                        or db.execute("SELECT 1 FROM core_memberships WHERE user_id=? LIMIT 1",
                                      (entity_id,)).fetchone()
                        or db.execute("SELECT 1 FROM core_user_permission_grants WHERE user_id=? "
                                      "AND revoked_at IS NULL LIMIT 1", (entity_id,)).fetchone()
                        or db.execute("SELECT 1 FROM core_plugin_permission_grants WHERE user_id=? "
                                      "AND revoked_at IS NULL LIMIT 1", (entity_id,)).fetchone()):
                    raise ValueError("user_recovery_requires_review")
                self._revoke_unconsumed_activation_tokens(db, entity_id, actor, now)
                cur = db.execute("UPDATE core_users SET status='pending',updated_at=? "
                                 "WHERE id=? AND role='client' AND status='disabled'",
                                 (now, entity_id))
                if cur.rowcount != 1:
                    raise ValueError("user_recovery_not_allowed")
                entity, event = "user", "user.recovered_pending"
            elif action == "user_activate":
                entity_id = _text(values.get("user_id"), 64)
                account_id = _text(values.get("account_id"), 64)
                user = db.execute("""SELECT u.role,u.status,u.local_admin_id,
                    EXISTS(SELECT 1 FROM core_client_credentials c WHERE c.user_id=u.id) AS has_credentials,
                    EXISTS(SELECT 1 FROM core_authentication_methods am
                      WHERE am.user_id=u.id AND am.provider='google') AS verified_google,
                    EXISTS(SELECT 1 FROM core_activation_tokens t
                      WHERE t.user_id=u.id AND t.consumed_at IS NOT NULL) AS consumed_verified_invite,
                    EXISTS(SELECT 1 FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                      LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                      WHERE m.user_id=u.id AND m.account_id=? AND a.status='active'
                        AND COALESCE(ma.status,'active')='active') AS active_membership
                    FROM core_users u WHERE u.id=?""", (account_id, entity_id)).fetchone()
                if (user is None or user["role"] != "client" or user["status"] != "pending"
                        or user["local_admin_id"] is not None or not user["has_credentials"]
                        or not user["active_membership"]
                        or not (user["verified_google"] or user["consumed_verified_invite"])):
                    raise ValueError("identity_activation_not_ready")
                require_test_scope(entity_id, account_id)
                cur = db.execute("UPDATE core_users SET status='active',updated_at=? "
                                 "WHERE id=? AND role='client' AND status='pending'",
                                 (now, entity_id))
                if cur.rowcount != 1:
                    raise ValueError("conflict_or_reference_invalid")
                db.execute("UPDATE core_client_credentials SET session_version=session_version+1,updated_at=? "
                           "WHERE user_id=?", (now, entity_id))
                entity, event = "user", "user.activated_by_admin"
            elif action == "user_password_change_require":
                entity_id = _text(values.get("user_id"), 64)
                account_id = _text(values.get("account_id"), 64)
                target = db.execute("""SELECT 1 FROM core_memberships m
                    JOIN core_users u ON u.id=m.user_id JOIN core_accounts a ON a.id=m.account_id
                    LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                    WHERE m.user_id=? AND m.account_id=? AND u.role='client' AND u.status='active'
                      AND a.status='active' AND COALESCE(ma.status,'active')='active'
                      AND EXISTS(SELECT 1 FROM core_client_credentials c WHERE c.user_id=u.id)
                      AND EXISTS(SELECT 1 FROM core_authentication_methods am
                        WHERE am.user_id=u.id AND am.provider='local_password')""",
                    (entity_id, account_id)).fetchone()
                if target is None:
                    raise ValueError("local_password_unavailable")
                require_test_scope(entity_id, account_id)
                changed = db.execute("""UPDATE core_client_credentials SET must_change_password=1,
                    session_version=session_version+1,updated_at=? WHERE user_id=?""",
                    (now, entity_id)).rowcount
                if changed != 1:
                    raise ValueError("local_password_unavailable")
                entity_id += ":" + account_id
                entity, event = "membership", "auth.password_change_required"
            elif action == "membership_add_by_email":
                account_id = _text(values.get("account_id"), 64)
                require_active("core_accounts", account_id)
                email = _email(values.get("email", ""), required=True)
                role = values.get("role")
                if role not in ("member", "manager"):
                    raise ValueError("role_invalid")
                user = db.execute("SELECT id,role,status FROM core_users "
                                  "WHERE email=? COLLATE NOCASE", (email,)).fetchone()
                if user is None:
                    raw_display = values.get("display_name", "")
                    if not isinstance(raw_display, str) or not raw_display.strip():
                        raise ValueError("display_name_required")
                    display = _text(raw_display)
                    entity_id = "usr_" + uuid4().hex
                    db.execute("""INSERT INTO core_users
                        (id,username,display_name,email,role,local_admin_id,status,created_at,updated_at)
                        VALUES(?,NULL,?,?, 'client',NULL,'pending',?,?)""",
                        (entity_id, display, email, now, now))
                    db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                               "VALUES(?,?, 'user.created','user',?)", (now, actor, entity_id))
                    user_id = entity_id
                else:
                    if user["role"] != "client":
                        raise ValueError("email_already_registered")
                    if user["status"] == "disabled":
                        raise ValueError("user_recovery_required")
                    user_id = user["id"]
                require_test_scope(user_id, account_id)
                if role == "manager" and db.execute("SELECT is_test FROM core_users WHERE id=?", (user_id,)).fetchone()[0]:
                    raise ValueError("test_user_manager_role_forbidden")
                if db.execute("SELECT 1 FROM core_memberships WHERE user_id=? AND account_id=?",
                              (user_id, account_id)).fetchone():
                    raise ValueError("membership_already_exists")
                db.execute("INSERT INTO core_memberships VALUES(?,?,?,?)",
                           (user_id, account_id, role, now))
                result_id = user_id
                entity_id, entity, event = user_id + ":" + account_id, "membership", "membership.created"
            elif action == "membership_add":
                entity_id, account_id, user_id = uuid4().hex, _text(values.get("account_id"),64), _text(values.get("user_id"),64)
                require_active("core_accounts", account_id)
                require_active("core_users", user_id, user=True)
                require_test_scope(user_id, account_id)
                role = values.get("role")
                if role not in ("member","manager"): raise ValueError("role_invalid")
                if role == "manager" and db.execute("SELECT is_test FROM core_users WHERE id=?", (user_id,)).fetchone()[0]:
                    raise ValueError("test_user_manager_role_forbidden")
                if db.execute("SELECT 1 FROM core_memberships WHERE user_id=? AND account_id=?",
                              (user_id,account_id)).fetchone():
                    raise ValueError("membership_already_exists")
                db.execute("INSERT INTO core_memberships VALUES(?,?,?,?)", (user_id,account_id,role,now))
                entity, event = "membership", "membership.created"
            elif action == "membership_remove":
                user_id, account_id = _text(values.get("user_id"),64), _text(values.get("account_id"),64)
                member = db.execute("""SELECT m.role,u.status FROM core_memberships m
                    JOIN core_users u ON u.id=m.user_id WHERE m.user_id=? AND m.account_id=?""",
                    (user_id,account_id)).fetchone()
                if member is None:
                    raise ValueError("record_not_found")
                if member["role"] == "manager" and member["status"] == "active":
                    others = db.execute("""SELECT COUNT(*) FROM core_memberships m
                        JOIN core_users u ON u.id=m.user_id
                        LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                        WHERE m.account_id=? AND m.role='manager' AND u.status='active'
                          AND COALESCE(ma.status,'active')='active' AND m.user_id!=?""",
                        (account_id,user_id)).fetchone()[0]
                    if not others:
                        raise ValueError("last_account_manager")
                cur = db.execute("DELETE FROM core_memberships WHERE user_id=? AND account_id=?", (user_id,account_id))
                if cur.rowcount != 1: raise ValueError("record_not_found")
                entity_id, entity, event = user_id + ":" + account_id, "membership", "membership.revoked"
            elif action == "membership_role_update":
                user_id, account_id = _text(values.get("user_id"),64), _text(values.get("account_id"),64)
                role = values.get("role")
                if role not in ("member", "manager"):
                    raise ValueError("role_invalid")
                member = db.execute("""SELECT m.role,u.status,u.is_test,a.is_test AS account_test FROM core_memberships m
                    JOIN core_users u ON u.id=m.user_id JOIN core_accounts a ON a.id=m.account_id
                    WHERE m.user_id=? AND m.account_id=? AND a.status='active'""",
                    (user_id,account_id)).fetchone()
                if member is None:
                    raise ValueError("record_not_found")
                require_test_scope(user_id, account_id)
                if member["is_test"] and role == "manager":
                    raise ValueError("test_user_manager_role_forbidden")
                if member["role"] == "manager" and role != "manager" and member["status"] == "active":
                    others = db.execute("""SELECT COUNT(*) FROM core_memberships m
                        JOIN core_users u ON u.id=m.user_id
                        LEFT JOIN core_membership_access ma ON ma.user_id=m.user_id AND ma.account_id=m.account_id
                        WHERE m.account_id=? AND m.role='manager' AND u.status='active'
                          AND COALESCE(ma.status,'active')='active' AND m.user_id!=?""",
                        (account_id,user_id)).fetchone()[0]
                    if not others:
                        raise ValueError("last_account_manager")
                db.execute("UPDATE core_memberships SET role=? WHERE user_id=? AND account_id=?",
                           (role,user_id,account_id))
                entity_id, entity, event = user_id + ":" + account_id, "membership", "membership.role_updated"
            elif action == "permission_grant":
                user_id,account_id=_text(values.get("user_id"),64),_text(values.get("account_id"),64)
                capability=self._capability(values.get("capability"))
                resource_id = _text(values.get("resource_id", "*"), 128)
                if not db.execute("""SELECT 1 FROM core_users u JOIN core_memberships m ON m.user_id=u.id JOIN core_accounts a ON a.id=m.account_id
                    WHERE u.id=? AND u.role='client' AND u.status='active' AND m.account_id=? AND a.status='active'
                    AND COALESCE((SELECT ma.status FROM core_membership_access ma WHERE ma.user_id=m.user_id AND ma.account_id=m.account_id),'active')='active'""",(user_id,account_id)).fetchone():
                    raise ValueError("membership_required")
                require_test_scope(user_id, account_id)
                package_assignments = db.execute(
                    "SELECT COUNT(*) FROM core_account_packages WHERE account_id=?",
                    (account_id,)).fetchone()[0]
                if package_assignments and not db.execute("""SELECT 1
                    FROM core_account_packages ap
                    JOIN core_packages p ON p.id=ap.package_id AND p.status='active'
                    JOIN core_package_entitlements e ON e.package_id=ap.package_id
                      AND e.package_version=ap.package_version
                    WHERE ap.account_id=? AND ap.status='active' AND ap.starts_at<=?
                      AND (ap.ends_at IS NULL OR ap.ends_at>?) AND e.capability=? LIMIT 1""",
                    (account_id, now, now, capability)).fetchone():
                    raise ValueError("capability_not_in_package")
                table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
                db.execute(f"""INSERT INTO {table}(user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at)
                    VALUES(?,?,?,?,?,?,NULL) ON CONFLICT(user_id,account_id,capability,resource_id) DO UPDATE SET granted_by=excluded.granted_by,granted_at=excluded.granted_at,revoked_at=NULL""",(user_id,account_id,capability,resource_id,actor,now))
                entity_id,entity,event=user_id+":"+account_id+":"+capability,"permission","permission.granted"
            elif action == "permission_revoke":
                user_id,account_id=_text(values.get("user_id"),64),_text(values.get("account_id"),64)
                capability=self._capability(values.get("capability"))
                resource_id = _text(values.get("resource_id", "*"), 128)
                table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
                require_test_scope(user_id, account_id)
                cur=db.execute(f"UPDATE {table} SET revoked_at=? WHERE user_id=? AND account_id=? AND capability=? AND resource_id=? AND revoked_at IS NULL",(now,user_id,account_id,capability,resource_id))
                if not cur.rowcount: raise ValueError("record_not_found")
                entity_id,entity,event=user_id+":"+account_id+":"+capability,"permission","permission.revoked"
            elif action == "server_create":
                entity_id, account_id = "srv_"+uuid4().hex, _text(values.get("account_id"),64)
                require_active("core_accounts", account_id)
                name = _text(values.get("name"))
                endpoint = _optional_text(values.get("endpoint", ""), 254)
                notes = _optional_text(values.get("notes", ""), 1000, multiline=True)
                db.execute("INSERT INTO core_servers VALUES(?,?,?,?,?,?,?)", (entity_id,account_id,name,endpoint,notes,now,now))
                entity, event = "server", "server.created"
            elif action == "server_update":
                entity_id = _text(values.get("id"), 64)
                name = _text(values.get("name"))
                endpoint = _optional_text(values.get("endpoint", ""), 254)
                notes = _optional_text(values.get("notes", ""), 1000, multiline=True)
                cur = db.execute("UPDATE core_servers SET name=?,endpoint=?,notes=?,updated_at=? WHERE id=?", (name,endpoint,notes,now,entity_id))
                if cur.rowcount != 1: raise ValueError("record_not_found")
                entity, event = "server", "server.updated"
            else:
                raise ValueError("action_invalid")
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,?,?,?)", (now,actor,event,entity,entity_id))
            db.commit()
            return result_id or entity_id
        except sqlite3.IntegrityError as exc:
            db.rollback()
            detail = str(exc)
            if "core_users.email" in detail:
                code = "email_already_registered"
            elif "core_memberships.user_id" in detail and "core_memberships.account_id" in detail:
                code = "membership_already_exists"
            else:
                code = "conflict_or_reference_invalid"
            raise ValueError(code) from exc
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
