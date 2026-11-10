"""Persistent, standalone Core administration records.

This store owns platform identities and inventory only. It never provisions
passwords or connects to registered servers.
"""
from __future__ import annotations

from datetime import datetime, timezone
import re
import sqlite3
from uuid import uuid4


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


class AdministrationStore:
    """SQLite records colocated with standalone authentication state."""

    def __init__(self, database_path):
        self.path = database_path

    def _connect(self):
        if self.path.is_symlink() or not self.path.is_file():
            raise RuntimeError("standalone_database_unavailable")
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def require_schema(self):
        db = self._connect()
        try:
            row = db.execute("SELECT version FROM core_admin_schema LIMIT 1").fetchone()
            if row is None or row[0] != 1:
                raise RuntimeError("core_admin_schema_not_initialized")
        except sqlite3.OperationalError as exc:
            raise RuntimeError("core_admin_schema_not_initialized") from exc
        finally:
            db.close()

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

    def initialize_schema(self):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS core_admin_schema (version INTEGER NOT NULL)")
            version = db.execute("SELECT version FROM core_admin_schema LIMIT 1").fetchone()
            if version and version[0] > 1:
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
              PRIMARY KEY(principal,context_id,access_id,tool_path))""")
            for statement in statements:
                db.execute(statement)
            if not version:
                db.execute("INSERT INTO core_admin_schema(version) VALUES(1)")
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
            return {key: [dict(row) for row in db.execute(query)] for key, query in {
                "accounts": "SELECT * FROM core_accounts ORDER BY name COLLATE NOCASE",
                "users": "SELECT u.*,COALESCE((SELECT group_concat(provider, ', ') FROM core_authentication_methods m WHERE m.user_id=u.id),'') AS authentication_methods FROM core_users u WHERE role='client' ORDER BY display_name COLLATE NOCASE",
                "memberships": "SELECT m.*,u.display_name,a.name AS account_name FROM core_memberships m JOIN core_users u ON u.id=m.user_id JOIN core_accounts a ON a.id=m.account_id ORDER BY a.name,u.display_name",
                "servers": "SELECT s.*,a.name AS account_name FROM core_servers s JOIN core_accounts a ON a.id=s.account_id ORDER BY s.name",
                "audit": "SELECT * FROM core_admin_audit ORDER BY id DESC LIMIT 100",
            }.items()}
        finally:
            db.close()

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

            def require_active(table, record_id, *, user=False):
                # Table names are fixed at each call site, never browser input.
                columns = "status,role" if user else "status"
                row = db.execute(f"SELECT {columns} FROM {table} WHERE id=?",
                                 (record_id,)).fetchone()
                if row is None or (user and row["role"] != "client") or (row["status"] != "active" and
                                   not (user and row["status"] == "pending")):
                    raise ValueError("record_not_available")

            entity_id = ""
            if action == "account_create":
                entity_id, name = "acc_"+uuid4().hex, _text(values.get("name"))
                db.execute("INSERT INTO core_accounts VALUES(?,?,'active',?,?)", (entity_id,name,now,now))
                entity, event = "account", "account.created"
            elif action in ("account_update", "account_disable"):
                entity_id = _text(values.get("id"), 64)
                if action == "account_update":
                    name = _text(values.get("name"))
                    cur = db.execute("UPDATE core_accounts SET name=?,updated_at=? WHERE id=?", (name,now,entity_id))
                    event = "account.updated"
                else:
                    cur = db.execute("UPDATE core_accounts SET status='disabled',updated_at=? WHERE id=?", (now,entity_id))
                    event = "account.disabled"
                if cur.rowcount != 1: raise ValueError("record_not_found")
                entity = "account"
            elif action == "user_create":
                entity_id, display = "usr_"+uuid4().hex, _text(values.get("display_name"))
                email = _optional_text(values.get("email", ""), 254) or None
                if email and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email): raise ValueError("email_invalid")
                db.execute("""INSERT INTO core_users
                    (id,username,display_name,email,role,local_admin_id,status,created_at,updated_at)
                    VALUES(?,NULL,?,?, 'client',NULL,'pending',?,?)""",
                    (entity_id,display,email,now,now))
                entity, event = "user", "user.created"
            elif action in ("user_update", "user_disable"):
                entity_id = _text(values.get("id"), 64)
                if action == "user_update":
                    display, email = _text(values.get("display_name")), _optional_text(values.get("email", ""), 254) or None
                    if email and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email): raise ValueError("email_invalid")
                    cur = db.execute("""UPDATE core_users SET display_name=?,email=?,updated_at=?
                        WHERE id=? AND role='client' AND local_admin_id IS NULL""",
                        (display,email,now,entity_id))
                    event = "user.updated"
                else:
                    cur = db.execute("""UPDATE core_users SET status='disabled',updated_at=?
                        WHERE id=? AND role='client' AND local_admin_id IS NULL""",
                        (now,entity_id))
                    event = "user.disabled"
                if cur.rowcount != 1: raise ValueError("record_not_found")
                entity = "user"
            elif action == "membership_add":
                entity_id, account_id, user_id = uuid4().hex, _text(values.get("account_id"),64), _text(values.get("user_id"),64)
                require_active("core_accounts", account_id)
                require_active("core_users", user_id, user=True)
                role = values.get("role")
                if role not in ("member","manager"): raise ValueError("role_invalid")
                db.execute("INSERT INTO core_memberships VALUES(?,?,?,?)", (user_id,account_id,role,now))
                entity, event = "membership", "membership.created"
            elif action == "membership_remove":
                user_id, account_id = _text(values.get("user_id"),64), _text(values.get("account_id"),64)
                cur = db.execute("DELETE FROM core_memberships WHERE user_id=? AND account_id=?", (user_id,account_id))
                if cur.rowcount != 1: raise ValueError("record_not_found")
                entity_id, entity, event = user_id + ":" + account_id, "membership", "membership.revoked"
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
            return entity_id
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise ValueError("conflict_or_reference_invalid") from exc
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
