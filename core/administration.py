"""Persistent standalone Core identities, activation, grants and inventory.

Client credentials are established only through the hashed one-use activation
flow. This store never bootstraps or rotates the separate Superadmin password.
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
            CREATE TABLE IF NOT EXISTS core_client_credentials (
              user_id TEXT PRIMARY KEY REFERENCES core_users(id) ON DELETE CASCADE,
              password_hash TEXT NOT NULL, session_version INTEGER NOT NULL DEFAULT 1,
              updated_at TEXT NOT NULL)""", """
            CREATE TABLE IF NOT EXISTS core_activation_tokens (
              token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES core_users(id) ON DELETE CASCADE,
              expires_at TEXT NOT NULL, consumed_at TEXT, created_at TEXT NOT NULL)""", """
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
                "grants": "SELECT g.*,u.display_name,a.name AS account_name FROM core_user_permission_grants g JOIN core_users u ON u.id=g.user_id JOIN core_accounts a ON a.id=g.account_id WHERE g.revoked_at IS NULL ORDER BY a.name,u.display_name,g.capability",
                "servers": "SELECT s.*,a.name AS account_name FROM core_servers s JOIN core_accounts a ON a.id=s.account_id ORDER BY s.name",
                "audit": "SELECT * FROM core_admin_audit ORDER BY id DESC LIMIT 100",
            }.items()}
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
            user = db.execute("SELECT status,role,email FROM core_users WHERE id=?", (user_id,)).fetchone()
            if not user or user["role"] != "client" or user["status"] != "pending" or not user["email"]:
                raise ValueError("user_not_pending")
            if not db.execute("""SELECT 1 FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                WHERE m.user_id=? AND a.status='active' LIMIT 1""", (user_id,)).fetchone():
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
                JOIN core_accounts a ON a.id=m.account_id AND a.status='active'
                WHERE t.token_hash=? AND t.consumed_at IS NULL AND t.expires_at>?""", (digest,now)).fetchone()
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

    def authenticate_client(self, email, password, *, rate_key, remote_addr):
        import hashlib, hmac, time
        from .local_auth import _dummy_verify, _verify_password
        normalized = email.strip().casefold() if isinstance(email,str) and len(email)<=254 else ""
        if not isinstance(rate_key,bytes) or len(rate_key)<32:
            raise RuntimeError("client_rate_limit_key_missing")
        now = time.time()
        labels = ("source:"+(remote_addr or "unknown"), "email:"+normalized)
        keys = [hmac.new(rate_key,label.encode(),hashlib.sha256).hexdigest() for label in labels]
        db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            admitted=True
            for key in keys:
                row=db.execute("SELECT failures,window_started,locked_until FROM standalone_login_limits WHERE bucket_key=?",(key,)).fetchone()
                if row and row["locked_until"]>now:
                    admitted=False
                elif row and now-row["window_started"]<900 and row["failures"]>=5:
                    db.execute("UPDATE standalone_login_limits SET locked_until=? WHERE bucket_key=?",(now+900,key)); admitted=False
                else:
                    failures=(row["failures"]+1 if row and now-row["window_started"]<900 else 1)
                    started=(row["window_started"] if row and now-row["window_started"]<900 else now)
                    db.execute("INSERT INTO standalone_login_limits VALUES(?,?,?,0) ON CONFLICT(bucket_key) DO UPDATE SET failures=excluded.failures,window_started=excluded.window_started,locked_until=0",(key,failures,started))
            db.commit()
        finally:
            db.close()
        db=self._connect()
        try:
            row=db.execute("""SELECT u.id,u.status,c.password_hash,c.session_version FROM core_users u
                JOIN core_client_credentials c ON c.user_id=u.id WHERE u.email=? COLLATE NOCASE AND u.role='client'""",(normalized,)).fetchone()
        finally:
            db.close()
        if not admitted or row is None:
            _dummy_verify(password); return None
        valid_password = _verify_password(password,row["password_hash"])
        if row["status"]!="active" or not valid_password:
            return None
        db=self._connect()
        try:
            db.executemany("DELETE FROM standalone_login_limits WHERE bucket_key=?",((key,) for key in keys))
        finally: db.close()
        return (row["id"],int(row["session_version"]))

    def client_identity(self, user_id, session_version, account_id=None):
        db=self._connect()
        try:
            row=db.execute("""SELECT u.id,c.session_version FROM core_users u JOIN core_client_credentials c ON c.user_id=u.id
                WHERE u.id=? AND u.role='client' AND u.status='active'""",(user_id,)).fetchone()
            if row is None or row["session_version"] != session_version: return None
            return row["id"]
        finally: db.close()

    def client_contexts(self,user_id):
        db=self._connect()
        try:
            return [dict(r) for r in db.execute("""SELECT a.id AS account_id,a.name FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                JOIN core_users u ON u.id=m.user_id WHERE m.user_id=? AND u.status='active' AND a.status='active' ORDER BY a.name""",(user_id,))]
        finally: db.close()

    def select_client_account(self,user_id,account_id):
        db=self._connect()
        try:
            return db.execute("""SELECT a.id AS account_id,a.name FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                JOIN core_users u ON u.id=m.user_id WHERE m.user_id=? AND m.account_id=? AND u.status='active' AND a.status='active'""",(user_id,account_id)).fetchone()
        finally: db.close()

    def grant_permission(self,actor,user_id,account_id,capability,*,resource_id="*"):
        if capability!="servers:view": raise ValueError("capability_invalid")
        now=_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("""SELECT 1 FROM core_users u JOIN core_memberships m ON m.user_id=u.id JOIN core_accounts a ON a.id=m.account_id
                WHERE u.id=? AND u.role='client' AND u.status='active' AND m.account_id=? AND a.status='active'""",(user_id,account_id)).fetchone(): raise ValueError("membership_required")
            db.execute("""INSERT INTO core_user_permission_grants(user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at)
                VALUES(?,?,?,?,?,?,NULL) ON CONFLICT(user_id,account_id,capability,resource_id) DO UPDATE SET granted_by=excluded.granted_by,granted_at=excluded.granted_at,revoked_at=NULL""",(user_id,account_id,capability,resource_id,actor,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'permission.granted','permission',?)",(now,actor,user_id+":"+account_id+":"+capability))
            db.commit()
        except Exception: db.rollback(); raise
        finally: db.close()

    def revoke_permission(self,actor,user_id,account_id,capability,*,resource_id="*"):
        now=_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed=db.execute("UPDATE core_user_permission_grants SET revoked_at=? WHERE user_id=? AND account_id=? AND capability=? AND resource_id=? AND revoked_at IS NULL",(now,user_id,account_id,capability,resource_id)).rowcount
            if changed:
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'permission.revoked','permission',?)",(now,actor,user_id+":"+account_id+":"+capability))
            db.commit(); return changed==1
        except Exception: db.rollback(); raise
        finally: db.close()

    def has_permission(self,user_id,account_id,capability,resource_id=None):
        db=self._connect()
        try:
            return bool(db.execute("""SELECT 1 FROM core_user_permission_grants g JOIN core_users u ON u.id=g.user_id
                JOIN core_memberships m ON m.user_id=g.user_id AND m.account_id=g.account_id
                JOIN core_accounts a ON a.id=m.account_id WHERE g.user_id=? AND g.account_id=? AND g.capability=? AND g.revoked_at IS NULL
                AND u.status='active' AND m.account_id=? AND a.status='active'
                AND (g.resource_id='*' OR g.resource_id=?)""",(user_id,account_id,capability,account_id,resource_id or "")).fetchone())
        finally: db.close()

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
            elif action == "permission_grant":
                user_id,account_id=_text(values.get("user_id"),64),_text(values.get("account_id"),64)
                capability=values.get("capability")
                if capability!="servers:view": raise ValueError("capability_invalid")
                if not db.execute("""SELECT 1 FROM core_users u JOIN core_memberships m ON m.user_id=u.id JOIN core_accounts a ON a.id=m.account_id
                    WHERE u.id=? AND u.role='client' AND u.status='active' AND m.account_id=? AND a.status='active'""",(user_id,account_id)).fetchone():
                    raise ValueError("membership_required")
                db.execute("""INSERT INTO core_user_permission_grants(user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at)
                    VALUES(?,?,?,'*',?,?,NULL) ON CONFLICT(user_id,account_id,capability,resource_id) DO UPDATE SET granted_by=excluded.granted_by,granted_at=excluded.granted_at,revoked_at=NULL""",(user_id,account_id,capability,actor,now))
                entity_id,entity,event=user_id+":"+account_id+":"+capability,"permission","permission.granted"
            elif action == "permission_revoke":
                user_id,account_id=_text(values.get("user_id"),64),_text(values.get("account_id"),64)
                capability=values.get("capability")
                if capability!="servers:view": raise ValueError("capability_invalid")
                cur=db.execute("UPDATE core_user_permission_grants SET revoked_at=? WHERE user_id=? AND account_id=? AND capability=? AND resource_id='*' AND revoked_at IS NULL",(now,user_id,account_id,capability))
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
            return entity_id
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise ValueError("conflict_or_reference_invalid") from exc
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
