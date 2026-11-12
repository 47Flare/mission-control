"""Persistent standalone Core identities, activation, grants and inventory.

Client credentials are established only through the hashed one-use activation
flow. This store never bootstraps or rotates the separate Superadmin password.
"""
from __future__ import annotations

from datetime import datetime, timezone
import re
import sqlite3
from uuid import uuid4
import hashlib
import secrets
from datetime import timedelta

from .contracts import ResourceContext, ServiceEntitlementResolver
from .events import emit_on_connection, initialize_event_tables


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

    def __init__(self, database_path, *, resource_resolvers=None,
                 service_entitlement_resolver: ServiceEntitlementResolver | None = None):
        self.path = database_path
        if resource_resolvers is None:
            resource_resolvers = {}
        if not isinstance(resource_resolvers, dict):
            raise ValueError("resource resolver mapping is invalid")
        self.resource_resolvers = {}
        for resource_type, resolver in resource_resolvers.items():
            resource_type = self._resource_type(resource_type)
            if resource_type in {"servers", "services", "legacy-untyped"} or not callable(resolver):
                raise ValueError("resource resolver registration is invalid")
            if resource_type in self.resource_resolvers:
                raise ValueError("resource resolver is duplicated")
            self.resource_resolvers[resource_type] = resolver
        if (service_entitlement_resolver is not None
                and not callable(service_entitlement_resolver)):
            raise ValueError("service entitlement resolver is invalid")
        self.service_entitlement_resolver = service_entitlement_resolver

    def _service_entitles(self, db, account_id, capability, resource_type):
        resolver = self.service_entitlement_resolver
        if resolver is None:
            return False
        rows = db.execute("""SELECT plugin_id,service_type FROM core_account_services
            WHERE account_id=? AND status IN ('linked','unprovisioned','active')
              AND plugin_id IS NOT NULL""", (account_id,)).fetchall()
        for row in rows:
            try:
                declarations = resolver(row["plugin_id"], row["service_type"])
                if not isinstance(declarations, (list, tuple, set, frozenset)):
                    continue
                for item in declarations:
                    if not isinstance(item, (list, tuple)) or len(item) != 2:
                        continue
                    declared_capability = self._capability(item[0])
                    declared_type = "*" if item[1] == "*" else self._resource_type(item[1])
                    if (declared_type != "*" and declared_type not in {"servers", "services"}
                            and declared_type not in self.resource_resolvers):
                        continue
                    if (declared_capability == capability
                            and declared_type in {"*", resource_type}):
                        return True
            except (TypeError, ValueError, RuntimeError):
                # A host adapter is declarative and in-memory. Malformed or
                # unavailable metadata never creates an account entitlement.
                continue
            except Exception:
                continue
        return False

    def _connect(self):
        if self.path.is_symlink() or not self.path.is_file():
            raise RuntimeError("standalone_database_unavailable")
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @staticmethod
    def _mark_account_ready_if_manager_active(db, account_id, actor, occurred_at):
        manager = db.execute("""SELECT 1 FROM core_memberships m
            JOIN core_users u ON u.id=m.user_id
            JOIN core_accounts a ON a.id=m.account_id
            WHERE m.account_id=? AND m.role='manager' AND u.role='client'
              AND u.status='active' AND a.status='active' LIMIT 1""",
            (account_id,)).fetchone()
        if manager is None:
            return False
        row = db.execute("SELECT state FROM core_account_administration_state WHERE account_id=?",
                         (account_id,)).fetchone()
        if row is None or row["state"] == "active":
            return row is not None
        db.execute("UPDATE core_account_administration_state SET state='active',changed_by=?,changed_at=? WHERE account_id=?",
                   (actor, occurred_at, account_id))
        db.execute("""INSERT INTO core_admin_audit
            (occurred_at,actor_id,event,entity_type,entity_id)
            VALUES(?,?,'account.admin_ready','account',?)""",
            (occurred_at, actor, account_id))
        return True

    @staticmethod
    def _resource_type(value):
        if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", value):
            raise ValueError("resource_type_invalid")
        return value

    @staticmethod
    def _grant_table_v6(db, table):
        """Rebuild a v5 grant table transactionally with typed scope keys."""
        columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
        if "resource_type" in columns:
            return
        temp = table + "_v6"
        if table == "core_user_permission_grants":
            capability_check = " CHECK(capability IN ('servers:view'))"
        else:
            capability_check = ""
        db.execute(f"""CREATE TABLE {temp} (
            user_id TEXT NOT NULL REFERENCES core_users(id) ON DELETE CASCADE,
            account_id TEXT NOT NULL REFERENCES core_accounts(id) ON DELETE CASCADE,
            capability TEXT NOT NULL{capability_check},
            resource_id TEXT NOT NULL DEFAULT '*', granted_by TEXT NOT NULL,
            granted_at TEXT NOT NULL, revoked_at TEXT,
            resource_type TEXT NOT NULL DEFAULT '*',
            PRIMARY KEY(user_id,account_id,capability,resource_type,resource_id))""")
        type_expr = ("CASE WHEN resource_id='*' THEN '*' "
                     "WHEN capability='servers:view' THEN 'servers' "
                     "ELSE 'legacy-untyped' END")
        db.execute(f"""INSERT INTO {temp}
            (user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at,resource_type)
            SELECT user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at,
                   {type_expr} FROM {table}""")
        db.execute(f"DROP TABLE {table}")
        db.execute(f"ALTER TABLE {temp} RENAME TO {table}")

    def _migrate_resource_grants_v6(self, db):
        self._grant_table_v6(db, "core_user_permission_grants")
        self._grant_table_v6(db, "core_plugin_permission_grants")

    def require_schema(self):
        db = self._connect()
        try:
            row = db.execute("SELECT version FROM core_admin_schema LIMIT 1").fetchone()
            if row is None or row[0] != 8:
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

    def initialize_schema(self):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS core_admin_schema (version INTEGER NOT NULL)")
            version = db.execute("SELECT version FROM core_admin_schema LIMIT 1").fetchone()
            if version and version[0] > 8:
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
              resource_type TEXT NOT NULL DEFAULT '*',
              PRIMARY KEY(user_id,account_id,capability,resource_type,resource_id))""", """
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
                  PRIMARY KEY(account_id,capability,resource_type))"""):
                db.execute(statement)
            db.execute("""CREATE TABLE IF NOT EXISTS core_plugin_permission_grants (
              user_id TEXT NOT NULL REFERENCES core_users(id) ON DELETE CASCADE,
              account_id TEXT NOT NULL REFERENCES core_accounts(id) ON DELETE CASCADE,
              capability TEXT NOT NULL, resource_id TEXT NOT NULL DEFAULT '*',
              granted_by TEXT NOT NULL, granted_at TEXT NOT NULL, revoked_at TEXT,
              resource_type TEXT NOT NULL DEFAULT '*',
              PRIMARY KEY(user_id,account_id,capability,resource_type,resource_id))""")
            self._migrate_resource_grants_v6(db)
            if not version:
                db.execute("INSERT INTO core_admin_schema(version) VALUES(6)")
            elif version[0] < 6:
                db.execute("UPDATE core_admin_schema SET version=6")
            db.execute("""CREATE TABLE IF NOT EXISTS core_account_administration_state (
                account_id TEXT PRIMARY KEY REFERENCES core_accounts(id),
                state TEXT NOT NULL CHECK(state IN ('setup','active','recovery')),
                changed_by TEXT NOT NULL, changed_at TEXT NOT NULL)""")
            migration_time = _now()
            db.execute("""INSERT OR IGNORE INTO core_account_administration_state
                (account_id,state,changed_by,changed_at)
                SELECT a.id,CASE WHEN EXISTS(
                    SELECT 1 FROM core_memberships m JOIN core_users u ON u.id=m.user_id
                    WHERE m.account_id=a.id AND m.role='manager'
                      AND u.role='client' AND u.status='active')
                    THEN 'active' ELSE 'recovery' END,'schema_migration_v7',?
                FROM core_accounts a""", (migration_time,))
            if version and version[0] < 7:
                db.execute("UPDATE core_admin_schema SET version=7")
            elif not version:
                db.execute("UPDATE core_admin_schema SET version=7")
            initialize_event_tables(db)
            if version and version[0] < 8:
                db.execute("UPDATE core_admin_schema SET version=8")
            elif not version:
                db.execute("UPDATE core_admin_schema SET version=8")
            violations = db.execute("PRAGMA foreign_key_check").fetchall()
            if violations:
                raise RuntimeError("core_admin_schema_foreign_key_violation")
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
                "accounts": """SELECT a.*,s.state AS administration_state
                    FROM core_accounts a JOIN core_account_administration_state s
                      ON s.account_id=a.id ORDER BY a.name COLLATE NOCASE""",
                "users": """SELECT u.*,
                    COALESCE((SELECT group_concat(provider, ', ') FROM core_authentication_methods m WHERE m.user_id=u.id),'') AS authentication_methods,
                    EXISTS(SELECT 1 FROM core_client_credentials c WHERE c.user_id=u.id) AS has_client_credentials,
                    (EXISTS(SELECT 1 FROM core_user_permission_grants g WHERE g.user_id=u.id AND g.revoked_at IS NULL)
                     OR EXISTS(SELECT 1 FROM core_plugin_permission_grants g WHERE g.user_id=u.id AND g.revoked_at IS NULL)) AS has_active_grants,
                    (SELECT COUNT(*) FROM core_memberships m WHERE m.user_id=u.id) AS membership_count
                    FROM core_users u WHERE role='client' ORDER BY display_name COLLATE NOCASE""",
                "memberships": "SELECT m.*,u.display_name,a.name AS account_name FROM core_memberships m JOIN core_users u ON u.id=m.user_id JOIN core_accounts a ON a.id=m.account_id ORDER BY a.name,u.display_name",
                "grants": """SELECT g.*,u.display_name,a.name AS account_name
                    FROM core_user_permission_grants g JOIN core_users u ON u.id=g.user_id
                    JOIN core_accounts a ON a.id=g.account_id WHERE g.revoked_at IS NULL
                    UNION ALL
                    SELECT g.*,u.display_name,a.name AS account_name
                    FROM core_plugin_permission_grants g JOIN core_users u ON u.id=g.user_id
                    JOIN core_accounts a ON a.id=g.account_id WHERE g.revoked_at IS NULL
                    ORDER BY account_name,display_name,capability""",
                "servers": "SELECT s.*,a.name AS account_name FROM core_servers s JOIN core_accounts a ON a.id=s.account_id ORDER BY s.name",
                "audit": "SELECT * FROM core_admin_audit ORDER BY id DESC LIMIT 100",
                "superadmins": "SELECT u.id,u.display_name,u.email,u.role,u.status,s.origin,s.created_at,s.revoked_at "
                               "FROM core_users u JOIN core_superadmin_state s ON s.user_id=u.id "
                               "ORDER BY s.created_at",
                "packages": "SELECT p.*, (SELECT MAX(version) FROM core_package_versions v WHERE v.package_id=p.id) AS latest_version FROM core_packages p ORDER BY p.name COLLATE NOCASE",
                "account_packages": "SELECT ap.*,a.name AS account_name,p.name AS package_name FROM core_account_packages ap JOIN core_accounts a ON a.id=ap.account_id JOIN core_packages p ON p.id=ap.package_id ORDER BY a.name,p.name",
                "account_services": "SELECT s.*,a.name AS account_name FROM core_account_services s JOIN core_accounts a ON a.id=s.account_id ORDER BY a.name,s.name",
                "package_entitlements": "SELECT e.*,p.name AS package_name FROM core_package_entitlements e JOIN core_packages p ON p.id=e.package_id ORDER BY p.name,e.package_version,e.capability",
                "permission_overrides": """SELECT o.*,a.name AS account_name
                    FROM core_account_permission_overrides o
                    JOIN core_accounts a ON a.id=o.account_id
                    ORDER BY a.name,o.capability,o.resource_type""",
            }.items()}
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

    def account_rights_snapshot(self, capabilities, resource_types):
        """Return account entitlements and explicit exceptions, never user grants."""
        capabilities = tuple(sorted({self._capability(value) for value in capabilities}))
        normalized_types = set()
        for value in resource_types:
            normalized_types.add("*" if value == "*" else self._resource_type(value))
        resource_types = tuple(sorted(normalized_types))
        if not capabilities or not resource_types:
            return []
        db = self._connect()
        try:
            db.execute("BEGIN")
            accounts = db.execute("SELECT id,name FROM core_accounts ORDER BY name COLLATE NOCASE").fetchall()
            assignment_counts = {row[0]: row[1] for row in db.execute(
                "SELECT account_id,COUNT(*) FROM core_account_packages GROUP BY account_id")}
            now = _now()
            entitled = {(row["account_id"], row["capability"], row["resource_type"])
                for row in db.execute("""SELECT ap.account_id,e.capability,e.resource_type
                    FROM core_account_packages ap
                    JOIN core_packages p ON p.id=ap.package_id AND p.status='active'
                    JOIN core_package_entitlements e ON e.package_id=ap.package_id
                      AND e.package_version=ap.package_version
                    WHERE ap.status='active' AND ap.starts_at<=?
                      AND (ap.ends_at IS NULL OR ap.ends_at>?)""", (now, now))}
            service_entitlements = set()
            if self.service_entitlement_resolver is not None:
                service_rows = db.execute("""SELECT account_id,plugin_id,service_type
                    FROM core_account_services
                    WHERE status IN ('linked','unprovisioned','active')
                      AND plugin_id IS NOT NULL""").fetchall()
                for service in service_rows:
                    try:
                        declared = self.service_entitlement_resolver(
                            service["plugin_id"], service["service_type"])
                    except Exception:
                        continue
                    if not isinstance(declared, (list, tuple, set, frozenset)):
                        continue
                    for item in declared:
                        try:
                            cap = self._capability(item[0])
                            kind = "*" if item[1] == "*" else self._resource_type(item[1])
                            if (kind == "*" or kind in {"servers", "services"}
                                    or kind in self.resource_resolvers):
                                service_entitlements.add((service["account_id"], cap, kind))
                        except (IndexError, TypeError, ValueError):
                            continue
            overrides = {(row["account_id"], row["capability"], row["resource_type"]):
                         row["effect"] for row in db.execute(
                "SELECT account_id,capability,resource_type,effect "
                "FROM core_account_permission_overrides")}
            result = []
            for account in accounts:
                account_id = account["id"]
                for capability in capabilities:
                    for resource_type in resource_types:
                        exact = overrides.get((account_id, capability, resource_type))
                        wildcard = (None if resource_type == "*" else
                                    overrides.get((account_id, capability, "*")))
                        effects = [value for value in (exact, wildcard) if value]
                        override = ("deny" if "deny" in effects else
                                    "allow" if effects else None)
                        package_entitlement = any(
                            (account_id, capability, candidate) in entitled
                            for candidate in ({"*"} if resource_type == "*"
                                              else {"*", resource_type}))
                        service_entitlement = any(
                            (account_id, capability, candidate) in service_entitlements
                            for candidate in ({"*"} if resource_type == "*"
                                              else {"*", resource_type}))
                        has_package_assignment = assignment_counts.get(account_id, 0) > 0
                        if override == "deny":
                            effective, source = False, "deny_override"
                        elif override == "allow":
                            effective, source = True, "account_exception"
                        elif has_package_assignment:
                            effective = package_entitlement or service_entitlement
                            source = ("package" if package_entitlement else "service"
                                      if service_entitlement else "not_entitled")
                        else:
                            # Preserve the existing no-package compatibility rule:
                            # explicit user grants have no package ceiling.
                            effective = True
                            source = "service" if service_entitlement else "no_package_ceiling"
                        result.append({
                            "account_id": account_id, "account_name": account["name"],
                            "capability": capability, "resource_type": resource_type,
                            "package_entitlement": package_entitlement,
                            "service_entitlement": service_entitlement,
                            "override": override, "effective": effective, "source": source,
                        })
            db.commit()
            return result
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
            user = db.execute("SELECT id,display_name,email,status,role FROM core_users WHERE id=?",
                              (user_id,)).fetchone()
            if not user or user["role"] != "client" or user["status"] != "pending":
                raise ValueError("user_not_pending")
            if not user["email"]:
                raise ValueError("email_required")
            if not db.execute("""SELECT 1 FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                WHERE m.user_id=? AND a.status='active' LIMIT 1""", (user_id,)).fetchone():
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
            manager_accounts = db.execute("""SELECT m.account_id FROM core_memberships m
                JOIN core_accounts a ON a.id=m.account_id AND a.status='active'
                WHERE m.user_id=? AND m.role='manager'""", (user_id,)).fetchall()
            for membership in manager_accounts:
                self._mark_account_ready_if_manager_active(
                    db, membership["account_id"], user_id, now)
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
            row=db.execute("""SELECT u.id,u.status,c.password_hash,c.session_version FROM core_users u
                JOIN core_client_credentials c ON c.user_id=u.id WHERE u.email=? COLLATE NOCASE AND u.role='client'""",(normalized,)).fetchone()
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
            row=db.execute("""SELECT u.id,c.session_version FROM core_users u JOIN core_client_credentials c ON c.user_id=u.id
                WHERE u.id=? AND u.role='client' AND u.status='active'""",(user_id,)).fetchone()
            if row is None or row["session_version"] != session_version: return None
            return row["id"]
        finally: db.close()

    def client_contexts(self,user_id):
        db=self._connect()
        try:
            return [dict(r) for r in db.execute("""SELECT a.id AS account_id,a.name FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                JOIN core_users u ON u.id=m.user_id JOIN core_account_administration_state s
                  ON s.account_id=a.id AND s.state='active'
                WHERE m.user_id=? AND u.status='active' AND a.status='active' ORDER BY a.name""",(user_id,))]
        finally: db.close()

    def account_membership_role(self, user_id, account_id):
        db = self._connect()
        try:
            row = db.execute("""SELECT m.role FROM core_users u
                JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id
                JOIN core_account_administration_state s
                  ON s.account_id=a.id AND s.state='active'
                WHERE u.id=? AND u.role='client' AND u.status='active'
                  AND m.account_id=? AND a.status='active'""",
                (user_id, account_id)).fetchone()
            return row["role"] if row else None
        finally:
            db.close()

    def delegation_snapshot(self, manager_id, account_id):
        """Return only the active manager's account members and delegations."""
        db = self._connect()
        try:
            db.execute("BEGIN")
            role = db.execute("""SELECT m.role FROM core_users u
                JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id
                JOIN core_account_administration_state s
                  ON s.account_id=a.id AND s.state='active'
                WHERE u.id=? AND u.role='client' AND u.status='active'
                  AND m.account_id=? AND a.status='active'""",
                (manager_id, account_id)).fetchone()
            if role is None or role["role"] != "manager":
                return None
            members = [dict(row) for row in db.execute("""SELECT u.id,u.display_name,u.email,
                m.role FROM core_users u JOIN core_memberships m ON m.user_id=u.id
                WHERE m.account_id=? AND u.role='client' AND u.status='active'
                ORDER BY u.display_name COLLATE NOCASE""", (account_id,))]
            grants = [dict(row) for row in db.execute("""SELECT capability,resource_id,resource_type
                FROM core_user_permission_grants WHERE user_id=? AND account_id=?
                  AND revoked_at IS NULL
                UNION ALL
                SELECT capability,resource_id,resource_type FROM core_plugin_permission_grants
                WHERE user_id=? AND account_id=? AND revoked_at IS NULL""",
                (manager_id, account_id, manager_id, account_id))]
            capabilities = sorted({row["capability"] for row in grants
                if row["resource_id"] == "*" and row["resource_type"] == "*"
                and self._has_permission(db, manager_id, account_id, row["capability"])})
            delegated = [dict(row) for row in db.execute("""SELECT g.user_id,g.capability,
                u.display_name FROM core_user_permission_grants g
                JOIN core_users u ON u.id=g.user_id WHERE g.account_id=?
                  AND g.granted_by=? AND g.resource_id='*' AND g.resource_type='*'
                  AND g.revoked_at IS NULL
                UNION ALL
                SELECT g.user_id,g.capability,u.display_name
                FROM core_plugin_permission_grants g JOIN core_users u ON u.id=g.user_id
                WHERE g.account_id=? AND g.granted_by=? AND g.resource_id='*'
                  AND g.resource_type='*'
                  AND g.revoked_at IS NULL ORDER BY capability,display_name""",
                (account_id, manager_id, account_id, manager_id))]
            db.commit()
            return {"members": members, "capabilities": capabilities,
                    "delegations": delegated}
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def select_client_account(self,user_id,account_id):
        db=self._connect()
        try:
            return db.execute("""SELECT a.id AS account_id,a.name,m.role FROM core_memberships m JOIN core_accounts a ON a.id=m.account_id
                JOIN core_users u ON u.id=m.user_id JOIN core_account_administration_state s
                  ON s.account_id=a.id AND s.state='active'
                WHERE m.user_id=? AND m.account_id=? AND u.status='active' AND a.status='active'""",(user_id,account_id)).fetchone()
        finally: db.close()

    def grant_permission(self,actor,user_id,account_id,capability,*,resource_id="*",
                         resource_type=None):
        capability=self._capability(capability)
        resource_id = _text(resource_id, 64)
        resource_type = self._normalize_resource_scope(capability, resource_id, resource_type)
        now=_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("""SELECT 1 FROM core_users u JOIN core_memberships m ON m.user_id=u.id JOIN core_accounts a ON a.id=m.account_id
                JOIN core_account_administration_state s ON s.account_id=a.id AND s.state='active'
                WHERE u.id=? AND u.role='client' AND u.status='active' AND m.account_id=? AND a.status='active'""",(user_id,account_id)).fetchone(): raise ValueError("membership_required")
            self._validate_resource_grant(db, account_id, capability, resource_type, resource_id)
            table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
            db.execute(f"""INSERT INTO {table}
                (user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at,resource_type)
                VALUES(?,?,?,?,?,?,NULL,?)
                ON CONFLICT(user_id,account_id,capability,resource_type,resource_id)
                DO UPDATE SET granted_by=excluded.granted_by,granted_at=excluded.granted_at,
                              revoked_at=NULL""",
                (user_id,account_id,capability,resource_id,actor,now,resource_type))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'permission.granted','permission',?)",(now,actor,user_id+":"+account_id+":"+capability+":"+resource_type+":"+resource_id))
            db.commit()
        except Exception: db.rollback(); raise
        finally: db.close()

    def revoke_permission(self,actor,user_id,account_id,capability,*,resource_id="*",
                          resource_type=None):
        capability=self._capability(capability)
        resource_id = _text(resource_id, 64)
        resource_type = self._normalize_resource_scope(capability, resource_id, resource_type,
                                                       for_revoke=True)
        table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
        now=_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed=db.execute(f"UPDATE {table} SET revoked_at=? WHERE user_id=? AND account_id=? AND capability=? AND resource_type=? AND resource_id=? AND revoked_at IS NULL",(now,user_id,account_id,capability,resource_type,resource_id)).rowcount
            if changed:
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'permission.revoked','permission',?)",(now,actor,user_id+":"+account_id+":"+capability+":"+resource_type+":"+resource_id))
            db.commit(); return changed==1
        except Exception: db.rollback(); raise
        finally: db.close()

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

    def has_permission(self,user_id,account_id,capability,resource_id=None,*,resource_type=None):
        capability=self._capability(capability)
        if resource_id in (None, "*"):
            resource_type = "*"
        else:
            try:
                resource_type = self._normalize_resource_scope(
                    capability, resource_id, resource_type)
            except ValueError:
                return False
        db=self._connect()
        try:
            return self._has_permission(db, user_id, account_id, capability, resource_id,
                                        resource_type=resource_type)
        finally: db.close()

    def _has_permission(self, db, user_id, account_id, capability, resource_id=None,
                        _seen=None, *, resource_type=None):
        seen = set() if _seen is None else _seen
        if user_id in seen:
            return False
        seen = seen | {user_id}
        member = db.execute("""SELECT 1 FROM core_users u
            JOIN core_memberships m ON m.user_id=u.id
            JOIN core_accounts a ON a.id=m.account_id
            JOIN core_account_administration_state s
              ON s.account_id=a.id AND s.state='active'
            WHERE u.id=? AND u.role='client' AND u.status='active'
              AND m.account_id=? AND a.status='active'""", (user_id, account_id)).fetchone()
        if not member:
            return False
        resource_type = resource_type or "*"
        if resource_id not in (None, "*") and not self._resource_is_owned(
                db, account_id, resource_type, resource_id):
            return False
        override = db.execute("""SELECT effect FROM core_account_permission_overrides
            WHERE account_id=? AND capability=? AND resource_type IN (?, '*')
            ORDER BY CASE effect WHEN 'deny' THEN 0 ELSE 1 END,
                     CASE resource_type WHEN ? THEN 0 ELSE 1 END LIMIT 1""",
            (account_id, capability, resource_type, resource_type)).fetchone()
        if override is not None and override[0] == "deny":
            return False
        account_exception = override is not None and override[0] == "allow"
        assignment_count = db.execute(
            "SELECT COUNT(*) FROM core_account_packages WHERE account_id=?",
            (account_id,)).fetchone()[0]
        if assignment_count and not account_exception:
            entitlement_type = resource_type
            entitled = db.execute("""SELECT 1 FROM core_account_packages ap
                JOIN core_packages p ON p.id=ap.package_id AND p.status='active'
                JOIN core_package_entitlements e ON e.package_id=ap.package_id
                  AND e.package_version=ap.package_version
                WHERE ap.account_id=? AND ap.status='active' AND ap.starts_at<=?
                  AND (ap.ends_at IS NULL OR ap.ends_at>?) AND e.capability=?
                  AND e.resource_type IN ('*',?) LIMIT 1""",
                (account_id, _now(), _now(), capability, entitlement_type)).fetchone()
            service_entitled = self._service_entitles(
                db, account_id, capability, entitlement_type)
            if not entitled and not service_entitled:
                return False
        grant_table = ("core_user_permission_grants" if capability == "servers:view"
                       else "core_plugin_permission_grants")
        grants = db.execute(f"""SELECT g.granted_by FROM {grant_table} g
            JOIN core_users u ON u.id=g.user_id
            JOIN core_memberships m ON m.user_id=g.user_id AND m.account_id=g.account_id
            JOIN core_accounts a ON a.id=m.account_id
            WHERE g.user_id=? AND g.account_id=? AND g.capability=?
              AND g.revoked_at IS NULL AND u.status='active'
              AND m.account_id=? AND a.status='active'
              AND ((g.resource_type='*' AND g.resource_id='*')
                OR (g.resource_type=? AND g.resource_id=?))""",
            (user_id, account_id, capability, account_id, resource_type,
             resource_id or "")).fetchall()
        for grant in grants:
            grantor = db.execute("SELECT role,status FROM core_users WHERE id=?",
                                 (grant["granted_by"],)).fetchone()
            # Old installations may contain a grant whose administrative actor
            # predates the Core identity table; preserve those root grants.
            if grantor is None:
                return True
            if grantor["role"] == "client":
                manager = db.execute("""SELECT 1 FROM core_memberships
                    WHERE user_id=? AND account_id=? AND role='manager'""",
                    (grant["granted_by"], account_id)).fetchone()
                if manager is None:
                    continue
                if self._has_permission(db, grant["granted_by"], account_id,
                                        capability, resource_id, seen,
                                        resource_type=resource_type):
                    return True
                continue
            return True
        return False

    def delegate_permission(self, actor_id, target_user_id, account_id, capability):
        """Delegate only an account-wide right currently held by an account manager."""
        actor_id = _text(actor_id, 64)
        target_user_id = _text(target_user_id, 64)
        account_id = _text(account_id, 64)
        capability = self._capability(capability)
        if capability == "servers:view":
            table = "core_user_permission_grants"
        else:
            table = "core_plugin_permission_grants"
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            actor = db.execute("""SELECT u.id FROM core_users u
                JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id
                JOIN core_account_administration_state s
                  ON s.account_id=a.id AND s.state='active'
                WHERE u.id=? AND u.role='client' AND u.status='active'
                  AND m.account_id=? AND m.role='manager' AND a.status='active'""",
                (actor_id, account_id)).fetchone()
            if actor is None or not self._has_permission(
                    db, actor_id, account_id, capability):
                raise ValueError("delegation_not_authorized")
            target = db.execute("""SELECT 1 FROM core_users u
                JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id
                JOIN core_account_administration_state s
                  ON s.account_id=a.id AND s.state='active'
                WHERE u.id=? AND u.role='client' AND u.status='active'
                  AND m.account_id=? AND a.status='active'""",
                (target_user_id, account_id)).fetchone()
            if target is None or target_user_id == actor_id:
                raise ValueError("membership_required")
            if db.execute(f"SELECT 1 FROM {table} WHERE user_id=? AND account_id=? "
                          "AND capability=? AND resource_id='*' AND resource_type='*' "
                          "AND revoked_at IS NULL",
                          (target_user_id, account_id, capability)).fetchone():
                raise ValueError("permission_already_granted")
            db.execute(f"""INSERT INTO {table}
                (user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at,resource_type)
                VALUES(?,?,?,'*',?,?,NULL,'*')
                ON CONFLICT(user_id,account_id,capability,resource_type,resource_id) DO UPDATE SET
                  granted_by=excluded.granted_by,granted_at=excluded.granted_at,
                  revoked_at=NULL""",
                (target_user_id, account_id, capability, actor_id, now))
            entity_id = f"{target_user_id}:{account_id}:{capability}:*"
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?, 'permission.delegated','permission',?)",
                       (now, actor_id, entity_id))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def revoke_delegated_permission(self, actor_id, target_user_id, account_id, capability):
        """An active manager may revoke only their own account delegation."""
        actor_id = _text(actor_id, 64)
        target_user_id = _text(target_user_id, 64)
        account_id = _text(account_id, 64)
        capability = self._capability(capability)
        table = ("core_user_permission_grants" if capability == "servers:view"
                 else "core_plugin_permission_grants")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            manager = db.execute("""SELECT 1 FROM core_users u
                JOIN core_memberships m ON m.user_id=u.id
                JOIN core_accounts a ON a.id=m.account_id
                JOIN core_account_administration_state s
                  ON s.account_id=a.id AND s.state='active'
                WHERE u.id=? AND u.role='client' AND u.status='active'
                  AND m.account_id=? AND m.role='manager' AND a.status='active'""",
                (actor_id, account_id)).fetchone()
            if manager is None:
                raise ValueError("delegation_not_authorized")
            changed = db.execute(f"""UPDATE {table} SET revoked_at=?
                WHERE user_id=? AND account_id=? AND capability=? AND resource_id='*'
                  AND resource_type='*'
                  AND granted_by=? AND revoked_at IS NULL""",
                (now, target_user_id, account_id, capability, actor_id)).rowcount
            if changed != 1:
                raise ValueError("delegated_permission_not_found")
            entity_id = f"{target_user_id}:{account_id}:{capability}:*"
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?, 'permission.delegation_revoked','permission',?)",
                       (now, actor_id, entity_id))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _normalize_resource_scope(self, capability, resource_id, resource_type,
                                  *, for_revoke=False):
        if resource_id == "*":
            if resource_type not in (None, "*"):
                raise ValueError("resource_scope_invalid")
            return "*"
        if resource_type is None:
            if capability == "servers:view":
                return "servers"
            if for_revoke:
                return "legacy-untyped"
            raise ValueError("resource_scope_unavailable")
        resource_type = self._resource_type(resource_type)
        if for_revoke and resource_type == "legacy-untyped":
            return resource_type
        if resource_type in {"*", "legacy-untyped"}:
            raise ValueError("resource_type_invalid")
        if resource_type == "servers" and capability != "servers:view":
            raise ValueError("resource_scope_unavailable")
        return resource_type

    def _resolve_resource_context(self, resource_type, resource_id):
        try:
            if resource_type in {"servers", "services"}:
                db = self._connect()
                try:
                    if resource_type == "servers":
                        row = db.execute(
                            "SELECT id,account_id FROM core_servers WHERE id=?",
                            (resource_id,)).fetchone()
                        context = (ResourceContext("servers", row["id"],
                                    row["account_id"], True) if row else None)
                    else:
                        row = db.execute("""SELECT id,account_id,status
                            FROM core_account_services WHERE id=?""", (resource_id,)).fetchone()
                        context = (ResourceContext("services", row["id"],
                                    row["account_id"], row["status"] in {
                                        "linked", "unprovisioned", "active"}) if row else None)
                finally:
                    db.close()
            else:
                resolver = self.resource_resolvers.get(resource_type)
                context = resolver(resource_id) if resolver else None
            if (not isinstance(context, ResourceContext)
                    or context.resource_type != resource_type
                    or context.resource_id != resource_id
                    or not isinstance(context.owner_account_id, str)
                    or not context.owner_account_id
                    or context.active is not True):
                return None
            return context
        except Exception:
            return None

    def _resource_is_owned(self, db, account_id, resource_type, resource_id):
        if resource_type == "servers":
            return db.execute("SELECT 1 FROM core_servers WHERE id=? AND account_id=?",
                              (resource_id, account_id)).fetchone() is not None
        if resource_type == "services":
            return db.execute("""SELECT 1 FROM core_account_services
                WHERE id=? AND account_id=? AND status IN ('linked','unprovisioned','active')""",
                (resource_id, account_id)).fetchone() is not None
        context = self._resolve_resource_context(resource_type, resource_id)
        return context is not None and context.owner_account_id == account_id

    def _validate_resource_grant(self, db, account_id, capability, resource_type,
                                 resource_id):
        if resource_type == "*" and resource_id == "*":
            return
        if resource_type == "legacy-untyped":
            raise ValueError("resource_scope_unavailable")
        if resource_type == "servers" and capability != "servers:view":
            raise ValueError("resource_scope_unavailable")
        if resource_type == "servers":
            row = db.execute("SELECT account_id FROM core_servers WHERE id=?",
                             (resource_id,)).fetchone()
            context = ResourceContext("servers", resource_id, row[0], True) if row else None
        elif resource_type == "services":
            row = db.execute("""SELECT account_id,status FROM core_account_services
                WHERE id=?""", (resource_id,)).fetchone()
            context = (ResourceContext("services", resource_id, row["account_id"],
                        row["status"] in {"linked", "unprovisioned", "active"})
                       if row else None)
        else:
            context = self._resolve_resource_context(resource_type, resource_id)
        if context is None:
            raise ValueError("resource_scope_unavailable")
        if context.owner_account_id != account_id:
            raise ValueError("resource_not_owned")

    @staticmethod
    def _capability(value):
        value = _text(value, 120)
        if not re.fullmatch(r"[a-z][a-z0-9_-]*(?::[a-z][a-z0-9_.-]*)?", value):
            raise ValueError("capability_invalid")
        return value

    def _normalize_package_entitlements(self, capabilities, entitlements, *,
                                        allowed_capabilities=None,
                                        allowed_resource_types=None):
        if not isinstance(capabilities, (list, tuple)) or len(capabilities) > 100:
            raise ValueError("package_definition_invalid")
        pairs = []
        if entitlements is None:
            pairs.extend((self._capability(value), "*") for value in capabilities)
        else:
            if not isinstance(entitlements, (list, tuple)) or len(entitlements) > 100:
                raise ValueError("package_definition_invalid")
            pairs.extend((self._capability(value), "*") for value in capabilities)
            for item in entitlements:
                if not isinstance(item, (list, tuple)) or len(item) != 2:
                    raise ValueError("package_definition_invalid")
                capability = self._capability(item[0])
                resource_type = "*" if item[1] == "*" else self._resource_type(item[1])
                if resource_type != "*" and resource_type not in {"servers", "services"} \
                        and resource_type not in self.resource_resolvers:
                    raise ValueError("resource_scope_unavailable")
                if allowed_resource_types is not None and resource_type not in allowed_resource_types:
                    raise ValueError("resource_scope_unavailable")
                pairs.append((capability, resource_type))
        if len(pairs) > 100:
            raise ValueError("package_definition_invalid")
        if allowed_capabilities is not None and not {
                capability for capability, _ in pairs}.issubset(allowed_capabilities):
            raise ValueError("capability_invalid")
        return sorted(set(pairs))

    def create_package(self, actor, name, description, capabilities, *, allowed_capabilities=None,
                       entitlements=None, allowed_resource_types=None):
        """Create package v1; definitions are immutable and contain no secrets."""
        import json
        actor, name = _text(actor, 200), _text(name)
        description = _optional_text(description, 1000, multiline=True)
        entitlement_rows = self._normalize_package_entitlements(
            capabilities, entitlements, allowed_capabilities=allowed_capabilities,
            allowed_resource_types=allowed_resource_types)
        normalized = sorted({capability for capability, _ in entitlement_rows})
        definition = {"capabilities": normalized, "entitlements": [
            {"capability": capability, "resource_type": resource_type}
            for capability, resource_type in entitlement_rows]}
        package_id, now = "pkg_" + uuid4().hex, _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO core_packages VALUES(?,?,?,'active',?,?)",(package_id,name,description,now,now))
            db.execute("INSERT INTO core_package_versions VALUES(?,1,?,?,?)",(package_id,json.dumps(definition,sort_keys=True,separators=(",",":")),actor,now))
            db.executemany("INSERT INTO core_package_entitlements VALUES(?,?,?,?,?)",
                           [(package_id, 1, capability, resource_type, now)
                            for capability, resource_type in entitlement_rows])
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'package.created','package',?)",(now,actor,package_id))
            db.commit(); return package_id
        except sqlite3.IntegrityError as exc:
            db.rollback(); raise ValueError("package_name_already_exists") from exc
        except Exception: db.rollback(); raise
        finally: db.close()

    def create_package_version(self, actor, package_id, capabilities, *, allowed_capabilities=None,
                               entitlements=None, allowed_resource_types=None):
        """Publish a new immutable package definition without changing existing assignments."""
        import json
        actor, package_id = _text(actor, 200), _text(package_id, 64)
        entitlement_rows = self._normalize_package_entitlements(
            capabilities, entitlements, allowed_capabilities=allowed_capabilities,
            allowed_resource_types=allowed_resource_types)
        normalized = sorted({capability for capability, _ in entitlement_rows})
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            package = db.execute("SELECT status FROM core_packages WHERE id=?", (package_id,)).fetchone()
            if package is None or package["status"] != "active":
                raise ValueError("record_not_available")
            version = db.execute("SELECT COALESCE(MAX(version),0)+1 FROM core_package_versions WHERE package_id=?",(package_id,)).fetchone()[0]
            definition = {"capabilities": normalized, "entitlements": [
                {"capability": capability, "resource_type": resource_type}
                for capability, resource_type in entitlement_rows]}
            db.execute("INSERT INTO core_package_versions VALUES(?,?,?,?,?)",
                       (package_id, version, json.dumps(definition, sort_keys=True,
                                                        separators=(",", ":")), actor, now))
            db.executemany("INSERT INTO core_package_entitlements VALUES(?,?,?,?,?)",
                           [(package_id, version, capability, resource_type, now)
                            for capability, resource_type in entitlement_rows])
            db.execute("UPDATE core_packages SET updated_at=? WHERE id=?",(now,package_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?, 'package.version_created','package',?)",(now,actor,package_id+":"+str(version)))
            db.commit(); return version
        except Exception: db.rollback(); raise
        finally: db.close()

    def assign_package(self, actor, account_id, package_id):
        actor, account_id, package_id = _text(actor,200), _text(account_id,64), _text(package_id,64)
        now, assignment = _now(), "ap_" + uuid4().hex
        db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT p.status,MAX(v.version) AS version FROM core_packages p JOIN core_package_versions v ON v.package_id=p.id WHERE p.id=? GROUP BY p.id",(package_id,)).fetchone()
            account=db.execute("SELECT status FROM core_accounts WHERE id=?",(account_id,)).fetchone()
            if row is None or row["status"]!="active" or account is None or account[0]!="active": raise ValueError("record_not_available")
            db.execute("INSERT INTO core_account_packages VALUES(?,?,?,?,'active',?,NULL,?,?)",(assignment,account_id,package_id,row["version"],now,actor,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'package.assigned','account_package',?)",(now,actor,assignment))
            db.commit(); return assignment
        except sqlite3.IntegrityError as exc:
            db.rollback(); raise ValueError("package_already_assigned") from exc
        except Exception: db.rollback(); raise
        finally: db.close()

    def set_package_assignment_status(self, actor, assignment_id, status):
        actor, assignment_id = _text(actor, 200), _text(assignment_id, 64)
        if status not in {"active", "suspended", "ended"}:
            raise ValueError("package_assignment_status_invalid")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT status FROM core_account_packages WHERE id=?",
                             (assignment_id,)).fetchone()
            if row is None:
                raise ValueError("record_not_found")
            if row["status"] == status:
                db.commit()
                return
            db.execute("UPDATE core_account_packages SET status=?, ends_at=? WHERE id=?",
                       (status, now if status == "ended" else None, assignment_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?,?,?,?)", (now, actor, "package.assignment_" + status,
                                               "account_package", assignment_id))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def create_account_service(self, actor, account_id, name, service_type, *, status="unprovisioned", plugin_id=None, reference="", allowed_services=None):
        actor,account_id,name,service_type=_text(actor,200),_text(account_id,64),_text(name),_text(service_type,80)
        if status not in {"linked","unprovisioned"}: raise ValueError("service_state_invalid")
        plugin_id=_optional_text(plugin_id or "",80) or None
        reference=_optional_text(reference,254)
        service,now="svc_"+uuid4().hex,_now(); db=self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if allowed_services is not None and (plugin_id, service_type) not in allowed_services:
                raise ValueError("service_not_declared")
            if not db.execute("SELECT 1 FROM core_accounts WHERE id=? AND status='active'",(account_id,)).fetchone(): raise ValueError("record_not_available")
            db.execute("INSERT INTO core_account_services VALUES(?,?,?,?,?,?,?,?,?,?)",(service,account_id,name,service_type,status,plugin_id,reference,actor,now,now))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) VALUES(?,?,'service.registered','service',?)",(now,actor,service))
            db.commit(); return service
        except Exception: db.rollback(); raise
        finally: db.close()

    def set_account_service_status(self, actor, service_id, status):
        actor, service_id = _text(actor, 200), _text(service_id, 64)
        if status not in {"suspended", "ended"}:
            raise ValueError("service_state_invalid")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT status FROM core_account_services WHERE id=?",
                             (service_id,)).fetchone()
            if row is None:
                raise ValueError("record_not_found")
            if row["status"] == "ended" and status != "ended":
                raise ValueError("service_state_invalid")
            if row["status"] == status:
                db.commit()
                return
            db.execute("UPDATE core_account_services SET status=?,updated_at=? WHERE id=?",
                       (status, now, service_id))
            db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                       "VALUES(?,?,?,?,?)", (now, actor, "service." + status, "service", service_id))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def set_account_permission_override(self, actor, account_id, capability, resource_type, effect, reason):
        actor,account_id=_text(actor,200),_text(account_id,64)
        capability=self._capability(capability)
        resource_type = ("*" if resource_type == "*" else self._resource_type(resource_type))
        if resource_type != "*" and resource_type not in {"servers", "services"} \
                and resource_type not in self.resource_resolvers:
            raise ValueError("resource_scope_unavailable")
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

    def clear_account_permission_override(self, actor, account_id, capability,
                                          resource_type):
        actor, account_id = _text(actor, 200), _text(account_id, 64)
        capability = self._capability(capability)
        resource_type = "*" if resource_type == "*" else self._resource_type(resource_type)
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("""DELETE FROM core_account_permission_overrides
                WHERE account_id=? AND capability=? AND resource_type=?""",
                (account_id, capability, resource_type)).rowcount
            if changed != 1:
                raise ValueError("record_not_found")
            db.execute("""INSERT INTO core_admin_audit
                (occurred_at,actor_id,event,entity_type,entity_id)
                VALUES(?,?, 'permission.override_cleared','permission_override',?)""",
                (now, actor, account_id + ":" + capability + ":" + resource_type))
            db.commit()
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

    def resolve_resource_context(self, resource_id, resource_type=None):
        """Resolve an opaque resource through a Core-owned resolver."""
        if not isinstance(resource_id, str):
            return None
        if resource_type is None:
            resource_type = "servers"
        try:
            resource_type = self._resource_type(resource_type)
        except ValueError:
            return None
        return self._resolve_resource_context(resource_type, resource_id)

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

    def has_server_access(self, user_id, account_id):
        """Return whether the member can see any server in this account."""
        if self.has_permission(user_id, account_id, "servers:view"):
            return True
        db = self._connect()
        try:
            ids = [row[0] for row in db.execute(
                "SELECT id FROM core_servers WHERE account_id=?", (account_id,))]
        finally:
            db.close()
        return any(self.has_permission(user_id, account_id, "servers:view", ident)
                   for ident in ids)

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

    def mutate(self, actor, action, values, *, allowed_permissions=None):
        actor = _text(actor, 200)
        db = self._connect()
        now = _now()
        try:
            db.execute("BEGIN IMMEDIATE")
            result_id = None
            previous_email = None

            def require_active(table, record_id, *, user=False):
                # Table names are fixed at each call site, never browser input.
                columns = "status,role" if user else "status"
                row = db.execute(f"SELECT {columns} FROM {table} WHERE id=?",
                                 (record_id,)).fetchone()
                if row is None or (user and row["role"] != "client") or (row["status"] != "active" and
                                   not (user and row["status"] == "pending")):
                    raise ValueError("record_not_available")

            def require_other_active_manager(account_id, excluded_user_id):
                if not db.execute("""SELECT 1 FROM core_memberships m
                    JOIN core_users u ON u.id=m.user_id
                    JOIN core_accounts a ON a.id=m.account_id
                    JOIN core_account_administration_state s
                      ON s.account_id=a.id AND s.state='active'
                    WHERE m.account_id=? AND m.user_id<>? AND m.role='manager'
                      AND u.role='client' AND u.status='active' AND a.status='active'
                    LIMIT 1""", (account_id, excluded_user_id)).fetchone():
                    raise ValueError("last_account_manager_required")

            entity_id = ""
            if action == "account_create":
                entity_id, name = "acc_"+uuid4().hex, _text(values.get("name"))
                db.execute("INSERT INTO core_accounts VALUES(?,?,'active',?,?)", (entity_id,name,now,now))
                db.execute("INSERT INTO core_account_administration_state VALUES(?,'setup',?,?)",
                           (entity_id, actor, now))
                entity, event = "account", "account.created"
            elif action == "account_create_managed":
                entity_id, name = "acc_" + uuid4().hex, _text(values.get("name"))
                manager_id = _text(values.get("manager_user_id"), 64)
                manager = db.execute("""SELECT id FROM core_users WHERE id=?
                    AND role='client' AND status='active'""", (manager_id,)).fetchone()
                if manager is None:
                    raise ValueError("account_manager_invalid")
                db.execute("INSERT INTO core_accounts VALUES(?,?,'active',?,?)",
                           (entity_id, name, now, now))
                db.execute("INSERT INTO core_account_administration_state VALUES(?,'setup',?,?)",
                           (entity_id, actor, now))
                db.execute("INSERT INTO core_memberships VALUES(?,?,'manager',?)",
                           (manager_id, entity_id, now))
                self._mark_account_ready_if_manager_active(db, entity_id, actor, now)
                db.execute("""INSERT INTO core_admin_audit
                    (occurred_at,actor_id,event,entity_type,entity_id)
                    VALUES(?,?,'membership.created','membership',?)""",
                    (now, actor, manager_id + ":" + entity_id))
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
                    previous_email_row = db.execute(
                        "SELECT email FROM core_users WHERE id=?", (entity_id,)).fetchone()
                    previous_email = previous_email_row["email"] if previous_email_row else None
                    cur = db.execute("""UPDATE core_users SET display_name=?,email=?,updated_at=?
                        WHERE id=? AND role='client' AND local_admin_id IS NULL""",
                        (display,email,now,entity_id))
                    event = "user.updated"
                else:
                    managed_accounts = db.execute("""SELECT m.account_id
                        FROM core_memberships m
                        JOIN core_users u ON u.id=m.user_id
                        JOIN core_accounts a ON a.id=m.account_id
                        JOIN core_account_administration_state s
                          ON s.account_id=a.id AND s.state='active'
                        WHERE m.user_id=? AND m.role='manager'
                          AND u.role='client' AND u.status='active' AND a.status='active'""",
                        (entity_id,)).fetchall()
                    for membership in managed_accounts:
                        require_other_active_manager(membership["account_id"], entity_id)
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
                if db.execute("SELECT 1 FROM core_memberships WHERE user_id=? AND account_id=?",
                              (user_id, account_id)).fetchone():
                    raise ValueError("membership_already_exists")
                db.execute("INSERT INTO core_memberships VALUES(?,?,?,?)",
                           (user_id, account_id, role, now))
                member_status = db.execute("SELECT status FROM core_users WHERE id=?",
                                           (user_id,)).fetchone()[0]
                if role == "manager" and member_status == "active":
                    self._mark_account_ready_if_manager_active(db, account_id, actor, now)
                result_id = user_id
                entity_id, entity, event = user_id + ":" + account_id, "membership", "membership.created"
            elif action == "membership_add":
                entity_id, account_id, user_id = uuid4().hex, _text(values.get("account_id"),64), _text(values.get("user_id"),64)
                require_active("core_accounts", account_id)
                require_active("core_users", user_id, user=True)
                role = values.get("role")
                if role not in ("member","manager"): raise ValueError("role_invalid")
                if db.execute("SELECT 1 FROM core_memberships WHERE user_id=? AND account_id=?",
                              (user_id,account_id)).fetchone():
                    raise ValueError("membership_already_exists")
                db.execute("INSERT INTO core_memberships VALUES(?,?,?,?)", (user_id,account_id,role,now))
                user_status = db.execute("SELECT status FROM core_users WHERE id=?",
                                         (user_id,)).fetchone()[0]
                if role == "manager" and user_status == "active":
                    self._mark_account_ready_if_manager_active(db, account_id, actor, now)
                entity, event = "membership", "membership.created"
            elif action == "membership_role_update":
                user_id = _text(values.get("user_id"), 64)
                account_id = _text(values.get("account_id"), 64)
                role = values.get("role")
                if role not in ("member", "manager"):
                    raise ValueError("role_invalid")
                membership = db.execute("""SELECT m.role,u.status,a.status AS account_status,
                    s.state AS administration_state FROM core_memberships m
                    JOIN core_users u ON u.id=m.user_id
                    JOIN core_accounts a ON a.id=m.account_id
                    JOIN core_account_administration_state s ON s.account_id=a.id
                    WHERE m.user_id=? AND m.account_id=? AND u.role='client'""",
                    (user_id, account_id)).fetchone()
                if membership is None:
                    raise ValueError("record_not_found")
                if membership["role"] == role:
                    raise ValueError("membership_role_unchanged")
                if (membership["role"] == "manager" and role != "manager"
                        and membership["status"] == "active"
                        and membership["account_status"] == "active"
                        and membership["administration_state"] == "active"):
                    require_other_active_manager(account_id, user_id)
                db.execute("UPDATE core_memberships SET role=? WHERE user_id=? AND account_id=?",
                           (role, user_id, account_id))
                if role == "manager" and membership["status"] == "active":
                    self._mark_account_ready_if_manager_active(db, account_id, actor, now)
                entity_id, entity, event = (user_id + ":" + account_id,
                                            "membership", "membership.role_changed")
            elif action == "membership_remove":
                user_id, account_id = _text(values.get("user_id"),64), _text(values.get("account_id"),64)
                membership = db.execute("""SELECT m.role,u.status,a.status AS account_status
                    FROM core_memberships m JOIN core_users u ON u.id=m.user_id
                    JOIN core_accounts a ON a.id=m.account_id
                    JOIN core_account_administration_state s
                      ON s.account_id=a.id AND s.state='active'
                    WHERE m.user_id=? AND m.account_id=?""", (user_id, account_id)).fetchone()
                if (membership is not None and membership["role"] == "manager"
                        and membership["status"] == "active"
                        and membership["account_status"] == "active"):
                    require_other_active_manager(account_id, user_id)
                cur = db.execute("DELETE FROM core_memberships WHERE user_id=? AND account_id=?", (user_id,account_id))
                if cur.rowcount != 1: raise ValueError("record_not_found")
                entity_id, entity, event = user_id + ":" + account_id, "membership", "membership.revoked"
            elif action == "permission_grant":
                user_id,account_id=_text(values.get("user_id"),64),_text(values.get("account_id"),64)
                capability=self._capability(values.get("capability"))
                resource_id=_text(values.get("resource_id", "*"),64)
                resource_type=self._normalize_resource_scope(
                    capability, resource_id, values.get("resource_type"))
                if (allowed_permissions is not None
                        and capability not in allowed_permissions):
                    raise ValueError("capability_invalid")
                if not db.execute("""SELECT 1 FROM core_users u JOIN core_memberships m ON m.user_id=u.id JOIN core_accounts a ON a.id=m.account_id
                    JOIN core_account_administration_state s ON s.account_id=a.id AND s.state='active'
                    WHERE u.id=? AND u.role='client' AND u.status='active' AND m.account_id=? AND a.status='active'""",(user_id,account_id)).fetchone():
                    raise ValueError("membership_required")
                self._validate_resource_grant(db, account_id, capability, resource_type,
                                              resource_id)
                table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
                db.execute(f"""INSERT INTO {table}
                    (user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at,resource_type)
                    VALUES(?,?,?,?,?,?,NULL,?)
                    ON CONFLICT(user_id,account_id,capability,resource_type,resource_id)
                    DO UPDATE SET granted_by=excluded.granted_by,granted_at=excluded.granted_at,
                                  revoked_at=NULL""",
                    (user_id,account_id,capability,resource_id,actor,now,resource_type))
                entity_id,entity,event=user_id+":"+account_id+":"+capability+":"+resource_type+":"+resource_id,"permission","permission.granted"
            elif action == "permission_revoke":
                user_id,account_id=_text(values.get("user_id"),64),_text(values.get("account_id"),64)
                capability=self._capability(values.get("capability"))
                resource_id=_text(values.get("resource_id", "*"),64)
                resource_type=self._normalize_resource_scope(
                    capability, resource_id, values.get("resource_type"), for_revoke=True)
                table = "core_user_permission_grants" if capability == "servers:view" else "core_plugin_permission_grants"
                cur=db.execute(f"UPDATE {table} SET revoked_at=? WHERE user_id=? AND account_id=? AND capability=? AND resource_type=? AND resource_id=? AND revoked_at IS NULL",(now,user_id,account_id,capability,resource_type,resource_id))
                if not cur.rowcount: raise ValueError("record_not_found")
                entity_id,entity,event=user_id+":"+account_id+":"+capability+":"+resource_type+":"+resource_id,"permission","permission.revoked"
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
            event_types = {
                "account.created": "core.account.created",
                "account.updated": "core.account.updated",
                "account.disabled": "core.account.disabled",
                "user.created": "core.user.created",
                "user.updated": "core.user.updated",
                "user.disabled": "core.user.disabled",
                "user.recovered_pending": "core.user.recovered_pending",
                "membership.created": "core.membership.created",
                "membership.role_changed": "core.membership.role_changed",
                "membership.revoked": "core.membership.revoked",
                "permission.granted": "core.permission.granted",
                "permission.revoked": "core.permission.revoked",
                "server.created": "core.resource.created",
                "server.updated": "core.resource.updated",
            }
            event_type = event_types.get(event)
            event_account_id = None
            subject_ref = entity_id
            if entity == "account":
                event_account_id = entity_id
            elif entity in {"membership", "permission"}:
                parts = entity_id.split(":")
                if len(parts) >= 2:
                    subject_ref, event_account_id = parts[0], parts[1]
            elif entity == "server":
                server_owner = db.execute(
                    "SELECT account_id FROM core_servers WHERE id=?", (entity_id,)).fetchone()
                if server_owner is not None:
                    event_account_id = server_owner["account_id"]
            if event_type:
                emit_on_connection(db, event_type=event_type, producer="core",
                    account_id=event_account_id, subject_ref=subject_ref,
                    payload={"entity_type": entity, "operation": event.split(".")[-1]},
                    idempotency_key="domain-" + uuid4().hex, occurred_at=now)
            if action == "account_create_managed":
                emit_on_connection(db, event_type="core.membership.created",
                    producer="core", account_id=event_account_id,
                    subject_ref=manager_id,
                    payload={"entity_type": "membership", "operation": "created"},
                    idempotency_key="domain-" + uuid4().hex, occurred_at=now)
            if (action == "user_update" and previous_email is not None
                    and previous_email.casefold() != values.get("email", "").strip().casefold()):
                emit_on_connection(db, event_type="core.user.email_changed",
                    producer="core", subject_ref=entity_id,
                    payload={"email_changed": True},
                    idempotency_key="email-change-" + uuid4().hex, occurred_at=now)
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
