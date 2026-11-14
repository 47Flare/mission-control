"""Plugin-owned SQLite inventory with a durable Resource Registry outbox."""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import uuid


class InventoryValidationError(ValueError):
    pass


class RegistrySyncError(RuntimeError):
    pass


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_TEXT = {
    "name": 120, "description": 1000, "server_type": 32,
    "environment": 32, "status": 16, "hostname": 253,
    "ip_address": 45, "management_protocol": 40,
    "operating_system": 100, "ssh_fingerprint": 255,
    "ownership": 24,
}
_CHOICES = {
    "server_type": {"physical", "virtual", "vps", "external"},
    "environment": {"production", "staging", "development"},
    "status": {"active", "inactive", "archived"},
    "ownership": {"internal", "client", "third_party"},
}
_INSTANCE_TEXT = {"name": 120, "external_id": 255, "status": 16,
                  "environment": 32, "operating_system": 100,
                  "virtualization_technology": 100, "description": 1000}
_INSTANCE_KINDS = {"virtual_machine", "container"}
_HOST_KINDS = {"server", "virtual_machine", "container"}
_RELATIONS = {
    ("virtual_machine", "server"): "servers-manager.virtual_machine.hosted_on_server",
    ("virtual_machine", "virtual_machine"): "servers-manager.virtual_machine.hosted_on_virtual_machine",
    ("container", "server"): "servers-manager.container.hosted_on_server",
    ("container", "virtual_machine"): "servers-manager.container.hosted_on_virtual_machine",
    ("container", "container"): "servers-manager.container.hosted_on_container",
}


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _mapping(value):
    return value if hasattr(value, "get") else {}


def _value(result, key):
    return result.get(key) if hasattr(result, "get") else getattr(result, key, None)


class InventoryStore:
    def __init__(self, database_path):
        default_path = not database_path
        if not database_path:
            if os.name == "nt":
                root = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "47Flare"
            else:
                root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "47flare"
            path = root / "servers-manager" / "inventory.sqlite3"
        else:
            path = Path(database_path).expanduser()
        if not path.is_absolute() or path.name in {"", ".", ".."}:
            raise ValueError("servers_manager_database_path_invalid")
        path.parent.mkdir(parents=True, exist_ok=True)
        if default_path and os.name != "nt":
            try:
                path.parent.chmod(0o700)
            except OSError:
                pass
        self.path = path
        self._init_db()

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def _init_db(self):
        db = self._connect()
        try:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS servers (
                  id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
                  server_type TEXT NOT NULL, status TEXT NOT NULL, environment TEXT NOT NULL,
                  hostname TEXT, ip_address TEXT, management_port INTEGER,
                  management_protocol TEXT, operating_system TEXT, ssh_fingerprint TEXT,
                  ownership TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS server_accounts (
                  server_id TEXT NOT NULL REFERENCES servers(id), account_id TEXT NOT NULL,
                  created_at TEXT NOT NULL, PRIMARY KEY(server_id, account_id)
                );
                CREATE TABLE IF NOT EXISTS registry_refs (
                  server_id TEXT NOT NULL REFERENCES servers(id), account_id TEXT NOT NULL,
                  resource_id TEXT NOT NULL, revision INTEGER NOT NULL,
                  PRIMARY KEY(server_id, account_id)
                );
                CREATE TABLE IF NOT EXISTS registry_outbox (
                  server_id TEXT NOT NULL REFERENCES servers(id), account_id TEXT NOT NULL,
                  desired_status TEXT NOT NULL CHECK(desired_status IN ('active','revoked')),
                  updated_at TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
                  PRIMARY KEY(server_id, account_id)
                );
                CREATE TABLE IF NOT EXISTS audit_outbox (
                  id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL,
                  fields_json TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS inventory_schema (version INTEGER NOT NULL);
                INSERT INTO inventory_schema(version)
                  SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM inventory_schema);
                CREATE TABLE IF NOT EXISTS instances (
                  id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('virtual_machine','container')),
                  name TEXT NOT NULL, external_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,
                  environment TEXT NOT NULL, operating_system TEXT NOT NULL DEFAULT '',
                  virtualization_technology TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
                  host_kind TEXT NOT NULL, host_id TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS instance_accounts (
                  instance_id TEXT NOT NULL REFERENCES instances(id), account_id TEXT NOT NULL,
                  created_at TEXT NOT NULL, PRIMARY KEY(instance_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS instance_registry_refs (
                  instance_id TEXT NOT NULL REFERENCES instances(id), account_id TEXT NOT NULL,
                  resource_id TEXT NOT NULL, revision INTEGER NOT NULL, PRIMARY KEY(instance_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS instance_registry_outbox (
                  instance_id TEXT NOT NULL REFERENCES instances(id), account_id TEXT NOT NULL,
                  desired_status TEXT NOT NULL CHECK(desired_status IN ('active','revoked')),
                  updated_at TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
                  PRIMARY KEY(instance_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS instance_registry_relations (
                  instance_id TEXT NOT NULL REFERENCES instances(id), account_id TEXT NOT NULL,
                  relation_id TEXT NOT NULL, relation_type TEXT NOT NULL,
                  host_kind TEXT NOT NULL, host_id TEXT NOT NULL,
                  PRIMARY KEY(instance_id,account_id)
                );
                CREATE INDEX IF NOT EXISTS instances_host_idx ON instances(host_kind,host_id);
                CREATE INDEX IF NOT EXISTS instance_accounts_account_idx ON instance_accounts(account_id,instance_id);
            """)
            outbox_columns = {row[1] for row in db.execute("PRAGMA table_info(registry_outbox)")}
            if "generation" not in outbox_columns:
                db.execute("ALTER TABLE registry_outbox ADD COLUMN generation INTEGER NOT NULL DEFAULT 1")
            schema_version = db.execute("SELECT version FROM inventory_schema LIMIT 1").fetchone()[0]
            if schema_version > 2:
                raise RuntimeError("servers_manager_schema_newer_than_plugin")
            if schema_version < 2:
                db.execute("UPDATE inventory_schema SET version=2")
            db.commit()
            try:
                self.path.chmod(0o600)
            except OSError:
                pass
        finally:
            db.close()

    @staticmethod
    def _normalize(form):
        values = {}
        for key, max_length in _TEXT.items():
            raw = form.get(key, "")
            if not isinstance(raw, str):
                raise InventoryValidationError("field_invalid")
            raw = raw.strip()
            if len(raw) > max_length or any(ord(char) < 32 and char not in "\t\n\r" for char in raw):
                raise InventoryValidationError("field_invalid")
            values[key] = raw
        for key, choices in _CHOICES.items():
            if values[key] not in choices:
                raise InventoryValidationError("choice_invalid")
        if not values["name"]:
            raise InventoryValidationError("name_required")
        if values["hostname"] and ("/" in values["hostname"] or "\\" in values["hostname"]):
            raise InventoryValidationError("hostname_invalid")
        if values["ip_address"]:
            try:
                ipaddress.ip_address(values["ip_address"])
            except ValueError as exc:
                raise InventoryValidationError("ip_invalid") from exc
        raw_port = form.get("management_port", "")
        if not isinstance(raw_port, str) or raw_port.strip() and not raw_port.strip().isdigit():
            raise InventoryValidationError("port_invalid")
        port = int(raw_port) if raw_port.strip() else None
        if port is not None and not 1 <= port <= 65535:
            raise InventoryValidationError("port_invalid")
        values["management_port"] = port
        return values

    @staticmethod
    def _accounts(raw):
        if not isinstance(raw, str) or len(raw) > 2048:
            raise InventoryValidationError("accounts_invalid")
        values = list(dict.fromkeys(item.strip() for item in re.split(r"[\r\n,]+", raw) if item.strip()))
        if len(values) > 100 or any(not _ID.fullmatch(item) for item in values):
            raise InventoryValidationError("account_id_invalid")
        return values

    @staticmethod
    def _row(row):
        item = dict(row)
        item["host"] = item.get("hostname") or item.get("ip_address")
        return item

    def create(self, form, account_ids):
        values, accounts = self._normalize(_mapping(form)), self._accounts(account_ids)
        ident, now = uuid.uuid4().hex, _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            fields = tuple(values)
            db.execute(f"INSERT INTO servers(id,{','.join(fields)},created_at,updated_at) "
                       f"VALUES(?,{','.join('?' for _ in fields)},?,?)",
                       (ident, *(values[key] for key in fields), now, now))
            db.executemany("INSERT INTO server_accounts VALUES(?,?,?)", [(ident, account, now) for account in accounts])
            db.executemany("INSERT INTO registry_outbox(server_id,account_id,desired_status,updated_at,generation) VALUES(?,?,?,?,1)", [(ident, account, "active" if values["status"] == "active" else "revoked", now) for account in accounts])
            self._enqueue_audit(db, "servers_manager_server_created", {
                "server_id": ident, "account_ids": accounts,
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self.get(ident)

    def update(self, server_id, form, account_ids):
        values, accounts = self._normalize(_mapping(form)), self._accounts(account_ids)
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone() is None:
                raise KeyError(server_id)
            before = {row[0] for row in db.execute("SELECT account_id FROM server_accounts WHERE server_id=?", (server_id,))}
            removed = before - set(accounts)
            becoming_inactive = values["status"] != "active"
            if removed or becoming_inactive:
                blocked = db.execute(
                    "SELECT 1 FROM instances i JOIN instance_accounts a ON a.instance_id=i.id "
                    "WHERE i.host_kind='server' AND i.host_id=? AND i.status='active' "
                    "AND (a.account_id IN ({}) OR ?) LIMIT 1".format(
                        ",".join("?" for _ in removed) or "NULL"),
                    (server_id, *sorted(removed), int(becoming_inactive))).fetchone()
                if blocked:
                    raise InventoryValidationError("server_has_active_instances")
            fields = tuple(values)
            db.execute(f"UPDATE servers SET {','.join(key+'=?' for key in fields)},updated_at=? WHERE id=?",
                       (*(values[key] for key in fields), now, server_id))
            db.execute("DELETE FROM server_accounts WHERE server_id=?", (server_id,))
            db.executemany("INSERT INTO server_accounts VALUES(?,?,?)", [(server_id, account, now) for account in accounts])
            for account in before | set(accounts):
                status = "active" if account in accounts and values["status"] == "active" else "revoked"
                db.execute("INSERT INTO registry_outbox(server_id,account_id,desired_status,updated_at,generation) VALUES(?,?,?,?,1) "
                           "ON CONFLICT(server_id,account_id) DO UPDATE SET desired_status=excluded.desired_status,"
                           "updated_at=excluded.updated_at,generation=registry_outbox.generation+1",
                           (server_id, account, status, now))
            if before != set(accounts):
                self._enqueue_audit(db, "servers_manager_server_accounts_changed", {
                    "server_id": server_id, "previous_account_ids": sorted(before),
                    "account_ids": accounts,
                }, now)
            self._enqueue_audit(db, "servers_manager_server_updated", {
                "server_id": server_id, "status": values["status"],
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self.get(server_id)

    def archive(self, server_id):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone() is None:
                raise KeyError(server_id)
            if db.execute("SELECT 1 FROM instances WHERE host_kind='server' AND host_id=? AND status='active' LIMIT 1",
                          (server_id,)).fetchone():
                raise InventoryValidationError("server_has_active_instances")
            now = _now()
            db.execute("UPDATE servers SET status='archived',updated_at=? WHERE id=?", (now, server_id))
            accounts = {r[0] for r in db.execute("SELECT account_id FROM server_accounts WHERE server_id=?", (server_id,))}
            accounts |= {r[0] for r in db.execute("SELECT account_id FROM registry_refs WHERE server_id=?", (server_id,))}
            db.executemany("INSERT INTO registry_outbox(server_id,account_id,desired_status,updated_at,generation) VALUES(?,?,?, ?,1) "
                           "ON CONFLICT(server_id,account_id) DO UPDATE SET desired_status='revoked',"
                           "updated_at=excluded.updated_at,generation=registry_outbox.generation+1",
                           [(server_id, account, "revoked", now) for account in accounts])
            self._enqueue_audit(db, "servers_manager_server_archived", {
                "server_id": server_id, "account_ids": sorted(accounts),
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def get(self, server_id):
        if not isinstance(server_id, str) or not re.fullmatch(r"[a-f0-9]{32}", server_id):
            return None
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
            return self._row(row) if row else None
        finally:
            db.close()

    def accounts(self, server_id):
        db = self._connect()
        try:
            return [r[0] for r in db.execute("SELECT account_id FROM server_accounts WHERE server_id=? ORDER BY account_id", (server_id,))]
        finally:
            db.close()

    def list_servers(self):
        db = self._connect()
        try:
            rows = [self._row(row) for row in db.execute("SELECT * FROM servers ORDER BY name COLLATE NOCASE")]
            for row in rows:
                row["accounts"] = [r[0] for r in db.execute("SELECT account_id FROM server_accounts WHERE server_id=? ORDER BY account_id", (row["id"],))]
                row["registry_sync"] = "pending" if db.execute("SELECT 1 FROM registry_outbox WHERE server_id=? LIMIT 1", (row["id"],)).fetchone() else "synced"
            return rows
        finally:
            db.close()

    def _pending(self, server_id=None):
        db = self._connect()
        try:
            query = "SELECT o.*,s.status,s.name,s.server_type,s.environment FROM registry_outbox o JOIN servers s ON s.id=o.server_id"
            args = ()
            if server_id:
                query += " WHERE o.server_id=?"
                args = (server_id,)
            return [dict(row) for row in db.execute(query + " ORDER BY o.updated_at", args)]
        finally:
            db.close()

    def _ref(self, server_id, account_id):
        db = self._connect()
        try:
            row = db.execute("SELECT resource_id,revision FROM registry_refs WHERE server_id=? AND account_id=?", (server_id, account_id)).fetchone()
            return dict(row) if row else None
        finally:
            db.close()

    def _save_ref(self, server_id, account_id, resource_id, revision, generation):
        db = self._connect()
        try:
            db.execute("INSERT INTO registry_refs VALUES(?,?,?,?) ON CONFLICT(server_id,account_id) "
                       "DO UPDATE SET resource_id=excluded.resource_id,revision=excluded.revision",
                       (server_id, account_id, resource_id, revision))
            db.execute("DELETE FROM registry_outbox WHERE server_id=? AND account_id=? AND generation=?",
                       (server_id, account_id, generation))
            db.commit()
        finally:
            db.close()

    def _clear_ref(self, server_id, account_id, generation):
        db = self._connect()
        try:
            row = db.execute("SELECT desired_status,generation FROM registry_outbox WHERE server_id=? AND account_id=?",
                             (server_id, account_id)).fetchone()
            if row and row["desired_status"] == "revoked" and row["generation"] == generation:
                db.execute("DELETE FROM registry_refs WHERE server_id=? AND account_id=?", (server_id, account_id))
                db.execute("DELETE FROM registry_outbox WHERE server_id=? AND account_id=? AND generation=?",
                           (server_id, account_id, generation))
            db.commit()
        finally:
            db.close()

    @staticmethod
    def _enqueue_audit(db, event, fields, created_at):
        db.execute("INSERT INTO audit_outbox(event,fields_json,created_at) VALUES(?,?,?)",
                   (event, json.dumps(fields, sort_keys=True, separators=(",", ":")), created_at))

    def flush_audit(self, audit_sink):
        db = self._connect()
        try:
            rows = [dict(row) for row in db.execute(
                "SELECT id,event,fields_json FROM audit_outbox ORDER BY id")]
        finally:
            db.close()
        for row in rows:
            audit_sink.emit(row["event"], json.loads(row["fields_json"]))
            db = self._connect()
            try:
                db.execute("DELETE FROM audit_outbox WHERE id=?", (row["id"],))
                db.commit()
            finally:
                db.close()

    def pending_audit_count(self):
        db = self._connect()
        try:
            return db.execute("SELECT COUNT(*) FROM audit_outbox").fetchone()[0]
        finally:
            db.close()

    def sync_server(self, server_id, registry, account_context=None):
        pending = self._pending(server_id)
        for task in pending:
            if not self._intent_matches(task, task["desired_status"]):
                continue
            ref = self._ref(server_id, task["account_id"])
            if task["desired_status"] == "active" and task["status"] == "active":
                metadata = {"name": task["name"], "server_type": task["server_type"], "environment": task["environment"]}
                # The Registry's idempotent upsert also rebinds after provider
                # epoch changes and recovers a lost local revision checkpoint.
                if not callable(account_context):
                    raise RegistrySyncError("account_context_unavailable")
                scoped_context = account_context(task["account_id"])
                if scoped_context is None:
                    raise RegistrySyncError("account_context_denied")
                service_id = registry.resolve_service_id(
                    "servers-manager.inventory", context=scoped_context)
                if not isinstance(service_id, str) or not service_id:
                    raise RegistrySyncError("service_association_unavailable")
                result = registry.register(task["account_id"], service_id, "server", server_id, metadata)
                resource_id, revision = _value(result, "id"), _value(result, "revision")
                if not isinstance(resource_id, str) or type(revision) is not int:
                    raise RegistrySyncError("registry_result_invalid")
                self._save_ref(server_id, task["account_id"], resource_id, revision, task["generation"])
            else:
                if ref is not None:
                    try:
                        registry.invalidate(ref["resource_id"], expected_revision=ref["revision"])
                    except Exception as exc:
                        # A concurrent worker may have committed this same
                        # revoke before the local reference was checkpointed.
                        if (type(exc).__name__ != "ResourceRegistryConflict"
                                or str(exc) != "resource_revision_conflict"
                                or not self._intent_matches(task, "revoked")):
                            raise
                    self._clear_ref(server_id, task["account_id"], task["generation"])
                else:
                    self._clear_ref(server_id, task["account_id"], task["generation"])
        if any(item["desired_status"] == "active" for item in self._pending(server_id)):
            raise RegistrySyncError("registry_sync_pending")

    def retry_pending(self, registry, account_context=None):
        seen = set()
        for item in self._pending():
            if item["server_id"] not in seen:
                self.sync_server(item["server_id"], registry, account_context)
                seen.add(item["server_id"])

    def _intent_matches(self, task, status):
        db = self._connect()
        try:
            row = db.execute("SELECT desired_status,generation FROM registry_outbox WHERE server_id=? AND account_id=?",
                             (task["server_id"], task["account_id"])).fetchone()
            return bool(row and row["desired_status"] == status
                        and row["generation"] == task["generation"])
        finally:
            db.close()

    @staticmethod
    def _normalize_instance(form, kind):
        if kind not in _INSTANCE_KINDS:
            raise InventoryValidationError("instance_kind_invalid")
        values = {}
        for key, limit in _INSTANCE_TEXT.items():
            raw = form.get(key, "")
            if not isinstance(raw, str):
                raise InventoryValidationError("field_invalid")
            raw = raw.strip()
            if len(raw) > limit or any(ord(c) < 32 and c not in "\t\n\r" for c in raw):
                raise InventoryValidationError("field_invalid")
            values[key] = raw
        if not values["name"]:
            raise InventoryValidationError("name_required")
        if values["status"] not in _CHOICES["status"] or values["environment"] not in _CHOICES["environment"]:
            raise InventoryValidationError("choice_invalid")
        return values

    @staticmethod
    def _host_allowed(kind, host_kind):
        return ((kind == "virtual_machine" and host_kind in {"server", "virtual_machine"})
                or (kind == "container" and host_kind in _HOST_KINDS))

    def _host_state(self, db, host_kind, host_id):
        if host_kind == "server":
            row = db.execute("SELECT status FROM servers WHERE id=?", (host_id,)).fetchone()
            return row["status"] if row else None
        row = db.execute("SELECT kind,status FROM instances WHERE id=?", (host_id,)).fetchone()
        return row["status"] if row and row["kind"] == host_kind else None

    def _host_accounts(self, db, host_kind, host_id):
        table, key = (("server_accounts", "server_id") if host_kind == "server"
                      else ("instance_accounts", "instance_id"))
        return {r[0] for r in db.execute(f"SELECT account_id FROM {table} WHERE {key}=?", (host_id,))}

    def _check_instance_host(self, db, ident, kind, host_kind, host_id, accounts):
        if host_kind not in _HOST_KINDS or not self._host_allowed(kind, host_kind):
            raise InventoryValidationError("host_kind_invalid")
        if not isinstance(host_id, str) or not re.fullmatch(r"[a-f0-9]{32}", host_id) or host_id == ident:
            raise InventoryValidationError("host_invalid")
        if self._host_state(db, host_kind, host_id) != "active":
            raise InventoryValidationError("host_unavailable")
        if not set(accounts).issubset(self._host_accounts(db, host_kind, host_id)):
            raise InventoryValidationError("host_account_mismatch")
        # Walk the single-parent chain without an artificial depth limit.
        seen = {ident} if ident else set()
        cursor_kind, cursor_id = host_kind, host_id
        while cursor_kind != "server":
            if cursor_id in seen:
                raise InventoryValidationError("infrastructure_cycle")
            seen.add(cursor_id)
            row = db.execute("SELECT host_kind,host_id FROM instances WHERE id=?", (cursor_id,)).fetchone()
            if row is None:
                raise InventoryValidationError("host_unavailable")
            cursor_kind, cursor_id = row["host_kind"], row["host_id"]

    def create_instance(self, form, kind, host_kind, host_id, account_ids):
        values, accounts = self._normalize_instance(_mapping(form), kind), self._accounts(account_ids)
        ident, now = uuid.uuid4().hex, _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._check_instance_host(db, ident, kind, host_kind, host_id, accounts)
            db.execute("INSERT INTO instances VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (ident, kind, *(values[key] for key in _INSTANCE_TEXT), host_kind, host_id, now, now))
            db.executemany("INSERT INTO instance_accounts VALUES(?,?,?)", [(ident, a, now) for a in accounts])
            db.executemany("INSERT INTO instance_registry_outbox(instance_id,account_id,desired_status,updated_at,generation) VALUES(?,?,?,?,1)",
                           [(ident, a, "active" if values["status"] == "active" else "revoked", now) for a in accounts])
            self._enqueue_audit(db, "servers_manager_instance_created", {
                "instance_id": ident, "kind": kind, "host_kind": host_kind,
                "host_id": host_id, "account_ids": accounts,
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self.get_instance(ident)

    def update_instance(self, ident, form, host_kind, host_id, account_ids):
        values, accounts = self._normalize_instance(_mapping(form), self.get_instance(ident)["kind"] if self.get_instance(ident) else None), self._accounts(account_ids)
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT kind FROM instances WHERE id=?", (ident,)).fetchone()
            if current is None:
                raise KeyError(ident)
            self._check_instance_host(db, ident, current["kind"], host_kind, host_id, accounts)
            previous_accounts = {r[0] for r in db.execute("SELECT account_id FROM instance_accounts WHERE instance_id=?", (ident,))}
            previous_accounts |= {r[0] for r in db.execute("SELECT account_id FROM instance_registry_refs WHERE instance_id=?", (ident,))}
            removed = previous_accounts - set(accounts)
            inactive = values["status"] != "active"
            if removed or inactive:
                params = [ident, *sorted(removed), int(inactive)]
                clause = ",".join("?" for _ in removed) or "NULL"
                if db.execute(f"SELECT 1 FROM instances c JOIN instance_accounts a ON a.instance_id=c.id WHERE c.host_kind IN ('virtual_machine','container') AND c.host_id=? AND c.status='active' AND (a.account_id IN ({clause}) OR ?) LIMIT 1", params).fetchone():
                    raise InventoryValidationError("instance_has_active_children")
            db.execute("UPDATE instances SET name=?,external_id=?,status=?,environment=?,operating_system=?,virtualization_technology=?,description=?,host_kind=?,host_id=?,updated_at=? WHERE id=?",
                       (*(values[key] for key in _INSTANCE_TEXT), host_kind, host_id, now, ident))
            db.execute("DELETE FROM instance_accounts WHERE instance_id=?", (ident,))
            db.executemany("INSERT INTO instance_accounts VALUES(?,?,?)", [(ident, a, now) for a in accounts])
            for account in previous_accounts | set(accounts):
                status = "active" if account in accounts and values["status"] == "active" else "revoked"
                db.execute("INSERT INTO instance_registry_outbox VALUES(?,?,?,?,1) ON CONFLICT(instance_id,account_id) DO UPDATE SET desired_status=excluded.desired_status,updated_at=excluded.updated_at,generation=instance_registry_outbox.generation+1",
                           (ident, account, status, now))
            if previous_accounts != set(accounts):
                self._enqueue_audit(db, "servers_manager_instance_accounts_changed", {
                    "instance_id": ident, "previous_account_ids": sorted(previous_accounts),
                    "account_ids": accounts,
                }, now)
            self._enqueue_audit(db, "servers_manager_instance_updated", {
                "instance_id": ident, "status": values["status"],
                "host_kind": host_kind, "host_id": host_id,
            }, now)
            # A host change replaces the per-account Registry relation.
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self.get_instance(ident)

    def archive_instance(self, ident):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT 1 FROM instances WHERE id=?", (ident,)).fetchone()
            if not row:
                raise KeyError(ident)
            if db.execute("SELECT 1 FROM instances WHERE host_kind IN ('virtual_machine','container') AND host_id=? AND status='active' LIMIT 1", (ident,)).fetchone():
                raise InventoryValidationError("instance_has_active_children")
            now = _now()
            db.execute("UPDATE instances SET status='archived',updated_at=? WHERE id=?", (now, ident))
            accounts = {r[0] for r in db.execute("SELECT account_id FROM instance_accounts WHERE instance_id=? UNION SELECT account_id FROM instance_registry_refs WHERE instance_id=?", (ident, ident))}
            db.executemany("INSERT INTO instance_registry_outbox VALUES(?,?, 'revoked', ?,1) ON CONFLICT(instance_id,account_id) DO UPDATE SET desired_status='revoked',updated_at=excluded.updated_at,generation=instance_registry_outbox.generation+1", [(ident, a, now) for a in accounts])
            self._enqueue_audit(db, "servers_manager_instance_archived", {
                "instance_id": ident, "account_ids": sorted(accounts),
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def get_instance(self, ident):
        if not isinstance(ident, str) or not re.fullmatch(r"[a-f0-9]{32}", ident):
            return None
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM instances WHERE id=?", (ident,)).fetchone()
            if not row:
                return None
            item = dict(row)
            item["accounts"] = [r[0] for r in db.execute("SELECT account_id FROM instance_accounts WHERE instance_id=? ORDER BY account_id", (ident,))]
            item["registry_sync"] = "pending" if db.execute("SELECT 1 FROM instance_registry_outbox WHERE instance_id=? LIMIT 1", (ident,)).fetchone() else "synced"
            return item
        finally:
            db.close()

    def list_instances(self):
        db = self._connect()
        try:
            rows = db.execute("SELECT * FROM instances ORDER BY name COLLATE NOCASE").fetchall()
            return [self.get_instance(row["id"]) for row in rows]
        finally:
            db.close()

    def list_hosts(self, kind):
        db = self._connect()
        try:
            servers = [dict(r) for r in db.execute("SELECT id,name,'server' AS kind,status FROM servers WHERE status='active' ORDER BY name COLLATE NOCASE")]
            instances = [dict(r) for r in db.execute("SELECT id,name,kind,status FROM instances WHERE status='active' AND kind IN ('virtual_machine','container') ORDER BY name COLLATE NOCASE")]
            return servers + instances
        finally:
            db.close()

    def hierarchy(self):
        rows = self.list_instances()
        by_id = {(row["kind"], row["id"]): row for row in rows}
        db = self._connect()
        try:
            servers = {row["id"]: dict(row) for row in db.execute("SELECT id,name,status FROM servers")}
        finally:
            db.close()
        for row in rows:
            row["host_name"] = (servers.get(row["host_id"], {}).get("name") if row["host_kind"] == "server"
                                else by_id.get((row["host_kind"], row["host_id"]), {}).get("name")) or "—"
            chain, seen, cursor = [row["name"]], {row["id"]}, row
            while cursor["host_kind"] != "server":
                parent = by_id.get((cursor["host_kind"], cursor["host_id"]))
                if parent is None or parent["id"] in seen:
                    break
                seen.add(parent["id"])
                chain.append(parent["name"])
                cursor = parent
            if cursor["host_kind"] == "server":
                server = servers.get(cursor["host_id"])
                if server:
                    chain.append(server["name"])
            row["hierarchy_path"] = " → ".join(reversed(chain))
        return rows

    def _instance_pending(self, ident=None):
        db = self._connect()
        try:
            sql = "SELECT o.*,i.kind,i.name,i.status,i.environment,i.operating_system,i.virtualization_technology,i.host_kind,i.host_id FROM instance_registry_outbox o JOIN instances i ON i.id=o.instance_id"
            args = ()
            if ident:
                sql += " WHERE o.instance_id=?"
                args = (ident,)
            return [dict(r) for r in db.execute(sql + " ORDER BY o.updated_at", args)]
        finally:
            db.close()

    def _instance_ref(self, ident, account):
        db = self._connect()
        try:
            row = db.execute("SELECT resource_id,revision FROM instance_registry_refs WHERE instance_id=? AND account_id=?", (ident, account)).fetchone()
            return dict(row) if row else None
        finally:
            db.close()

    def _host_ref(self, kind, ident, account):
        return self._ref(ident, account) if kind == "server" else self._instance_ref(ident, account)

    def _save_instance(self, task, resource_id, revision, relation):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO instance_registry_refs VALUES(?,?,?,?) ON CONFLICT(instance_id,account_id) DO UPDATE SET resource_id=excluded.resource_id,revision=excluded.revision",
                       (task["instance_id"], task["account_id"], resource_id, revision))
            relation_id, relation_type = _value(relation, "id"), _value(relation, "type")
            if not isinstance(relation_id, str) or not isinstance(relation_type, str):
                raise RegistrySyncError("registry_relation_result_invalid")
            db.execute("INSERT INTO instance_registry_relations VALUES(?,?,?,?,?,?) ON CONFLICT(instance_id,account_id) DO UPDATE SET relation_id=excluded.relation_id,relation_type=excluded.relation_type,host_kind=excluded.host_kind,host_id=excluded.host_id",
                       (task["instance_id"], task["account_id"], relation_id, relation_type, task["host_kind"], task["host_id"]))
            db.execute("DELETE FROM instance_registry_outbox WHERE instance_id=? AND account_id=? AND generation=? AND desired_status='active'",
                       (task["instance_id"], task["account_id"], task["generation"]))
            db.commit()
        finally:
            db.close()

    def _save_instance_resource(self, ident, account, resource_id, revision):
        db = self._connect()
        try:
            db.execute("INSERT INTO instance_registry_refs VALUES(?,?,?,?) ON CONFLICT(instance_id,account_id) DO UPDATE SET resource_id=excluded.resource_id,revision=excluded.revision",
                       (ident, account, resource_id, revision))
            db.commit()
        finally:
            db.close()

    def _relation_checkpoint(self, ident, account):
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM instance_registry_relations WHERE instance_id=? AND account_id=?", (ident, account)).fetchone()
            return dict(row) if row else None
        finally:
            db.close()

    def _drop_relation(self, ident, account):
        db = self._connect()
        try:
            db.execute("DELETE FROM instance_registry_relations WHERE instance_id=? AND account_id=?", (ident, account))
            db.commit()
        finally:
            db.close()

    def _finish_instance_revoke(self, task):
        db = self._connect()
        try:
            row = db.execute("SELECT desired_status,generation FROM instance_registry_outbox WHERE instance_id=? AND account_id=?", (task["instance_id"], task["account_id"])).fetchone()
            if row and row["desired_status"] == "revoked" and row["generation"] == task["generation"]:
                db.execute("DELETE FROM instance_registry_refs WHERE instance_id=? AND account_id=?", (task["instance_id"], task["account_id"]))
                db.execute("DELETE FROM instance_registry_relations WHERE instance_id=? AND account_id=?", (task["instance_id"], task["account_id"]))
                db.execute("DELETE FROM instance_registry_outbox WHERE instance_id=? AND account_id=? AND generation=?", (task["instance_id"], task["account_id"], task["generation"]))
            db.commit()
        finally:
            db.close()

    def sync_instance(self, ident, registry, account_context=None):
        for task in self._instance_pending(ident):
            if not self._instance_intent_matches(task, task["desired_status"]):
                continue
            account = task["account_id"]
            ref = self._instance_ref(ident, account)
            relation = self._relation_checkpoint(ident, account)
            if task["desired_status"] == "active" and task["status"] == "active":
                if not callable(account_context):
                    raise RegistrySyncError("account_context_unavailable")
                scoped = account_context(account)
                if scoped is None:
                    raise RegistrySyncError("account_context_denied")
                service = registry.resolve_service_id("servers-manager.inventory", context=scoped)
                metadata = {key: task[key] for key in ("name", "environment", "status", "operating_system", "virtualization_technology")}
                result = registry.register(account, service, task["kind"], ident, metadata)
                resource_id, revision = _value(result, "id"), _value(result, "revision")
                if not isinstance(resource_id, str) or type(revision) is not int:
                    raise RegistrySyncError("registry_result_invalid")
                # Checkpoint before relation creation so a later revoke can
                # invalidate a resource even if linking the host keeps failing.
                self._save_instance_resource(ident, account, resource_id, revision)
                host_ref = self._host_ref(task["host_kind"], task["host_id"], account)
                if host_ref is None:
                    raise RegistrySyncError("host_registry_reference_unavailable")
                relation_type = _RELATIONS[(task["kind"], task["host_kind"])]
                if relation and (relation["host_kind"], relation["host_id"], relation["relation_type"]) != (task["host_kind"], task["host_id"], relation_type):
                    try:
                        registry.unrelate(relation["relation_id"])
                    except Exception as exc:
                        if not (type(exc).__name__ == "ResourceRegistryDenied" and str(exc) == "relation_not_owned"):
                            raise
                    self._drop_relation(ident, account)
                    relation = None
                linked = registry.relate(resource_id, relation_type, host_ref["resource_id"])
                self._save_instance(task, resource_id, revision, linked)
            else:
                if relation:
                    try:
                        registry.unrelate(relation["relation_id"])
                    except Exception as exc:
                        if not (type(exc).__name__ == "ResourceRegistryDenied" and str(exc) == "relation_not_owned"):
                            raise
                    self._drop_relation(ident, account)
                if ref:
                    try:
                        registry.invalidate(ref["resource_id"], expected_revision=ref["revision"])
                    except Exception as exc:
                        if not (type(exc).__name__ == "ResourceRegistryConflict" and str(exc) == "resource_revision_conflict" and self._instance_intent_matches(task, "revoked")):
                            raise
                self._finish_instance_revoke(task)
        if any(item["desired_status"] == "active" for item in self._instance_pending(ident)):
            raise RegistrySyncError("registry_sync_pending")

    def _instance_intent_matches(self, task, status):
        db = self._connect()
        try:
            row = db.execute("SELECT desired_status,generation FROM instance_registry_outbox WHERE instance_id=? AND account_id=?", (task["instance_id"], task["account_id"])).fetchone()
            return bool(row and row["desired_status"] == status and row["generation"] == task["generation"])
        finally:
            db.close()

    def retry_pending_instances(self, registry, account_context=None):
        # Parent resources must be published before child relation targets.
        pending = self._instance_pending()
        ids = list(dict.fromkeys(row["instance_id"] for row in pending))
        def depth(ident):
            count, seen = 0, set()
            row = self.get_instance(ident)
            while row and row["host_kind"] != "server":
                if row["id"] in seen:
                    raise RegistrySyncError("infrastructure_cycle")
                seen.add(row["id"])
                count += 1
                row = self.get_instance(row["host_id"])
            return count
        status_by_id = {}
        for item in pending:
            status_by_id[item["instance_id"]] = item["desired_status"]
        ids.sort(key=lambda ident: ((0, -depth(ident)) if status_by_id.get(ident) == "revoked"
                                    else (1, depth(ident))))
        for ident in ids:
            self.sync_instance(ident, registry, account_context)

    def reconcile_all(self):
        """Re-register active resources after a provider epoch change."""
        db = self._connect()
        try:
            now = _now()
            db.execute("INSERT INTO registry_outbox(server_id,account_id,desired_status,updated_at,generation) SELECT s.id,a.account_id,CASE WHEN s.status='active' THEN 'active' ELSE 'revoked' END,?,1 FROM servers s JOIN server_accounts a ON a.server_id=s.id ON CONFLICT(server_id,account_id) DO UPDATE SET desired_status=excluded.desired_status,updated_at=excluded.updated_at,generation=registry_outbox.generation+1", (now,))
            db.execute("INSERT INTO instance_registry_outbox(instance_id,account_id,desired_status,updated_at,generation) SELECT i.id,a.account_id,CASE WHEN i.status='active' THEN 'active' ELSE 'revoked' END,?,1 FROM instances i JOIN instance_accounts a ON a.instance_id=i.id ON CONFLICT(instance_id,account_id) DO UPDATE SET desired_status=excluded.desired_status,updated_at=excluded.updated_at,generation=instance_registry_outbox.generation+1", (now,))
            db.commit()
        finally:
            db.close()
