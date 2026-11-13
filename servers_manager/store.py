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
            """)
            outbox_columns = {row[1] for row in db.execute("PRAGMA table_info(registry_outbox)")}
            if "generation" not in outbox_columns:
                db.execute("ALTER TABLE registry_outbox ADD COLUMN generation INTEGER NOT NULL DEFAULT 1")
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

    def reconcile_all(self):
        """Re-register active references after the Core changes provider epoch."""
        db = self._connect()
        try:
            now = _now()
            db.execute("INSERT INTO registry_outbox(server_id,account_id,desired_status,updated_at,generation) "
                       "SELECT s.id,a.account_id,CASE WHEN s.status='active' THEN 'active' ELSE 'revoked' END,?,1 "
                       "FROM servers s JOIN server_accounts a ON a.server_id=s.id "
                       "WHERE 1 "
                       "ON CONFLICT(server_id,account_id) DO UPDATE SET "
                       "desired_status=excluded.desired_status,updated_at=excluded.updated_at,"
                       "generation=registry_outbox.generation+1",
                       (now,))
            db.commit()
        finally:
            db.close()
