"""Plugin-owned SQLite inventory with a durable Resource Registry outbox."""
from __future__ import annotations

from datetime import datetime, timezone
from collections.abc import Mapping
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import sqlite3
import uuid
from contextvars import ContextVar
from types import MappingProxyType


class InventoryValidationError(ValueError):
    pass


class RegistrySyncError(RuntimeError):
    pass


class ActionIdempotencyConflict(RuntimeError):
    """An action key was reused with a different operation payload."""


class AccountEdgeCommandError(RuntimeError):
    """A durable account-edge command cannot be accepted or completed."""


def _validate_command_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", value):
        raise ValueError("account_edge_command_id_invalid")
    return value


ACCOUNT_EDGE_ACTION_BINDINGS = MappingProxyType({
    f"servers-manager.{kind}.associate_account": MappingProxyType({
        "action_version": "1.0.0", "resource_type": kind,
        "command_kind": "resource_account_edge.attach",
        "relation_type": "servers-manager.account-association.v1",
    })
    for kind in ("server", "virtual_machine", "container", "hosting", "site",
                 "directory", "database_service", "database")
})


class _ActionTransactionConnection:
    """Connection facade that keeps legacy store methods in the outer tx."""

    def __init__(self, connection):
        self._connection = connection

    def execute(self, sql, parameters=()):
        if isinstance(sql, str) and re.match(r"\s*BEGIN(?:\s|$)", sql, re.IGNORECASE):
            return self._connection.cursor()
        return self._connection.execute(sql, parameters)

    def executemany(self, sql, parameters):
        return self._connection.executemany(sql, parameters)

    def commit(self):
        return None

    def rollback(self):
        return None

    def close(self):
        return None

    def __getattr__(self, name):
        return getattr(self._connection, name)


class RegistryRelationFailure(RegistrySyncError):
    """Safe diagnostic envelope for a failed host Registry relation call."""

    def __init__(self, exc):
        error_class = type(exc).__name__
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", error_class):
            error_class = "UnknownRegistryError"
        error_code = "unclassified"
        if error_class in {"ResourceRegistryError", "ResourceRegistryDenied",
                           "ResourceRegistryConflict"}:
            candidate = str(exc)
            if re.fullmatch(r"[a-z][a-z0-9_]{0,79}", candidate):
                error_code = candidate
        self.registry_error_class = error_class
        self.registry_error_code = error_code
        super().__init__("registry_relation_publish_failed")


def _registry_relate(registry, source_id, relation_type, target_id):
    try:
        return registry.relate(source_id, relation_type, target_id)
    except Exception as exc:
        raise RegistryRelationFailure(exc) from exc


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_TEXT = {
    "name": 120, "description": 1000, "server_type": 32,
    "environment": 32, "status": 16, "hostname": 253,
    "ip_address": 45, "management_protocol": 40,
    "operating_system": 100, "ssh_fingerprint": 255,
    "ownership": 24,
}
_CHOICES = {
    "server_type": {"unclassified", "physical", "virtual", "vps", "external"},
    "environment": {"production", "staging", "development"},
    "status": {"active", "inactive", "archived"},
    "ownership": {"unspecified", "internal", "client", "third_party"},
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
_LOGICAL = {
    "hosting": {
        "table": "hostings", "accounts": "hosting_accounts", "refs": "hosting_registry_refs",
        "outbox": "hosting_registry_outbox", "relations": "hosting_registry_relations",
        "id_column": "hosting_id", "resource_type": "hosting",
    },
    "site": {
        "table": "sites", "accounts": "site_accounts", "refs": "site_registry_refs",
        "outbox": "site_registry_outbox", "relations": "site_registry_relations",
        "id_column": "site_id", "resource_type": "site",
    },
}
_HOSTING_RELATIONS = {
    "server": "servers-manager.server.hosts_hosting",
    "virtual_machine": "servers-manager.virtual_machine.hosts_hosting",
    "container": "servers-manager.container.hosts_hosting",
}
_DIRECTORY_TYPE = re.compile(r"[a-z][a-z0-9_.-]{0,39}\Z")
_DIRECTORY_RELATIONS = {
    "server": "servers-manager.server.has_directory",
    "virtual_machine": "servers-manager.virtual_machine.has_directory",
    "container": "servers-manager.container.has_directory",
}
_DATABASE_OWNERSHIP = {"internal", "external", "client"}
_DATABASE_ENGINE = re.compile(r"[a-z][a-z0-9_.+-]{0,39}\Z")
_DATABASE_SERVICE_RELATIONS = {
    "server": "servers-manager.server.hosts_database_service",
    "virtual_machine": "servers-manager.virtual_machine.hosts_database_service",
    "container": "servers-manager.container.hosts_database_service",
}
_DATABASE_RELATIONS = {
    "database_service": "servers-manager.database_service.contains_database",
    "site": "servers-manager.site.uses_database",
}


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _valid_host_label(hostname):
    if not hostname or len(hostname) > 253:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass
    try:
        ascii_name = hostname.rstrip(".").encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return bool(ascii_name) and all(
        len(label) <= 63 and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
        for label in ascii_name.split(".")
    )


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
        self._active_action_connection = ContextVar(
            f"servers_manager_action_connection_{id(self)}", default=None)
        self._init_db()

    def _connect(self):
        active = self._active_action_connection.get()
        if active is not None:
            return _ActionTransactionConnection(active)
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def execute_idempotent_action(self, *, actor_id, account_id, action_id,
                                  idempotency_key, parameters, operation):
        """Run one inventory mutation and persist its receipt in the same tx.

        Existing business methods keep owning validation and outbox writes. The
        connection facade suppresses their inner commits so mutation, audit,
        Registry outbox, and this receipt commit or roll back together.
        """
        if (not isinstance(actor_id, str) or not actor_id or len(actor_id) > 256
                or not isinstance(account_id, str) or not account_id or len(account_id) > 128
                or not isinstance(action_id, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,127}", action_id)
                or not isinstance(idempotency_key, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", idempotency_key)
                or not callable(operation)):
            raise ValueError("assistant_action_receipt_context_invalid")
        if self._active_action_connection.get() is not None:
            raise RuntimeError("assistant_action_transaction_nested")
        try:
            canonical = json.dumps(parameters, ensure_ascii=False, sort_keys=True,
                                   separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("assistant_action_parameters_invalid") from exc
        payload_hash = hashlib.sha256(canonical.encode("utf-8", "strict")).hexdigest()
        receipt_key = hashlib.sha256(json.dumps(
            [actor_id, account_id, action_id, idempotency_key],
            ensure_ascii=False, separators=(",", ":"),
        ).encode("utf-8", "strict")).hexdigest()
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        try:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT payload_hash,result_json FROM assistant_action_receipts WHERE receipt_key=?",
                (receipt_key,),
            ).fetchone()
            if prior is not None:
                if not hmac.compare_digest(prior["payload_hash"], payload_hash):
                    raise ActionIdempotencyConflict("assistant_action_idempotency_conflict")
                result = json.loads(prior["result_json"])
                db.commit()
                return result, True
            token = self._active_action_connection.set(db)
            try:
                result = operation()
            finally:
                self._active_action_connection.reset(token)
            try:
                result_json = json.dumps(result, ensure_ascii=False, sort_keys=True,
                                         separators=(",", ":"), allow_nan=False)
            except (TypeError, ValueError) as exc:
                raise ValueError("assistant_action_result_invalid") from exc
            if len(result_json.encode("utf-8")) > 32768:
                raise ValueError("assistant_action_result_too_large")
            db.execute(
                "INSERT INTO assistant_action_receipts(receipt_key,payload_hash,result_json,created_at) "
                "VALUES(?,?,?,?)",
                (receipt_key, payload_hash, result_json, _now()),
            )
            db.commit()
            return result, False
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def execute_account_edge_command(self, *, command_id, binding_digest,
                                     action_id, action_version, targets):
        """Durably accept a Core-authorized edge intent without applying it.

        The Core Registry receipt/edge is a different SQLite store. Until a
        host coordinator provides receipt reconciliation and its authorization
        linearization gate, this method only records a pending intent/outbox.
        It never mutates Servers Manager inventory or calls the Core Registry.
        """
        command_id = _validate_command_id(command_id)
        if (not isinstance(binding_digest, str)
                or not re.fullmatch(r"[a-f0-9]{64}", binding_digest)):
            raise ValueError("account_edge_binding_digest_invalid")
        action_binding = ACCOUNT_EDGE_ACTION_BINDINGS.get(action_id)
        if action_binding is None or action_binding["action_version"] != action_version:
            raise ValueError("account_edge_action_invalid")
        if not isinstance(targets, Mapping):
            raise ValueError("account_edge_targets_invalid")
        source = targets.get("source")
        resource_type = source.get("resource_type") if isinstance(source, Mapping) else None
        if action_binding["resource_type"] != resource_type:
            raise ValueError("account_edge_action_target_mismatch")
        try:
            canonical_targets = json.dumps(
                targets, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("account_edge_targets_invalid") from exc
        if len(canonical_targets.encode("utf-8")) > 16384:
            raise ValueError("account_edge_targets_too_large")
        payload = {"action_id": action_id, "action_version": action_version,
                   "command_kind": action_binding["command_kind"],
                   "relation_type": action_binding["relation_type"],
                   "targets": json.loads(canonical_targets)}
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                  separators=(",", ":"), allow_nan=False)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8", "strict")).hexdigest()
        now = _now()
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        try:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT binding_digest,payload_hash,action_id,action_version,command_kind,status,result_json "
                "FROM resource_account_edge_commands WHERE command_id=?", (command_id,),
            ).fetchone()
            if prior is not None:
                if (not hmac.compare_digest(prior["binding_digest"], binding_digest)
                        or not hmac.compare_digest(prior["payload_hash"], payload_hash)
                        or prior["action_id"] != action_id
                        or prior["action_version"] != action_version
                        or prior["command_kind"] != action_binding["command_kind"]):
                    db.commit()
                    return {"status": "conflict", "binding_digest": binding_digest}
                db.commit()
                return self._command_receipt_envelope(
                    prior["status"], binding_digest, prior["result_json"])

            db.execute(
                "INSERT INTO resource_account_edge_commands "
                "(command_id,binding_digest,payload_hash,action_id,action_version,command_kind,status,reason_code,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,'pending','core_receipt_reconciliation_required',?,?)",
                (command_id, binding_digest, payload_hash, action_id, action_version,
                 action_binding["command_kind"], now, now),
            )
            db.execute(
                "INSERT INTO resource_account_edge_outbox "
                "(command_id,payload_json,status,created_at,updated_at) "
                "VALUES(?,?,'pending',?,?)", (command_id, payload_json, now, now),
            )
            db.commit()
            return {"status": "pending", "binding_digest": binding_digest}
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _command_receipt_envelope(status, binding_digest, result_json=None):
        if status not in {"pending", "uncertain", "conflict", "failed", "completed"}:
            raise AccountEdgeCommandError("account_edge_receipt_state_invalid")
        envelope = {"status": status, "binding_digest": binding_digest}
        if status == "completed":
            if not isinstance(result_json, str):
                raise AccountEdgeCommandError("account_edge_receipt_result_unavailable")
            try:
                result = json.loads(result_json)
            except (TypeError, ValueError):
                raise AccountEdgeCommandError("account_edge_receipt_result_invalid") from None
            if not isinstance(result, dict):
                raise AccountEdgeCommandError("account_edge_receipt_result_invalid")
            envelope["result"] = result
        return envelope

    def get_account_edge_command_receipt(self, command_id, binding_digest,
                                         action_id, action_version):
        """Host resolver lookup; command ID is never present in its response."""
        command_id = _validate_command_id(command_id)
        if (not isinstance(binding_digest, str)
                or not re.fullmatch(r"[a-f0-9]{64}", binding_digest)):
            raise ValueError("account_edge_binding_digest_invalid")
        action_binding = ACCOUNT_EDGE_ACTION_BINDINGS.get(action_id)
        if action_binding is None or action_binding["action_version"] != action_version:
            raise ValueError("account_edge_action_invalid")
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            row = db.execute(
                "SELECT binding_digest,action_id,action_version,command_kind,status,result_json "
                "FROM resource_account_edge_commands WHERE command_id=?", (command_id,),
            ).fetchone()
            if row is None:
                return None
            if (not hmac.compare_digest(row["binding_digest"], binding_digest)
                    or row["action_id"] != action_id
                    or row["action_version"] != action_version
                    or row["command_kind"] != action_binding["command_kind"]):
                return {"status": "conflict", "binding_digest": binding_digest}
            return self._command_receipt_envelope(
                row["status"], binding_digest, row["result_json"])
        finally:
            db.close()

    def mark_account_edge_command_uncertain(self, *, command_id, binding_digest,
                                            action_id, action_version):
        """Record an externally attempted command as uncertain; never retries it."""
        command_id = _validate_command_id(command_id)
        if (not isinstance(binding_digest, str)
                or not re.fullmatch(r"[a-f0-9]{64}", binding_digest)):
            raise ValueError("account_edge_binding_digest_invalid")
        action_binding = ACCOUNT_EDGE_ACTION_BINDINGS.get(action_id)
        if action_binding is None or action_binding["action_version"] != action_version:
            raise ValueError("account_edge_action_invalid")
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT binding_digest,action_id,action_version,command_kind,status "
                "FROM resource_account_edge_commands WHERE command_id=?",
                (command_id,),
            ).fetchone()
            if (row is None or not hmac.compare_digest(row["binding_digest"], binding_digest)
                    or row["action_id"] != action_id
                    or row["action_version"] != action_version
                    or row["command_kind"] != action_binding["command_kind"]):
                raise AccountEdgeCommandError("account_edge_command_not_found")
            if row["status"] == "completed":
                raise AccountEdgeCommandError("account_edge_command_already_completed")
            db.execute(
                "UPDATE resource_account_edge_commands SET status='uncertain',"
                "reason_code='core_receipt_reconciliation_required',updated_at=? WHERE command_id=?",
                (_now(), command_id),
            )
            db.execute(
                "UPDATE resource_account_edge_outbox SET status='uncertain',updated_at=? WHERE command_id=?",
                (_now(), command_id),
            )
            db.commit()
            return {"status": "uncertain", "binding_digest": binding_digest}
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _registry_ref_table(kind):
        return {
            "server": ("registry_refs", "server_id", "resource_id", None),
            "virtual_machine": ("instance_registry_refs", "instance_id", "resource_id", None),
            "container": ("instance_registry_refs", "instance_id", "resource_id", None),
            "hosting": ("hosting_registry_refs", "hosting_id", "resource_id", None),
            "site": ("site_registry_refs", "site_id", "resource_id", None),
            "directory": ("directory_registry_refs", "directory_id", "resource_id", None),
            "database_service": ("database_registry_refs", "object_id", "registry_resource_id", "database_service"),
            "database": ("database_registry_refs", "object_id", "registry_resource_id", "database"),
        }.get(kind)

    def registry_ref_for_local(self, kind, local_id, account_id):
        spec = self._registry_ref_table(kind)
        if spec is None:
            return None
        table, id_column, ref_column, resource_kind = spec
        db = self._connect()
        try:
            if resource_kind is None:
                row = db.execute(
                    f"SELECT {ref_column} FROM {table} WHERE {id_column}=? AND account_id=?",
                    (local_id, account_id),
                ).fetchone()
            else:
                row = db.execute(
                    f"SELECT {ref_column} FROM {table} WHERE resource_kind=? AND {id_column}=? AND account_id=?",
                    (resource_kind, local_id, account_id),
                ).fetchone()
            return row[0] if row else None
        finally:
            db.close()

    def local_id_for_registry_ref(self, kind, registry_ref, account_id=None):
        spec = self._registry_ref_table(kind)
        if spec is None:
            return None
        table, id_column, ref_column, resource_kind = spec
        db = self._connect()
        try:
            if resource_kind is None and account_id is not None:
                row = db.execute(
                    f"SELECT {id_column} FROM {table} WHERE {ref_column}=? AND account_id=?",
                    (registry_ref, account_id),
                ).fetchone()
            elif resource_kind is None:
                rows = db.execute(
                    f"SELECT DISTINCT {id_column} FROM {table} WHERE {ref_column}=? LIMIT 2",
                    (registry_ref,),
                ).fetchall()
                row = rows[0] if len(rows) == 1 else None
            elif account_id is not None:
                row = db.execute(
                    f"SELECT {id_column} FROM {table} WHERE resource_kind=? AND {ref_column}=? AND account_id=?",
                    (resource_kind, registry_ref, account_id),
                ).fetchone()
            else:
                rows = db.execute(
                    f"SELECT DISTINCT {id_column} FROM {table} WHERE resource_kind=? AND {ref_column}=? LIMIT 2",
                    (resource_kind, registry_ref),
                ).fetchall()
                row = rows[0] if len(rows) == 1 else None
            return row[0] if row else None
        finally:
            db.close()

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
                CREATE TABLE IF NOT EXISTS assistant_action_receipts (
                  receipt_key TEXT PRIMARY KEY, payload_hash TEXT NOT NULL,
                  result_json TEXT NOT NULL CHECK(length(result_json)<=32768),
                  created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS resource_account_edge_commands (
                  command_id TEXT PRIMARY KEY,
                  binding_digest TEXT NOT NULL CHECK(length(binding_digest)=64),
                  payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
                  action_id TEXT NOT NULL,
                  action_version TEXT NOT NULL,
                  command_kind TEXT NOT NULL,
                  status TEXT NOT NULL CHECK(status IN ('pending','uncertain','failed','completed')),
                  reason_code TEXT NOT NULL,
                  result_json TEXT CHECK(result_json IS NULL OR length(result_json)<=32768),
                  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS resource_account_edge_outbox (
                  command_id TEXT PRIMARY KEY REFERENCES resource_account_edge_commands(command_id),
                  payload_json TEXT NOT NULL CHECK(length(payload_json)<=16384),
                  status TEXT NOT NULL CHECK(status IN ('pending','uncertain','failed','completed')),
                  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS inventory_schema (version INTEGER NOT NULL);
                INSERT INTO inventory_schema(version)
                  SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM inventory_schema);
                CREATE TABLE IF NOT EXISTS server_port_presets (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                  port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
                  created_at TEXT NOT NULL
                );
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
                CREATE TABLE IF NOT EXISTS hostings (
                  id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
                  hosting_type TEXT NOT NULL, status TEXT NOT NULL, environment TEXT NOT NULL,
                  host_kind TEXT NOT NULL, host_id TEXT NOT NULL,
                  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS hosting_accounts (
                  hosting_id TEXT NOT NULL REFERENCES hostings(id), account_id TEXT NOT NULL,
                  created_at TEXT NOT NULL, PRIMARY KEY(hosting_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS hosting_registry_refs (
                  hosting_id TEXT NOT NULL REFERENCES hostings(id), account_id TEXT NOT NULL,
                  resource_id TEXT NOT NULL, revision INTEGER NOT NULL, PRIMARY KEY(hosting_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS hosting_registry_outbox (
                  hosting_id TEXT NOT NULL REFERENCES hostings(id), account_id TEXT NOT NULL,
                  desired_status TEXT NOT NULL CHECK(desired_status IN ('active','revoked')),
                  updated_at TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
                  PRIMARY KEY(hosting_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS hosting_registry_relations (
                  hosting_id TEXT NOT NULL REFERENCES hostings(id), account_id TEXT NOT NULL,
                  relation_id TEXT NOT NULL, relation_type TEXT NOT NULL,
                  source_resource_id TEXT NOT NULL, target_resource_id TEXT NOT NULL,
                  host_kind TEXT NOT NULL, host_id TEXT NOT NULL,
                  PRIMARY KEY(hosting_id,account_id)
                );
                CREATE INDEX IF NOT EXISTS hostings_host_idx ON hostings(host_kind,host_id);
                CREATE INDEX IF NOT EXISTS hosting_accounts_account_idx ON hosting_accounts(account_id,hosting_id);
                CREATE TABLE IF NOT EXISTS sites (
                  id TEXT PRIMARY KEY, name TEXT NOT NULL, application_type TEXT NOT NULL DEFAULT '',
                  status TEXT NOT NULL, environment TEXT NOT NULL, hosting_id TEXT NOT NULL REFERENCES hostings(id),
                  description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS site_accounts (
                  site_id TEXT NOT NULL REFERENCES sites(id), account_id TEXT NOT NULL,
                  created_at TEXT NOT NULL, PRIMARY KEY(site_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS site_registry_refs (
                  site_id TEXT NOT NULL REFERENCES sites(id), account_id TEXT NOT NULL,
                  resource_id TEXT NOT NULL, revision INTEGER NOT NULL, PRIMARY KEY(site_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS site_registry_outbox (
                  site_id TEXT NOT NULL REFERENCES sites(id), account_id TEXT NOT NULL,
                  desired_status TEXT NOT NULL CHECK(desired_status IN ('active','revoked')),
                  updated_at TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
                  PRIMARY KEY(site_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS site_registry_relations (
                  site_id TEXT NOT NULL REFERENCES sites(id), account_id TEXT NOT NULL,
                  relation_id TEXT NOT NULL, relation_type TEXT NOT NULL,
                  source_resource_id TEXT NOT NULL, target_resource_id TEXT NOT NULL,
                  hosting_id TEXT NOT NULL,
                  PRIMARY KEY(site_id,account_id)
                );
                CREATE INDEX IF NOT EXISTS sites_hosting_idx ON sites(hosting_id);
                CREATE INDEX IF NOT EXISTS site_accounts_account_idx ON site_accounts(account_id,site_id);
                CREATE TABLE IF NOT EXISTS directories (
                  id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
                  directory_type TEXT NOT NULL, status TEXT NOT NULL, environment TEXT NOT NULL,
                  path TEXT NOT NULL, path_style TEXT NOT NULL,
                  host_kind TEXT NOT NULL, host_id TEXT NOT NULL,
                  hosting_id TEXT REFERENCES hostings(id),
                  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS directory_accounts (
                  directory_id TEXT NOT NULL REFERENCES directories(id), account_id TEXT NOT NULL,
                  created_at TEXT NOT NULL, PRIMARY KEY(directory_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS site_directories (
                  site_id TEXT NOT NULL REFERENCES sites(id),
                  directory_id TEXT NOT NULL REFERENCES directories(id),
                  is_document_root INTEGER NOT NULL DEFAULT 0 CHECK(is_document_root IN (0,1)),
                  created_at TEXT NOT NULL, PRIMARY KEY(site_id,directory_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS site_single_document_root_idx
                  ON site_directories(site_id) WHERE is_document_root=1;
                CREATE INDEX IF NOT EXISTS directories_host_idx ON directories(host_kind,host_id);
                CREATE INDEX IF NOT EXISTS directories_hosting_idx ON directories(hosting_id);
                CREATE INDEX IF NOT EXISTS directory_accounts_account_idx ON directory_accounts(account_id,directory_id);
                CREATE INDEX IF NOT EXISTS site_directories_directory_idx ON site_directories(directory_id,site_id);
                CREATE TABLE IF NOT EXISTS directory_registry_refs (
                  directory_id TEXT NOT NULL REFERENCES directories(id), account_id TEXT NOT NULL,
                  resource_id TEXT NOT NULL, revision INTEGER NOT NULL,
                  PRIMARY KEY(directory_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS directory_registry_outbox (
                  directory_id TEXT NOT NULL REFERENCES directories(id), account_id TEXT NOT NULL,
                  desired_status TEXT NOT NULL CHECK(desired_status IN ('active','revoked')),
                  updated_at TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
                  PRIMARY KEY(directory_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS directory_registry_relations (
                  directory_id TEXT NOT NULL REFERENCES directories(id), account_id TEXT NOT NULL,
                  edge_key TEXT NOT NULL, relation_id TEXT NOT NULL UNIQUE,
                  relation_type TEXT NOT NULL, source_resource_id TEXT NOT NULL,
                  target_resource_id TEXT NOT NULL, source_kind TEXT NOT NULL,
                  source_local_id TEXT NOT NULL,
                  PRIMARY KEY(directory_id,account_id,edge_key)
                );
                CREATE INDEX IF NOT EXISTS directory_registry_site_relation_idx
                  ON directory_registry_relations(account_id,source_kind,source_local_id);
                CREATE TABLE IF NOT EXISTS database_services (
                  id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
                  engine TEXT NOT NULL, engine_version TEXT NOT NULL DEFAULT '',
                  status TEXT NOT NULL, environment TEXT NOT NULL, ownership TEXT NOT NULL,
                  host_kind TEXT, host_id TEXT, endpoint TEXT NOT NULL DEFAULT '',
                  port INTEGER, protocol TEXT NOT NULL DEFAULT '',
                  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                  CHECK((host_kind IS NULL AND host_id IS NULL) OR (host_kind IS NOT NULL AND host_id IS NOT NULL))
                );
                CREATE TABLE IF NOT EXISTS database_service_accounts (
                  database_service_id TEXT NOT NULL REFERENCES database_services(id), account_id TEXT NOT NULL,
                  created_at TEXT NOT NULL, PRIMARY KEY(database_service_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS databases (
                  id TEXT PRIMARY KEY, name TEXT NOT NULL, database_name TEXT NOT NULL,
                  description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, environment TEXT NOT NULL,
                  database_service_id TEXT NOT NULL REFERENCES database_services(id),
                  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS database_accounts (
                  database_id TEXT NOT NULL REFERENCES databases(id), account_id TEXT NOT NULL,
                  created_at TEXT NOT NULL, PRIMARY KEY(database_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS site_databases (
                  site_id TEXT NOT NULL REFERENCES sites(id), database_id TEXT NOT NULL REFERENCES databases(id),
                  created_at TEXT NOT NULL, PRIMARY KEY(site_id,database_id)
                );
                CREATE INDEX IF NOT EXISTS database_services_host_idx ON database_services(host_kind,host_id);
                CREATE INDEX IF NOT EXISTS database_service_accounts_account_idx ON database_service_accounts(account_id,database_service_id);
                CREATE INDEX IF NOT EXISTS databases_service_idx ON databases(database_service_id);
                CREATE INDEX IF NOT EXISTS database_accounts_account_idx ON database_accounts(account_id,database_id);
                CREATE INDEX IF NOT EXISTS site_databases_database_idx ON site_databases(database_id,site_id);
                CREATE TABLE IF NOT EXISTS database_registry_refs (
                  resource_kind TEXT NOT NULL CHECK(resource_kind IN ('database_service','database')),
                  object_id TEXT NOT NULL, account_id TEXT NOT NULL,
                  registry_resource_id TEXT NOT NULL, revision INTEGER NOT NULL,
                  PRIMARY KEY(resource_kind,object_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS database_registry_outbox (
                  resource_kind TEXT NOT NULL CHECK(resource_kind IN ('database_service','database')),
                  object_id TEXT NOT NULL, account_id TEXT NOT NULL,
                  desired_status TEXT NOT NULL CHECK(desired_status IN ('active','revoked')),
                  updated_at TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
                  PRIMARY KEY(resource_kind,object_id,account_id)
                );
                CREATE TABLE IF NOT EXISTS database_registry_relations (
                  resource_kind TEXT NOT NULL CHECK(resource_kind IN ('database_service','database')),
                  object_id TEXT NOT NULL, account_id TEXT NOT NULL, edge_key TEXT NOT NULL,
                  relation_id TEXT NOT NULL UNIQUE, relation_type TEXT NOT NULL,
                  source_resource_id TEXT NOT NULL, target_resource_id TEXT NOT NULL,
                  source_kind TEXT NOT NULL, source_local_id TEXT NOT NULL,
                  PRIMARY KEY(resource_kind,object_id,account_id,edge_key)
                );
                CREATE INDEX IF NOT EXISTS database_registry_source_idx
                  ON database_registry_relations(account_id,source_kind,source_local_id);
            """)
            outbox_columns = {row[1] for row in db.execute("PRAGMA table_info(registry_outbox)")}
            if "generation" not in outbox_columns:
                db.execute("ALTER TABLE registry_outbox ADD COLUMN generation INTEGER NOT NULL DEFAULT 1")
            edge_command_columns = {row[1] for row in db.execute(
                "PRAGMA table_info(resource_account_edge_commands)")}
            missing_binding = {"action_id", "action_version", "command_kind"} - edge_command_columns
            if missing_binding:
                legacy_count = db.execute(
                    "SELECT COUNT(*) FROM resource_account_edge_commands").fetchone()[0]
                if legacy_count:
                    raise RuntimeError("servers_manager_edge_command_migration_ambiguous")
                for column in sorted(missing_binding):
                    db.execute(f"ALTER TABLE resource_account_edge_commands ADD COLUMN {column} "
                               "TEXT NOT NULL DEFAULT ''")
            if "result_json" not in edge_command_columns:
                db.execute("ALTER TABLE resource_account_edge_commands ADD COLUMN result_json TEXT")
            schema_version = db.execute("SELECT version FROM inventory_schema LIMIT 1").fetchone()[0]
            if schema_version > 6:
                raise RuntimeError("servers_manager_schema_newer_than_plugin")
            db.execute("INSERT OR IGNORE INTO server_port_presets(name,port,created_at) VALUES('SSH',22,?)", (_now(),))
            if schema_version < 6:
                db.execute("UPDATE inventory_schema SET version=6")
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
        # Legacy classification/ownership remain stored for compatibility, but
        # are optional in the simplified form. New records use neutral values.
        values["server_type"] = values["server_type"] or "unclassified"
        values["ownership"] = values["ownership"] or "unspecified"
        for key, choices in _CHOICES.items():
            if values[key] not in choices:
                raise InventoryValidationError("choice_invalid")
        if not values["name"]:
            raise InventoryValidationError("name_required")
        if values["hostname"] and not _valid_host_label(values["hostname"]):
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
        if values["management_protocol"] not in {"", "ssh"}:
            raise InventoryValidationError("management_protocol_unsupported")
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
            current = db.execute("SELECT status,server_type,ownership,ssh_fingerprint,management_protocol FROM servers WHERE id=?", (server_id,)).fetchone()
            if current is None:
                raise KeyError(server_id)
            submitted = _mapping(form)
            if ("management_protocol" in submitted
                    and values["management_protocol"] not in {"", "ssh", current["management_protocol"]}):
                raise InventoryValidationError("management_protocol_unsupported")
            for key in ("server_type", "ownership", "ssh_fingerprint", "management_protocol"):
                if key not in submitted:
                    values[key] = current[key]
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
                hosting_blocked = db.execute(
                    "SELECT 1 FROM hostings h JOIN hosting_accounts a ON a.hosting_id=h.id "
                    "WHERE h.host_kind='server' AND h.host_id=? AND h.status='active' "
                    "AND (a.account_id IN ({}) OR ?) LIMIT 1".format(
                        ",".join("?" for _ in removed) or "NULL"),
                    (server_id, *sorted(removed), int(becoming_inactive))).fetchone()
                if hosting_blocked:
                    raise InventoryValidationError("server_has_active_hostings")
                scope = sorted(removed) if not becoming_inactive else None
                if self._has_directory_dependents(db, "server", server_id, scope):
                    raise InventoryValidationError("server_has_active_directories")
                if self._has_database_services_on_host(db, "server", server_id, scope):
                    raise InventoryValidationError("server_has_database_services")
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
                "previous_status": current["status"], "account_ids": accounts,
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
            if (db.execute("SELECT 1 FROM instances WHERE host_kind='server' AND host_id=? AND status='active' LIMIT 1",
                           (server_id,)).fetchone()
                    or db.execute("SELECT 1 FROM hostings WHERE host_kind='server' AND host_id=? AND status='active' LIMIT 1",
                                  (server_id,)).fetchone()
                    or self._has_directory_dependents(db, "server", server_id)
                    or self._has_database_services_on_host(db, "server", server_id)):
                raise InventoryValidationError("server_has_active_dependents")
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

    def list_servers_for_account(self, account_id):
        """List only servers joined to one account; never scan the global inventory."""
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT s.* FROM servers s JOIN server_accounts a ON a.server_id=s.id "
                "WHERE a.account_id=? ORDER BY s.name COLLATE NOCASE", (account_id,)).fetchall()
            result = []
            for raw in rows:
                row = self._row(raw)
                row["accounts"] = [account_id]
                row["registry_sync"] = "pending" if db.execute(
                    "SELECT 1 FROM registry_outbox WHERE server_id=? AND account_id=? LIMIT 1",
                    (row["id"], account_id)).fetchone() else "synced"
                result.append(row)
            return result
        finally:
            db.close()

    def list_server_port_presets(self):
        db = self._connect()
        try:
            return [dict(row) for row in db.execute(
                "SELECT id,name,port FROM server_port_presets ORDER BY CASE WHEN name='SSH' THEN 0 ELSE 1 END,name COLLATE NOCASE")]
        finally:
            db.close()

    def get_server_port_preset(self, preset_id):
        try:
            ident = int(preset_id)
        except (TypeError, ValueError):
            return None
        db = self._connect()
        try:
            row = db.execute("SELECT id,name,port FROM server_port_presets WHERE id=?", (ident,)).fetchone()
            return dict(row) if row else None
        finally:
            db.close()

    def add_server_port_preset(self, name, port):
        if not isinstance(name, str):
            raise InventoryValidationError("port_preset_name_invalid")
        clean_name = name.strip()
        if (not clean_name or len(clean_name) > 40
                or any(ord(char) < 32 for char in clean_name)):
            raise InventoryValidationError("port_preset_name_invalid")
        if isinstance(port, bool):
            raise InventoryValidationError("port_invalid")
        try:
            clean_port = int(port)
        except (TypeError, ValueError) as exc:
            raise InventoryValidationError("port_invalid") from exc
        if not 1 <= clean_port <= 65535 or str(clean_port) != str(port).strip():
            raise InventoryValidationError("port_invalid")
        if clean_name.casefold() == "ssh":
            raise InventoryValidationError("port_preset_reserved")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO server_port_presets(name,port,created_at) VALUES(?,?,?)",
                       (clean_name, clean_port, _now()))
            self._enqueue_audit(db, "servers_manager_port_preset_created", {}, _now())
            db.commit()
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise InventoryValidationError("port_preset_name_taken") from exc
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return next(row for row in self.list_server_port_presets() if row["name"] == clean_name)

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

    def server_registry_identity(self, server_id, account_id):
        """Return an account-scoped server Registry ID only while its active ref is current."""
        server = self.get(server_id)
        if (server is None or server["status"] != "active"
                or account_id not in self.accounts(server_id)
                or any(row["account_id"] == account_id for row in self._pending(server_id))):
            return None
        reference = self._ref(server_id, account_id)
        return reference["resource_id"] if reference else None

    def _checkpoint_server_ref(self, server_id, account_id, resource_id, revision):
        db = self._connect()
        try:
            db.execute("INSERT INTO registry_refs VALUES(?,?,?,?) ON CONFLICT(server_id,account_id) "
                       "DO UPDATE SET resource_id=excluded.resource_id,revision=excluded.revision",
                       (server_id, account_id, resource_id, revision))
            db.commit()
        finally:
            db.close()

    def _refresh_host_ref(self, kind, ident, account, registry, account_context):
        """Revalidate a direct host before creating a relation that targets it."""
        if not callable(account_context):
            raise RegistrySyncError("account_context_unavailable")
        scoped = account_context(account)
        if scoped is None:
            raise RegistrySyncError("account_context_denied")
        service_id = registry.resolve_service_id("servers-manager.inventory", context=scoped)
        if not isinstance(service_id, str) or not service_id:
            raise RegistrySyncError("service_association_unavailable")

        if kind == "server":
            host = self.get(ident)
            if host is None or host["status"] != "active" or account not in self.accounts(ident):
                raise RegistrySyncError("host_registry_reference_unavailable")
            metadata = {key: host[key] for key in ("name", "server_type", "environment")}
            resource = registry.register(account, service_id, "server", ident, metadata)
            resource_id, revision = _value(resource, "id"), _value(resource, "revision")
            if not isinstance(resource_id, str) or type(revision) is not int:
                raise RegistrySyncError("registry_result_invalid")
            self._checkpoint_server_ref(ident, account, resource_id, revision)
            return {"resource_id": resource_id, "revision": revision}

        host = self.get_instance(ident)
        if (host is None or host["kind"] != kind or host["status"] != "active"
                or account not in host["accounts"]):
            raise RegistrySyncError("host_registry_reference_unavailable")
        metadata = {key: host[key] for key in
                    ("name", "environment", "status", "operating_system", "virtualization_technology")}
        resource = registry.register(account, service_id, kind, ident, metadata)
        resource_id, revision = _value(resource, "id"), _value(resource, "revision")
        if not isinstance(resource_id, str) or type(revision) is not int:
            raise RegistrySyncError("registry_result_invalid")
        self._save_instance_resource(ident, account, resource_id, revision)
        return {"resource_id": resource_id, "revision": revision}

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
        if event.endswith("_updated") and fields.get("previous_status") != fields.get("status"):
            db.execute("INSERT INTO audit_outbox(event,fields_json,created_at) VALUES(?,?,?)",
                       (event[:-len("_updated")] + "_status_changed",
                        json.dumps(fields, sort_keys=True, separators=(",", ":")), created_at))

    def flush_audit(self, audit_sink, account_context=None):
        db = self._connect()
        try:
            rows = [dict(row) for row in db.execute(
                "SELECT id,event,fields_json FROM audit_outbox ORDER BY id")]
        finally:
            db.close()
        for row in rows:
            from .audit import project_inventory_event

            fields = json.loads(row["fields_json"])
            event, payload = project_inventory_event(row["event"], fields)
            accounts = sorted(set(fields.get("account_ids", ())) |
                              set(fields.get("previous_account_ids", ())))
            delivered = set(fields.get("_delivered_accounts", ()))
            recipients = accounts or [None]
            for account_id in recipients:
                marker = account_id if account_id is not None else "__no_account__"
                if marker in delivered:
                    continue
                scoped_context = None
                if account_id is not None:
                    if not callable(account_context):
                        raise RuntimeError("audit_account_context_unavailable")
                    scoped_context = account_context(account_id)
                    if scoped_context is None:
                        raise RuntimeError("audit_account_context_unavailable")
                    audit_sink.emit(event, payload, context=scoped_context)
                else:
                    audit_sink.emit(event, payload)
                delivered.add(marker)
                fields["_delivered_accounts"] = sorted(delivered)
                db = self._connect()
                try:
                    db.execute("UPDATE audit_outbox SET fields_json=? WHERE id=?",
                               (json.dumps(fields, sort_keys=True, separators=(",", ":")), row["id"]))
                    db.commit()
                finally:
                    db.close()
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

    @staticmethod
    def _has_directory_dependents(db, host_kind, host_id, accounts=None):
        if accounts is None:
            account_scope = "1=1"
            params = (host_kind, host_id)
        else:
            if not accounts:
                return False
            marks = ",".join("?" for _ in accounts)
            account_scope = f"{{alias}}.account_id IN ({marks})"
            params = (host_kind, host_id, *accounts)
        return bool(
            db.execute(f"SELECT 1 FROM directories d JOIN directory_accounts a ON a.directory_id=d.id "
                       f"WHERE d.host_kind=? AND d.host_id=? AND d.status='active' AND "
                       f"{account_scope.format(alias='a') if accounts is not None else account_scope} LIMIT 1",
                       params).fetchone()
            or db.execute(f"SELECT 1 FROM directory_registry_refs r JOIN directories d ON d.id=r.directory_id "
                          f"WHERE d.host_kind=? AND d.host_id=? AND "
                          f"{account_scope.format(alias='r') if accounts is not None else account_scope} LIMIT 1", params).fetchone()
            or db.execute(f"SELECT 1 FROM directory_registry_relations r JOIN directories d ON d.id=r.directory_id "
                          f"WHERE d.host_kind=? AND d.host_id=? AND "
                          f"{account_scope.format(alias='r') if accounts is not None else account_scope} LIMIT 1", params).fetchone())

    @staticmethod
    def _has_hosting_directory_dependents(db, hosting_id, accounts=None):
        if accounts is None:
            account_scope = "1=1"
            params = (hosting_id,)
        else:
            if not accounts:
                return False
            marks = ",".join("?" for _ in accounts)
            account_scope = f"{{alias}}.account_id IN ({marks})"
            params = (hosting_id, *accounts)
        return bool(
            db.execute(f"SELECT 1 FROM directories d JOIN directory_accounts a ON a.directory_id=d.id "
                       f"WHERE d.hosting_id=? AND d.status='active' AND "
                       f"{account_scope.format(alias='a') if accounts is not None else account_scope} LIMIT 1",
                       params).fetchone()
            or db.execute(f"SELECT 1 FROM directory_registry_refs r JOIN directories d ON d.id=r.directory_id "
                          f"WHERE d.hosting_id=? AND "
                          f"{account_scope.format(alias='r') if accounts is not None else account_scope} LIMIT 1", params).fetchone()
            or db.execute(f"SELECT 1 FROM directory_registry_relations r JOIN directories d ON d.id=r.directory_id "
                          f"WHERE d.hosting_id=? AND "
                          f"{account_scope.format(alias='r') if accounts is not None else account_scope} LIMIT 1", params).fetchone()
            or db.execute(f"SELECT 1 FROM site_directories sd JOIN sites s ON s.id=sd.site_id "
                          f"JOIN directories d ON d.id=sd.directory_id JOIN directory_accounts a ON a.directory_id=d.id "
                          f"WHERE s.hosting_id=? AND d.status='active' AND "
                          f"{account_scope.format(alias='a') if accounts is not None else account_scope} LIMIT 1", params).fetchone()
            or db.execute(f"SELECT 1 FROM site_directories sd JOIN sites s ON s.id=sd.site_id "
                          f"JOIN directories d ON d.id=sd.directory_id JOIN directory_registry_refs r ON r.directory_id=d.id "
                          f"WHERE s.hosting_id=? AND "
                          f"{account_scope.format(alias='r') if accounts is not None else account_scope} LIMIT 1", params).fetchone()
            or db.execute(f"SELECT 1 FROM site_directories sd JOIN sites s ON s.id=sd.site_id "
                          f"JOIN directories d ON d.id=sd.directory_id JOIN directory_registry_relations r ON r.directory_id=d.id "
                          f"WHERE s.hosting_id=? AND "
                          f"{account_scope.format(alias='r') if accounts is not None else account_scope} LIMIT 1", params).fetchone())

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
            current = db.execute("SELECT kind,status,host_kind,host_id FROM instances WHERE id=?", (ident,)).fetchone()
            if current is None:
                raise KeyError(ident)
            self._check_instance_host(db, ident, current["kind"], host_kind, host_id, accounts)
            if (current["host_kind"], current["host_id"]) != (host_kind, host_id) and \
                    self._has_directory_dependents(db, current["kind"], ident):
                raise InventoryValidationError("instance_has_active_directories")
            if (current["host_kind"], current["host_id"]) != (host_kind, host_id) and \
                    self._has_database_services_on_host(db, current["kind"], ident):
                raise InventoryValidationError("instance_has_database_services")
            previous_accounts = {r[0] for r in db.execute("SELECT account_id FROM instance_accounts WHERE instance_id=?", (ident,))}
            previous_accounts |= {r[0] for r in db.execute("SELECT account_id FROM instance_registry_refs WHERE instance_id=?", (ident,))}
            removed = previous_accounts - set(accounts)
            inactive = values["status"] != "active"
            if removed or inactive:
                params = [ident, *sorted(removed), int(inactive)]
                clause = ",".join("?" for _ in removed) or "NULL"
                if db.execute(f"SELECT 1 FROM instances c JOIN instance_accounts a ON a.instance_id=c.id WHERE c.host_kind IN ('virtual_machine','container') AND c.host_id=? AND c.status='active' AND (a.account_id IN ({clause}) OR ?) LIMIT 1", params).fetchone():
                    raise InventoryValidationError("instance_has_active_children")
                if db.execute(f"SELECT 1 FROM hostings h JOIN hosting_accounts a ON a.hosting_id=h.id WHERE h.host_kind IN ('virtual_machine','container') AND h.host_id=? AND h.status='active' AND (a.account_id IN ({clause}) OR ?) LIMIT 1", params).fetchone():
                    raise InventoryValidationError("instance_has_active_hostings")
                scope = sorted(removed) if not inactive else None
                if self._has_directory_dependents(db, current["kind"], ident, scope):
                    raise InventoryValidationError("instance_has_active_directories")
                if self._has_database_services_on_host(db, current["kind"], ident, scope):
                    raise InventoryValidationError("instance_has_database_services")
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
                    "instance_id": ident, "kind": current["kind"],
                    "previous_account_ids": sorted(previous_accounts),
                    "account_ids": accounts,
                }, now)
            self._enqueue_audit(db, "servers_manager_instance_updated", {
                "instance_id": ident, "kind": current["kind"], "status": values["status"],
                "previous_status": current["status"], "account_ids": accounts,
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
            row = db.execute("SELECT kind FROM instances WHERE id=?", (ident,)).fetchone()
            if not row:
                raise KeyError(ident)
            if (db.execute("SELECT 1 FROM instances WHERE host_kind IN ('virtual_machine','container') AND host_id=? AND status='active' LIMIT 1", (ident,)).fetchone()
                    or db.execute("SELECT 1 FROM hostings WHERE host_kind IN ('virtual_machine','container') AND host_id=? AND status='active' LIMIT 1", (ident,)).fetchone()
                    or self._has_directory_dependents(db, row["kind"], ident)
                    or self._has_database_services_on_host(db, row["kind"], ident)):
                raise InventoryValidationError("instance_has_active_dependents")
            now = _now()
            db.execute("UPDATE instances SET status='archived',updated_at=? WHERE id=?", (now, ident))
            accounts = {r[0] for r in db.execute("SELECT account_id FROM instance_accounts WHERE instance_id=? UNION SELECT account_id FROM instance_registry_refs WHERE instance_id=?", (ident, ident))}
            db.executemany("INSERT INTO instance_registry_outbox VALUES(?,?, 'revoked', ?,1) ON CONFLICT(instance_id,account_id) DO UPDATE SET desired_status='revoked',updated_at=excluded.updated_at,generation=instance_registry_outbox.generation+1", [(ident, a, now) for a in accounts])
            self._enqueue_audit(db, "servers_manager_instance_archived", {
                "instance_id": ident, "kind": row["kind"], "account_ids": sorted(accounts),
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

    def list_instances_for_account(self, account_id, *, kind=None):
        """List account-associated instances, optionally one declared kind."""
        if kind not in {None, "virtual_machine", "container"}:
            raise InventoryValidationError("resource_type_invalid")
        sql = ("SELECT i.* FROM instances i JOIN instance_accounts a ON a.instance_id=i.id "
               "WHERE a.account_id=?")
        args = [account_id]
        if kind is not None:
            sql += " AND i.kind=?"
            args.append(kind)
        sql += " ORDER BY i.name COLLATE NOCASE"
        db = self._connect()
        try:
            rows = db.execute(sql, args).fetchall()
            result = []
            for raw in rows:
                row = dict(raw)
                row["accounts"] = [account_id]
                row["registry_sync"] = "pending" if db.execute(
                    "SELECT 1 FROM instance_registry_outbox WHERE instance_id=? AND account_id=? LIMIT 1",
                    (row["id"], account_id)).fetchone() else "synced"
                result.append(row)
            return result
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
                host_ref = self._refresh_host_ref(task["host_kind"], task["host_id"],
                                                  account, registry, account_context)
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
                linked = _registry_relate(registry, resource_id, relation_type,
                                          host_ref["resource_id"])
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

    def retry_pending_instances(self, registry, account_context=None, desired_status=None):
        # Parent resources must be published before child relation targets.
        pending = self._instance_pending()
        if desired_status in {"active", "revoked"}:
            pending = [row for row in pending if row["desired_status"] == desired_status]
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

    @staticmethod
    def _normalize_logical(kind, form):
        if kind not in _LOGICAL:
            raise InventoryValidationError("logical_kind_invalid")
        fields = ({"name": 120, "description": 1000, "hosting_type": 80,
                   "status": 16, "environment": 32} if kind == "hosting" else
                  {"name": 120, "application_type": 80, "status": 16,
                   "environment": 32, "description": 1000})
        values = {}
        for key, limit in fields.items():
            raw = form.get(key, "")
            if not isinstance(raw, str):
                raise InventoryValidationError("field_invalid")
            raw = raw.strip()
            if len(raw) > limit or any(ord(char) < 32 and char not in "\t\n\r" for char in raw):
                raise InventoryValidationError("field_invalid")
            values[key] = raw
        if not values["name"]:
            raise InventoryValidationError("name_required")
        if kind == "hosting" and not values["hosting_type"]:
            raise InventoryValidationError("hosting_type_required")
        if values["status"] not in _CHOICES["status"] or values["environment"] not in _CHOICES["environment"]:
            raise InventoryValidationError("choice_invalid")
        return values

    def _logical_host_accounts(self, db, host_kind, host_id):
        return self._host_accounts(db, host_kind, host_id)

    def _check_logical_parent(self, db, kind, parent_id, host_kind, host_id, accounts):
        if kind == "hosting":
            if host_kind not in _HOST_KINDS:
                raise InventoryValidationError("host_kind_invalid")
            if not isinstance(host_id, str) or not re.fullmatch(r"[a-f0-9]{32}", host_id):
                raise InventoryValidationError("host_invalid")
            if self._host_state(db, host_kind, host_id) != "active":
                raise InventoryValidationError("host_unavailable")
            allowed = self._logical_host_accounts(db, host_kind, host_id)
            if not set(accounts).issubset(allowed):
                raise InventoryValidationError("host_account_mismatch")
            return
        if not isinstance(parent_id, str) or not re.fullmatch(r"[a-f0-9]{32}", parent_id):
            raise InventoryValidationError("hosting_invalid")
        parent = db.execute("SELECT status FROM hostings WHERE id=?", (parent_id,)).fetchone()
        if parent is None or parent["status"] != "active":
            raise InventoryValidationError("hosting_unavailable")
        allowed = {row[0] for row in db.execute(
            "SELECT account_id FROM hosting_accounts WHERE hosting_id=?", (parent_id,))}
        if not set(accounts).issubset(allowed):
            raise InventoryValidationError("hosting_account_mismatch")

    def _logical_get(self, kind, ident):
        if kind not in _LOGICAL or not isinstance(ident, str) or not re.fullmatch(r"[a-f0-9]{32}", ident):
            return None
        config = _LOGICAL[kind]
        db = self._connect()
        try:
            row = db.execute(f"SELECT * FROM {config['table']} WHERE id=?", (ident,)).fetchone()
            if row is None:
                return None
            item = dict(row)
            item["accounts"] = [r[0] for r in db.execute(
                f"SELECT account_id FROM {config['accounts']} WHERE {config['id_column']}=? ORDER BY account_id",
                (ident,))]
            item["registry_sync"] = "pending" if db.execute(
                f"SELECT 1 FROM {config['outbox']} WHERE {config['id_column']}=? LIMIT 1",
                (ident,)).fetchone() else "synced"
            return item
        finally:
            db.close()

    def _logical_list(self, kind):
        config = _LOGICAL[kind]
        db = self._connect()
        try:
            ids = [row[0] for row in db.execute(f"SELECT id FROM {config['table']} ORDER BY name COLLATE NOCASE")]
        finally:
            db.close()
        return [self._logical_get(kind, ident) for ident in ids]

    def list_hostings(self):
        rows = self._logical_list("hosting")
        db = self._connect()
        try:
            servers = {r["id"]: r["name"] for r in db.execute("SELECT id,name FROM servers")}
            instances = {r["id"]: r["name"] for r in db.execute("SELECT id,name FROM instances")}
        finally:
            db.close()
        for row in rows:
            row["host_name"] = (servers if row["host_kind"] == "server" else instances).get(row["host_id"], "—")
        return rows

    def list_sites(self):
        rows = self._logical_list("site")
        hostings = {row["id"]: row["name"] for row in self._logical_list("hosting")}
        for row in rows:
            row["hosting_name"] = hostings.get(row["hosting_id"], "—")
        return rows

    def list_hostings_for_account(self, account_id):
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT h.* FROM hostings h JOIN hosting_accounts a ON a.hosting_id=h.id "
                "WHERE a.account_id=? ORDER BY h.name COLLATE NOCASE", (account_id,)).fetchall()
            result = []
            for raw in rows:
                item = dict(raw)
                item["accounts"] = [account_id]
                item["registry_sync"] = "pending" if db.execute(
                    "SELECT 1 FROM hosting_registry_outbox WHERE hosting_id=? AND account_id=? LIMIT 1",
                    (item["id"], account_id)).fetchone() else "synced"
                host = (self.get(item["host_id"]) if item["host_kind"] == "server"
                        else self.get_instance(item["host_id"]))
                item["host_name"] = host["name"] if host else "—"
                result.append(item)
            return result
        finally:
            db.close()

    def list_sites_for_account(self, account_id):
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT s.*,h.name AS hosting_name FROM sites s "
                "JOIN site_accounts a ON a.site_id=s.id "
                "JOIN hostings h ON h.id=s.hosting_id "
                "WHERE a.account_id=? ORDER BY s.name COLLATE NOCASE", (account_id,)).fetchall()
            result = []
            for raw in rows:
                item = dict(raw)
                item["accounts"] = [account_id]
                item["registry_sync"] = "pending" if db.execute(
                    "SELECT 1 FROM site_registry_outbox WHERE site_id=? AND account_id=? LIMIT 1",
                    (item["id"], account_id)).fetchone() else "synced"
                result.append(item)
            return result
        finally:
            db.close()

    def hosting_detail(self, ident):
        item = self._logical_get("hosting", ident)
        if item is None:
            return None
        item["host_name"] = next((row["host_name"] for row in self.list_hostings()
                                  if row["id"] == ident), "—")
        item["sites"] = [row for row in self.list_sites() if row["hosting_id"] == ident]
        return item

    def hosting_server_registry_identity(self, ident, account_id):
        """Return the server Registry ID only for a fully synced account edge."""
        hosting = self._logical_get("hosting", ident)
        if (hosting is None or hosting["status"] != "active"
                or account_id not in hosting["accounts"]
                or hosting["host_kind"] != "server"):
            return None
        server = self.get(hosting["host_id"])
        if (server is None or server["status"] != "active"
                or account_id not in self.accounts(server["id"])):
            return None
        if any(row["account_id"] == account_id for row in self._logical_pending("hosting", ident)):
            return None
        if any(row["account_id"] == account_id for row in self._pending(server["id"])):
            return None
        server_ref = self._ref(server["id"], account_id)
        hosting_ref = self._logical_ref("hosting", ident, account_id)
        relation = self._logical_relation("hosting", ident, account_id)
        if not server_ref or not hosting_ref or not relation:
            return None
        if (relation["relation_type"] != "servers-manager.server.hosts_hosting"
                or relation["host_kind"] != "server"
                or relation["host_id"] != server["id"]
                or relation["source_resource_id"] != server_ref["resource_id"]
                or relation["target_resource_id"] != hosting_ref["resource_id"]):
            return None
        return server_ref["resource_id"]

    def hosting_registry_identity(self, ident, account_id):
        """Return account-scoped Registry IDs only for an active, fully synced host edge."""
        hosting = self._logical_get("hosting", ident)
        if hosting is None or hosting["status"] != "active" or account_id not in hosting["accounts"]:
            return None
        if any(row["account_id"] == account_id for row in self._logical_pending("hosting", ident)):
            return None
        if hosting["host_kind"] == "server":
            host = self.get(hosting["host_id"])
            pending = self._pending(hosting["host_id"])
            host_accounts = self.accounts(hosting["host_id"]) if host else ()
        else:
            host = self.get_instance(hosting["host_id"])
            pending = self._instance_pending(hosting["host_id"])
            host_accounts = host["accounts"] if host else ()
        if (host is None or host["status"] != "active" or account_id not in host_accounts
                or any(row["account_id"] == account_id for row in pending)):
            return None
        host_ref = self._host_ref(hosting["host_kind"], hosting["host_id"], account_id)
        hosting_ref = self._logical_ref("hosting", ident, account_id)
        relation = self._logical_relation("hosting", ident, account_id)
        expected_relation = f"servers-manager.{hosting['host_kind']}.hosts_hosting"
        if (not host_ref or not hosting_ref or not relation
                or relation["relation_type"] != expected_relation
                or relation["host_kind"] != hosting["host_kind"]
                or relation["host_id"] != hosting["host_id"]
                or relation["source_resource_id"] != host_ref["resource_id"]
                or relation["target_resource_id"] != hosting_ref["resource_id"]):
            return None
        return {"hosting_resource_id": hosting_ref["resource_id"],
                "host_resource_id": host_ref["resource_id"],
                "relation_type": relation["relation_type"]}

    def queue_registry_reconciliation(self, kind, ident, account_id):
        """Queue a normal, account-scoped re-registration of a synthetic server/hosting."""
        if kind not in {"server", "hosting"}:
            raise InventoryValidationError("registry_reconciliation_kind_invalid")
        if not isinstance(account_id, str) or not _ID.fullmatch(account_id):
            raise InventoryValidationError("registry_reconciliation_account_invalid")
        now = _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if kind == "server":
                item = db.execute(
                    "SELECT s.status,s.environment FROM servers s JOIN server_accounts a ON a.server_id=s.id "
                    "WHERE s.id=? AND a.account_id=?", (ident, account_id)).fetchone()
                ref = db.execute("SELECT 1 FROM registry_refs WHERE server_id=? AND account_id=?",
                                 (ident, account_id)).fetchone()
                pending = db.execute("SELECT 1 FROM registry_outbox WHERE server_id=? LIMIT 1",
                                     (ident,)).fetchone()
                table, key = "registry_outbox", "server_id"
            else:
                item = db.execute(
                    "SELECT h.status,h.environment FROM hostings h JOIN hosting_accounts a ON a.hosting_id=h.id "
                    "WHERE h.id=? AND a.account_id=?", (ident, account_id)).fetchone()
                ref = db.execute("SELECT 1 FROM hosting_registry_refs WHERE hosting_id=? AND account_id=?",
                                 (ident, account_id)).fetchone()
                pending = db.execute("SELECT 1 FROM hosting_registry_outbox WHERE hosting_id=? LIMIT 1",
                                     (ident,)).fetchone()
                table, key = "hosting_registry_outbox", "hosting_id"
            if item is None:
                raise InventoryValidationError("registry_reconciliation_account_mismatch")
            if item["status"] != "active" or item["environment"] != "development":
                raise InventoryValidationError("registry_reconciliation_resource_inactive")
            if ref is None:
                raise InventoryValidationError("registry_reconciliation_reference_missing")
            if pending is not None:
                raise InventoryValidationError("registry_reconciliation_pending")
            db.execute(
                f"INSERT INTO {table}({key},account_id,desired_status,updated_at,generation) "
                "VALUES(?,?,'active',?,1) ON CONFLICT(" + key + ",account_id) DO UPDATE SET "
                "desired_status='active',updated_at=excluded.updated_at,generation=" + table + ".generation+1",
                (ident, account_id, now))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _create_logical(self, kind, form, parent_id, host_kind, host_id, account_ids):
        values = self._normalize_logical(kind, _mapping(form))
        accounts = self._accounts(account_ids)
        ident, now = uuid.uuid4().hex, _now()
        config = _LOGICAL[kind]
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._check_logical_parent(db, kind, parent_id, host_kind, host_id, accounts)
            if kind == "hosting":
                db.execute("INSERT INTO hostings VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (ident, values["name"], values["description"], values["hosting_type"],
                            values["status"], values["environment"], host_kind, host_id, now, now))
            else:
                db.execute("INSERT INTO sites VALUES(?,?,?,?,?,?,?,?,?)",
                           (ident, values["name"], values["application_type"], values["status"],
                            values["environment"], parent_id, values["description"], now, now))
            db.executemany(f"INSERT INTO {config['accounts']} VALUES(?,?,?)",
                           [(ident, account, now) for account in accounts])
            db.executemany(f"INSERT INTO {config['outbox']}({config['id_column']},account_id,desired_status,updated_at,generation) VALUES(?,?,?,?,1)",
                           [(ident, account, "active" if values["status"] == "active" else "revoked", now)
                            for account in accounts])
            audit_fields = {"resource_id": ident, "account_ids": accounts}
            audit_fields.update({"host_kind": host_kind, "host_id": host_id} if kind == "hosting"
                                else {"hosting_id": parent_id})
            self._enqueue_audit(db, f"servers_manager_{kind}_created", audit_fields, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self._logical_get(kind, ident)

    def create_hosting(self, form, host_kind, host_id, account_ids):
        return self._create_logical("hosting", form, None, host_kind, host_id, account_ids)

    def create_site(self, form, hosting_id, account_ids):
        return self._create_logical("site", form, hosting_id, None, None, account_ids)

    def _update_logical(self, kind, ident, form, parent_id, host_kind, host_id, account_ids):
        config = _LOGICAL[kind]
        values = self._normalize_logical(kind, _mapping(form))
        accounts, now = self._accounts(account_ids), _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute(f"SELECT * FROM {config['table']} WHERE id=?", (ident,)).fetchone()
            if current is None:
                raise KeyError(ident)
            parent_id = parent_id if kind == "site" else None
            if kind == "site":
                if current["hosting_id"] != parent_id and db.execute(
                        "SELECT 1 FROM site_directories WHERE site_id=? LIMIT 1", (ident,)).fetchone():
                    raise InventoryValidationError("site_has_directories")
                host_kind = host_id = None
            self._check_logical_parent(db, kind, parent_id, host_kind, host_id, accounts)
            previous = {r[0] for r in db.execute(
                f"SELECT account_id FROM {config['accounts']} WHERE {config['id_column']}=?", (ident,))}
            previous |= {r[0] for r in db.execute(
                f"SELECT account_id FROM {config['refs']} WHERE {config['id_column']}=?", (ident,))}
            removed, inactive = previous - set(accounts), values["status"] != "active"
            if kind == "hosting" and (removed or inactive):
                clause = ",".join("?" for _ in removed) or "NULL"
                if db.execute(f"SELECT 1 FROM sites s JOIN site_accounts a ON a.site_id=s.id WHERE s.hosting_id=? AND s.status='active' AND (a.account_id IN ({clause}) OR ?) LIMIT 1",
                              (ident, *sorted(removed), int(inactive))).fetchone():
                    raise InventoryValidationError("hosting_has_active_sites")
                # A revoked or archived site may still have an active Registry
                # reference while its durable revoke intent is pending. Keep
                # the parent association until child relations are reconciled.
                if (db.execute(f"SELECT 1 FROM site_registry_refs r JOIN sites s ON s.id=r.site_id WHERE s.hosting_id=? AND (r.account_id IN ({clause}) OR ?) LIMIT 1",
                               (ident, *sorted(removed), int(inactive))).fetchone()
                        or db.execute(f"SELECT 1 FROM site_registry_relations r JOIN sites s ON s.id=r.site_id WHERE s.hosting_id=? AND (r.account_id IN ({clause}) OR ?) LIMIT 1",
                                      (ident, *sorted(removed), int(inactive))).fetchone()):
                    raise InventoryValidationError("hosting_has_published_sites")
                scope = sorted(removed) if not inactive else None
                if self._has_hosting_directory_dependents(db, ident, scope):
                    raise InventoryValidationError("hosting_has_active_directories")
            if kind == "hosting" and (current["host_kind"] != host_kind or current["host_id"] != host_id):
                if self._has_hosting_directory_dependents(db, ident):
                    raise InventoryValidationError("hosting_has_active_directories")
            db.execute(f"UPDATE {config['table']} SET " +
                       ("name=?,description=?,hosting_type=?,status=?,environment=?,host_kind=?,host_id=?,updated_at=? WHERE id=?"
                        if kind == "hosting" else
                        "name=?,application_type=?,status=?,environment=?,hosting_id=?,description=?,updated_at=? WHERE id=?"),
                       ((values["name"], values["description"], values["hosting_type"], values["status"],
                         values["environment"], host_kind, host_id, now, ident) if kind == "hosting" else
                        (values["name"], values["application_type"], values["status"], values["environment"],
                         parent_id, values["description"], now, ident)))
            db.execute(f"DELETE FROM {config['accounts']} WHERE {config['id_column']}=?", (ident,))
            db.executemany(f"INSERT INTO {config['accounts']} VALUES(?,?,?)",
                           [(ident, account, now) for account in accounts])
            for account in previous | set(accounts):
                desired = "active" if account in accounts and values["status"] == "active" else "revoked"
                db.execute(f"INSERT INTO {config['outbox']} VALUES(?,?,?,?,1) ON CONFLICT({config['id_column']},account_id) DO UPDATE SET desired_status=excluded.desired_status,updated_at=excluded.updated_at,generation={config['outbox']}.generation+1",
                           (ident, account, desired, now))
            if kind == "site":
                # Site relations are owned by the directory outbox. A changed
                # site account/status/hosting must therefore reconcile them.
                for (directory_id,) in db.execute("SELECT DISTINCT directory_id FROM site_directories WHERE site_id=?", (ident,)):
                    directory_accounts = {row[0] for row in db.execute(
                        "SELECT account_id FROM directory_accounts WHERE directory_id=? UNION "
                        "SELECT account_id FROM directory_registry_refs WHERE directory_id=?", (directory_id, directory_id))}
                    wanted_accounts = {row[0] for row in db.execute(
                        "SELECT account_id FROM directory_accounts WHERE directory_id=?", (directory_id,))}
                    directory_status = db.execute("SELECT status FROM directories WHERE id=?", (directory_id,)).fetchone()
                    for account in directory_accounts:
                        desired = "active" if account in wanted_accounts and directory_status and directory_status[0] == "active" else "revoked"
                        db.execute("INSERT INTO directory_registry_outbox VALUES(?,?,?,?,1) "
                                   "ON CONFLICT(directory_id,account_id) DO UPDATE SET desired_status=excluded.desired_status,"
                                   "updated_at=excluded.updated_at,generation=directory_registry_outbox.generation+1",
                                   (directory_id, account, desired, now))
                for (database_id,) in db.execute("SELECT DISTINCT database_id FROM site_databases WHERE site_id=?", (ident,)):
                    database_accounts = {row[0] for row in db.execute(
                        "SELECT account_id FROM database_accounts WHERE database_id=? UNION "
                        "SELECT account_id FROM database_registry_refs WHERE resource_kind='database' AND object_id=?",
                        (database_id, database_id))}
                    wanted_accounts = {row[0] for row in db.execute(
                        "SELECT account_id FROM database_accounts WHERE database_id=?", (database_id,))}
                    database_status = db.execute("SELECT status FROM databases WHERE id=?", (database_id,)).fetchone()
                    for account in database_accounts:
                        desired = "active" if account in wanted_accounts and database_status and database_status[0] == "active" else "revoked"
                        db.execute("INSERT INTO database_registry_outbox VALUES('database',?,?,?,?,1) "
                                   "ON CONFLICT(resource_kind,object_id,account_id) DO UPDATE SET desired_status=excluded.desired_status,"
                                   "updated_at=excluded.updated_at,generation=database_registry_outbox.generation+1",
                                   (database_id, account, desired, now))
            if previous != set(accounts):
                self._enqueue_audit(db, f"servers_manager_{kind}_accounts_changed", {
                    "resource_id": ident, "previous_account_ids": sorted(previous), "account_ids": accounts,
                }, now)
            self._enqueue_audit(db, f"servers_manager_{kind}_updated", {
                "resource_id": ident, "status": values["status"],
                "previous_status": current["status"], "account_ids": accounts,
                **({"host_kind": host_kind, "host_id": host_id} if kind == "hosting" else {"hosting_id": parent_id}),
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self._logical_get(kind, ident)

    def update_hosting(self, ident, form, host_kind, host_id, account_ids):
        return self._update_logical("hosting", ident, form, None, host_kind, host_id, account_ids)

    def update_site(self, ident, form, hosting_id, account_ids):
        return self._update_logical("site", ident, form, hosting_id, None, None, account_ids)

    def _archive_logical(self, kind, ident):
        config = _LOGICAL[kind]
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if db.execute(f"SELECT 1 FROM {config['table']} WHERE id=?", (ident,)).fetchone() is None:
                raise KeyError(ident)
            if kind == "hosting":
                if db.execute("SELECT 1 FROM sites WHERE hosting_id=? AND status='active' LIMIT 1", (ident,)).fetchone():
                    raise InventoryValidationError("hosting_has_active_sites")
                if (db.execute("SELECT 1 FROM site_registry_refs r JOIN sites s ON s.id=r.site_id WHERE s.hosting_id=? LIMIT 1", (ident,)).fetchone()
                        or db.execute("SELECT 1 FROM site_registry_relations r JOIN sites s ON s.id=r.site_id WHERE s.hosting_id=? LIMIT 1", (ident,)).fetchone()):
                    raise InventoryValidationError("hosting_has_published_sites")
                if self._has_hosting_directory_dependents(db, ident):
                    raise InventoryValidationError("hosting_has_active_directories")
            now = _now()
            db.execute(f"UPDATE {config['table']} SET status='archived',updated_at=? WHERE id=?", (now, ident))
            accounts = {r[0] for r in db.execute(
                f"SELECT account_id FROM {config['accounts']} WHERE {config['id_column']}=? UNION SELECT account_id FROM {config['refs']} WHERE {config['id_column']}=?",
                (ident, ident))}
            db.executemany(f"INSERT INTO {config['outbox']} VALUES(?,?, 'revoked', ?,1) ON CONFLICT({config['id_column']},account_id) DO UPDATE SET desired_status='revoked',updated_at=excluded.updated_at,generation={config['outbox']}.generation+1",
                           [(ident, account, now) for account in accounts])
            self._enqueue_audit(db, f"servers_manager_{kind}_archived", {
                "resource_id": ident, "account_ids": sorted(accounts),
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def archive_hosting(self, ident):
        self._archive_logical("hosting", ident)

    def archive_site(self, ident):
        self._archive_logical("site", ident)

    @staticmethod
    def _normalize_directory(form):
        fields = {"name": 120, "description": 1000, "directory_type": 40,
                  "status": 16, "environment": 32}
        values = {}
        for key, limit in fields.items():
            raw = form.get(key, "")
            if not isinstance(raw, str):
                raise InventoryValidationError("field_invalid")
            raw = raw.strip()
            if len(raw) > limit or any(ord(char) < 32 for char in raw):
                raise InventoryValidationError("field_invalid")
            values[key] = raw
        raw_path = form.get("path", "")
        if not isinstance(raw_path, str) or not raw_path or len(raw_path) > 2048:
            raise InventoryValidationError("directory_path_invalid")
        if any(ord(char) < 32 for char in raw_path):
            raise InventoryValidationError("directory_path_invalid")
        style = form.get("path_style", "")
        if not isinstance(style, str):
            raise InventoryValidationError("directory_path_style_invalid")
        style = style.strip().lower()
        if not style:
            style = ("windows" if re.match(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)", raw_path)
                     else "posix" if raw_path.startswith("/") else "")
        if style not in {"posix", "windows"}:
            raise InventoryValidationError("directory_path_style_invalid")
        try:
            absolute = (PurePosixPath(raw_path).is_absolute() if style == "posix"
                        else PureWindowsPath(raw_path).is_absolute())
        except (TypeError, ValueError):
            absolute = False
        if not absolute:
            raise InventoryValidationError("directory_path_not_absolute")
        if not values["name"]:
            raise InventoryValidationError("name_required")
        if not _DIRECTORY_TYPE.fullmatch(values["directory_type"]):
            raise InventoryValidationError("directory_type_invalid")
        if values["status"] not in _CHOICES["status"] or values["environment"] not in _CHOICES["environment"]:
            raise InventoryValidationError("choice_invalid")
        values.update(path=raw_path, path_style=style)
        return values

    @staticmethod
    def _directory_ids(values, field):
        result = []
        for ident in values:
            if not isinstance(ident, str) or not re.fullmatch(r"[a-f0-9]{32}", ident):
                raise InventoryValidationError(f"{field}_invalid")
            if ident not in result:
                result.append(ident)
        return result

    def _check_directory_links(self, db, status, host_kind, host_id, hosting_id,
                               accounts, site_ids, document_root_site_ids, exclude_id=None):
        if host_kind not in _HOST_KINDS or not isinstance(host_id, str) or not re.fullmatch(r"[a-f0-9]{32}", host_id):
            raise InventoryValidationError("host_invalid")
        host_status = self._host_state(db, host_kind, host_id)
        if host_status is None or status == "active" and host_status != "active":
            raise InventoryValidationError("host_unavailable")
        if not set(accounts).issubset(self._host_accounts(db, host_kind, host_id)):
            raise InventoryValidationError("host_account_mismatch")
        if hosting_id:
            if not isinstance(hosting_id, str) or not re.fullmatch(r"[a-f0-9]{32}", hosting_id):
                raise InventoryValidationError("hosting_invalid")
            hosting = db.execute("SELECT status,host_kind,host_id FROM hostings WHERE id=?", (hosting_id,)).fetchone()
            if hosting is None or status == "active" and hosting["status"] != "active":
                raise InventoryValidationError("hosting_unavailable")
            if (hosting["host_kind"], hosting["host_id"]) != (host_kind, host_id):
                raise InventoryValidationError("directory_hosting_host_mismatch")
            hosting_accounts = {row[0] for row in db.execute(
                "SELECT account_id FROM hosting_accounts WHERE hosting_id=?", (hosting_id,))}
            if not set(accounts).issubset(hosting_accounts):
                raise InventoryValidationError("hosting_account_mismatch")
        for site_id in site_ids:
            site = db.execute("SELECT s.status,s.hosting_id,h.host_kind,h.host_id FROM sites s "
                               "JOIN hostings h ON h.id=s.hosting_id WHERE s.id=?", (site_id,)).fetchone()
            if site is None or status == "active" and site["status"] != "active":
                raise InventoryValidationError("site_unavailable")
            if (site["host_kind"], site["host_id"]) != (host_kind, host_id):
                raise InventoryValidationError("directory_site_host_mismatch")
            if hosting_id and site["hosting_id"] != hosting_id:
                raise InventoryValidationError("directory_site_hosting_mismatch")
            site_accounts = {row[0] for row in db.execute(
                "SELECT account_id FROM site_accounts WHERE site_id=?", (site_id,))}
            if not set(accounts).intersection(site_accounts):
                raise InventoryValidationError("directory_site_account_mismatch")
        if not set(document_root_site_ids).issubset(site_ids):
            raise InventoryValidationError("document_root_site_not_associated")
        if document_root_site_ids:
            marks = ",".join("?" for _ in document_root_site_ids)
            params = list(document_root_site_ids)
            exclude_sql = ""
            if exclude_id:
                exclude_sql = " AND directory_id<>?"
                params.append(exclude_id)
            if db.execute(f"SELECT 1 FROM site_directories WHERE is_document_root=1 AND site_id IN ({marks})"
                          f"{exclude_sql} LIMIT 1", params).fetchone():
                raise InventoryValidationError("site_document_root_exists")

    def create_directory(self, form, host_kind, host_id, hosting_id, account_ids,
                         site_ids=(), document_root_site_ids=()):
        values = self._normalize_directory(_mapping(form))
        accounts = self._accounts(account_ids)
        site_ids = self._directory_ids(site_ids, "site")
        roots = self._directory_ids(document_root_site_ids, "document_root")
        if hosting_id == "":
            hosting_id = None
        ident, now = uuid.uuid4().hex, _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._check_directory_links(db, values["status"], host_kind, host_id, hosting_id,
                                       accounts, site_ids, roots)
            db.execute("INSERT INTO directories VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (ident, values["name"], values["description"], values["directory_type"],
                        values["status"], values["environment"], values["path"], values["path_style"],
                        host_kind, host_id, hosting_id, now, now))
            db.executemany("INSERT INTO directory_accounts VALUES(?,?,?)",
                           [(ident, account, now) for account in accounts])
            db.executemany("INSERT INTO site_directories VALUES(?,?,?,?)",
                           [(site_id, ident, int(site_id in roots), now) for site_id in site_ids])
            db.executemany("INSERT INTO directory_registry_outbox(directory_id,account_id,desired_status,updated_at,generation) VALUES(?,?,?,?,1)",
                           [(ident, account, "active" if values["status"] == "active" else "revoked", now)
                            for account in accounts])
            self._enqueue_audit(db, "servers_manager_directory_created", {
                "directory_id": ident, "account_ids": accounts, "host_kind": host_kind,
                "hosting_id": hosting_id, "site_ids": site_ids,
            }, now)
            db.commit()
        except sqlite3.IntegrityError as exc:
            db.rollback()
            if "site_directories.site_id" in str(exc) or "site_single_document_root_idx" in str(exc):
                raise InventoryValidationError("site_document_root_exists") from exc
            raise
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self.get_directory(ident)

    def update_directory(self, ident, form, host_kind, host_id, hosting_id, account_ids,
                         site_ids=(), document_root_site_ids=()):
        values = self._normalize_directory(_mapping(form))
        accounts = self._accounts(account_ids)
        site_ids = self._directory_ids(site_ids, "site")
        roots = self._directory_ids(document_root_site_ids, "document_root")
        if hosting_id == "":
            hosting_id = None
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT id,status FROM directories WHERE id=?", (ident,)).fetchone()
            if current is None:
                raise KeyError(ident)
            self._check_directory_links(db, values["status"], host_kind, host_id, hosting_id,
                                       accounts, site_ids, roots, exclude_id=ident)
            previous = {row[0] for row in db.execute(
                "SELECT account_id FROM directory_accounts WHERE directory_id=? UNION "
                "SELECT account_id FROM directory_registry_refs WHERE directory_id=?", (ident, ident))}
            db.execute("UPDATE directories SET name=?,description=?,directory_type=?,status=?,environment=?,"
                       "path=?,path_style=?,host_kind=?,host_id=?,hosting_id=?,updated_at=? WHERE id=?",
                       (values["name"], values["description"], values["directory_type"], values["status"],
                        values["environment"], values["path"], values["path_style"], host_kind, host_id,
                        hosting_id, now, ident))
            db.execute("DELETE FROM directory_accounts WHERE directory_id=?", (ident,))
            db.executemany("INSERT INTO directory_accounts VALUES(?,?,?)",
                           [(ident, account, now) for account in accounts])
            db.execute("DELETE FROM site_directories WHERE directory_id=?", (ident,))
            db.executemany("INSERT INTO site_directories VALUES(?,?,?,?)",
                           [(site_id, ident, int(site_id in roots), now) for site_id in site_ids])
            for account in previous | set(accounts):
                desired = "active" if account in accounts and values["status"] == "active" else "revoked"
                db.execute("INSERT INTO directory_registry_outbox VALUES(?,?,?,?,1) "
                           "ON CONFLICT(directory_id,account_id) DO UPDATE SET desired_status=excluded.desired_status,"
                           "updated_at=excluded.updated_at,generation=directory_registry_outbox.generation+1",
                           (ident, account, desired, now))
            if previous != set(accounts):
                self._enqueue_audit(db, "servers_manager_directory_accounts_changed", {
                    "directory_id": ident, "previous_account_ids": sorted(previous), "account_ids": accounts,
                }, now)
            self._enqueue_audit(db, "servers_manager_directory_updated", {
                "directory_id": ident, "status": values["status"], "path_style": values["path_style"],
                "previous_status": current["status"], "account_ids": accounts,
                "host_kind": host_kind, "hosting_id": hosting_id, "site_ids": site_ids,
            }, now)
            db.commit()
        except sqlite3.IntegrityError as exc:
            db.rollback()
            if "site_directories.site_id" in str(exc) or "site_single_document_root_idx" in str(exc):
                raise InventoryValidationError("site_document_root_exists") from exc
            raise
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self.get_directory(ident)

    def archive_directory(self, ident):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM directories WHERE id=?", (ident,)).fetchone() is None:
                raise KeyError(ident)
            now = _now()
            db.execute("UPDATE directories SET status='archived',updated_at=? WHERE id=?", (now, ident))
            accounts = {row[0] for row in db.execute(
                "SELECT account_id FROM directory_accounts WHERE directory_id=? UNION "
                "SELECT account_id FROM directory_registry_refs WHERE directory_id=? UNION "
                "SELECT account_id FROM directory_registry_relations WHERE directory_id=?", (ident, ident, ident))}
            db.executemany("INSERT INTO directory_registry_outbox VALUES(?,?, 'revoked', ?,1) "
                           "ON CONFLICT(directory_id,account_id) DO UPDATE SET desired_status='revoked',"
                           "updated_at=excluded.updated_at,generation=directory_registry_outbox.generation+1",
                           [(ident, account, now) for account in accounts])
            self._enqueue_audit(db, "servers_manager_directory_archived", {
                "directory_id": ident, "account_ids": sorted(accounts),
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def get_directory(self, ident):
        if not isinstance(ident, str) or not re.fullmatch(r"[a-f0-9]{32}", ident):
            return None
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM directories WHERE id=?", (ident,)).fetchone()
            if row is None:
                return None
            item = dict(row)
            item["accounts"] = [r[0] for r in db.execute(
                "SELECT account_id FROM directory_accounts WHERE directory_id=? ORDER BY account_id", (ident,))]
            item["sites"] = [dict(site) for site in db.execute(
                "SELECT s.id,s.name,s.application_type,s.status,sd.is_document_root FROM site_directories sd "
                "JOIN sites s ON s.id=sd.site_id WHERE sd.directory_id=? ORDER BY s.name COLLATE NOCASE", (ident,))]
            item["site_ids"] = [site["id"] for site in item["sites"]]
            item["root_site_ids"] = [site["id"] for site in item["sites"] if site["is_document_root"]]
            item["registry_sync"] = "pending" if db.execute(
                "SELECT 1 FROM directory_registry_outbox WHERE directory_id=? LIMIT 1", (ident,)).fetchone() else "synced"
            return item
        finally:
            db.close()

    def directory_detail(self, ident):
        item = self.get_directory(ident)
        if item is None:
            return None
        item["host_name"] = next((host["name"] for host in self.list_hosts("directory")
                                  if host["id"] == item["host_id"] and host["kind"] == item["host_kind"]), "—")
        item["hosting_name"] = (self._logical_get("hosting", item["hosting_id"])["name"]
                                 if item["hosting_id"] and self._logical_get("hosting", item["hosting_id"]) else "—")
        return item

    def list_directories(self):
        db = self._connect()
        try:
            ids = [row[0] for row in db.execute("SELECT id FROM directories ORDER BY name COLLATE NOCASE")]
        finally:
            db.close()
        return [self.directory_detail(ident) for ident in ids]

    def list_directories_for_account(self, account_id):
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT d.*,h.name AS hosting_name,s.id AS account_site_id,s.name AS account_site_name,"
                "s.application_type,s.status AS site_status,sd.is_document_root "
                "FROM directories d JOIN directory_accounts a ON a.directory_id=d.id "
                "LEFT JOIN hostings h ON h.id=d.hosting_id "
                "LEFT JOIN site_directories sd ON sd.directory_id=d.id "
                "LEFT JOIN sites s ON s.id=sd.site_id "
                "LEFT JOIN site_accounts sa ON sa.site_id=s.id AND sa.account_id=? "
                "WHERE a.account_id=? AND (s.id IS NULL OR sa.site_id IS NOT NULL) "
                "ORDER BY d.name COLLATE NOCASE,s.name COLLATE NOCASE", (account_id, account_id)).fetchall()
            grouped = {}
            for raw in rows:
                item = grouped.get(raw["id"])
                if item is None:
                    item = dict(raw)
                    item.pop("account_site_id", None)
                    item.pop("account_site_name", None)
                    item.pop("application_type", None)
                    item.pop("site_status", None)
                    item.pop("is_document_root", None)
                    item["accounts"] = [account_id]
                    item["sites"] = []
                    item["site_ids"] = []
                    item["root_site_ids"] = []
                    item["registry_sync"] = "pending" if db.execute(
                        "SELECT 1 FROM directory_registry_outbox WHERE directory_id=? AND account_id=? LIMIT 1",
                        (item["id"], account_id)).fetchone() else "synced"
                    host = (self.get(item["host_id"]) if item["host_kind"] == "server"
                            else self.get_instance(item["host_id"]))
                    item["host_name"] = host["name"] if host else "—"
                    grouped[item["id"]] = item
                site_id = raw["account_site_id"]
                if site_id:
                    site = {"id": site_id, "name": raw["account_site_name"],
                            "application_type": raw["application_type"], "status": raw["site_status"],
                            "is_document_root": raw["is_document_root"]}
                    item["sites"].append(site)
                    item["site_ids"].append(site_id)
                    if site["is_document_root"]:
                        item["root_site_ids"].append(site_id)
            return list(grouped.values())
        finally:
            db.close()

    def _directory_pending(self, ident=None, desired_status=None):
        sql = ("SELECT o.*,d.name,d.status AS resource_status,d.environment,d.directory_type,"
               "d.host_kind,d.host_id,d.hosting_id,d.path_style FROM directory_registry_outbox o "
               "JOIN directories d ON d.id=o.directory_id")
        clauses, args = [], []
        if ident:
            clauses.append("o.directory_id=?")
            args.append(ident)
        if desired_status in {"active", "revoked"}:
            clauses.append("o.desired_status=?")
            args.append(desired_status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY o.updated_at"
        db = self._connect()
        try:
            return [dict(row) for row in db.execute(sql, args)]
        finally:
            db.close()

    def _directory_ref(self, ident, account):
        db = self._connect()
        try:
            row = db.execute("SELECT resource_id,revision FROM directory_registry_refs WHERE directory_id=? AND account_id=?",
                             (ident, account)).fetchone()
            return dict(row) if row else None
        finally:
            db.close()

    def _directory_relations(self, ident, account):
        db = self._connect()
        try:
            return [dict(row) for row in db.execute(
                "SELECT * FROM directory_registry_relations WHERE directory_id=? AND account_id=? ORDER BY edge_key",
                (ident, account))]
        finally:
            db.close()

    def _directory_intent_matches(self, task, desired_status):
        db = self._connect()
        try:
            row = db.execute("SELECT desired_status,generation FROM directory_registry_outbox "
                             "WHERE directory_id=? AND account_id=?", (task["directory_id"], task["account_id"])).fetchone()
            return bool(row and row["desired_status"] == desired_status and row["generation"] == task["generation"])
        finally:
            db.close()

    def _directory_parent_edges(self, task, directory_resource_id, registry, account_context):
        account = task["account_id"]
        edges = []
        host = self._refresh_host_ref(task["host_kind"], task["host_id"],
                                      account, registry, account_context)
        if not host or not isinstance(host.get("resource_id"), str):
            raise RegistrySyncError("directory_host_registry_reference_unavailable")
        edges.append({"key": "host", "relation_type": _DIRECTORY_RELATIONS[task["host_kind"]],
                      "source_id": host["resource_id"], "target_id": directory_resource_id,
                      "source_kind": task["host_kind"], "source_local_id": task["host_id"]})
        if task["hosting_id"]:
            hosting = self._logical_ref("hosting", task["hosting_id"], account)
            if not hosting or not isinstance(hosting.get("resource_id"), str):
                raise RegistrySyncError("directory_hosting_registry_reference_unavailable")
            edges.append({"key": "hosting", "relation_type": "servers-manager.hosting.has_directory",
                          "source_id": hosting["resource_id"], "target_id": directory_resource_id,
                          "source_kind": "hosting", "source_local_id": task["hosting_id"]})
        db = self._connect()
        try:
            sites = [dict(row) for row in db.execute(
                "SELECT s.id,sd.is_document_root FROM site_directories sd JOIN sites s ON s.id=sd.site_id "
                "JOIN site_accounts a ON a.site_id=s.id WHERE sd.directory_id=? AND a.account_id=? AND s.status='active'",
                (task["directory_id"], account))]
        finally:
            db.close()
        for site in sites:
            site_ref = self._logical_ref("site", site["id"], account)
            if not site_ref or not isinstance(site_ref.get("resource_id"), str):
                raise RegistrySyncError("directory_site_registry_reference_unavailable")
            edges.append({"key": f"site:{site['id']}:uses", "relation_type": "servers-manager.site.uses_directory",
                          "source_id": site_ref["resource_id"], "target_id": directory_resource_id,
                          "source_kind": "site", "source_local_id": site["id"]})
            if site["is_document_root"]:
                edges.append({"key": f"site:{site['id']}:document_root",
                              "relation_type": "servers-manager.site.document_root",
                              "source_id": site_ref["resource_id"], "target_id": directory_resource_id,
                              "source_kind": "site", "source_local_id": site["id"]})
        return edges

    def _directory_checkpoint_resource(self, ident, account, resource_id, revision):
        db = self._connect()
        try:
            db.execute("INSERT INTO directory_registry_refs VALUES(?,?,?,?) ON CONFLICT(directory_id,account_id) "
                       "DO UPDATE SET resource_id=excluded.resource_id,revision=excluded.revision",
                       (ident, account, resource_id, revision))
            db.commit()
        finally:
            db.close()

    def _directory_checkpoint_relation(self, task, edge, relation):
        relation_id, relation_type = _value(relation, "id"), _value(relation, "type")
        if not isinstance(relation_id, str) or relation_type != edge["relation_type"]:
            raise RegistrySyncError("registry_relation_result_invalid")
        db = self._connect()
        try:
            db.execute("INSERT INTO directory_registry_relations VALUES(?,?,?,?,?,?,?,?,?) "
                       "ON CONFLICT(directory_id,account_id,edge_key) DO UPDATE SET relation_id=excluded.relation_id,"
                       "relation_type=excluded.relation_type,source_resource_id=excluded.source_resource_id,"
                       "target_resource_id=excluded.target_resource_id,source_kind=excluded.source_kind,"
                       "source_local_id=excluded.source_local_id",
                       (task["directory_id"], task["account_id"], edge["key"], relation_id, relation_type,
                        edge["source_id"], edge["target_id"], edge["source_kind"], edge["source_local_id"]))
            db.commit()
        finally:
            db.close()

    def _directory_drop_relation(self, ident, account, edge_key):
        db = self._connect()
        try:
            db.execute("DELETE FROM directory_registry_relations WHERE directory_id=? AND account_id=? AND edge_key=?",
                       (ident, account, edge_key))
            db.commit()
        finally:
            db.close()

    def _directory_finish_revoke(self, task):
        ident, account = task["directory_id"], task["account_id"]
        db = self._connect()
        try:
            current = db.execute("SELECT desired_status,generation FROM directory_registry_outbox "
                                 "WHERE directory_id=? AND account_id=?", (ident, account)).fetchone()
            if current and current["desired_status"] == "revoked" and current["generation"] == task["generation"]:
                db.execute("DELETE FROM directory_registry_refs WHERE directory_id=? AND account_id=?", (ident, account))
                db.execute("DELETE FROM directory_registry_relations WHERE directory_id=? AND account_id=?", (ident, account))
                db.execute("DELETE FROM directory_registry_outbox WHERE directory_id=? AND account_id=? AND generation=?",
                           (ident, account, task["generation"]))
            db.commit()
        finally:
            db.close()

    def _directory_finish_active(self, task):
        db = self._connect()
        try:
            db.execute("DELETE FROM directory_registry_outbox WHERE directory_id=? AND account_id=? AND generation=? AND desired_status='active'",
                       (task["directory_id"], task["account_id"], task["generation"]))
            db.commit()
        finally:
            db.close()

    @staticmethod
    def _unrelate_or_already_gone(registry, relation_id):
        try:
            registry.unrelate(relation_id)
        except Exception as exc:
            if not (type(exc).__name__ == "ResourceRegistryDenied" and str(exc) == "relation_not_owned"):
                raise

    def _drop_site_directory_relations(self, site_id, account, registry):
        db = self._connect()
        try:
            rows = [dict(row) for row in db.execute(
                "SELECT directory_id,edge_key,relation_id FROM directory_registry_relations "
                "WHERE account_id=? AND source_kind='site' AND source_local_id=? ORDER BY edge_key",
                (account, site_id))]
        finally:
            db.close()
        for row in rows:
            self._unrelate_or_already_gone(registry, row["relation_id"])
            self._directory_drop_relation(row["directory_id"], account, row["edge_key"])

    def _drop_site_database_relations(self, site_id, account, registry):
        db = self._connect()
        try:
            rows = [dict(row) for row in db.execute(
                "SELECT object_id,edge_key,relation_id FROM database_registry_relations "
                "WHERE resource_kind='database' AND account_id=? AND source_kind='site' AND source_local_id=? ORDER BY edge_key",
                (account, site_id))]
        finally:
            db.close()
        for row in rows:
            self._unrelate_or_already_gone(registry, row["relation_id"])
            self._database_drop_relation(row["object_id"], account, row["edge_key"])

    def sync_directory(self, ident, registry, account_context=None):
        for task in self._directory_pending(ident):
            desired, account = task["desired_status"], task["account_id"]
            if not self._directory_intent_matches(task, desired):
                continue
            ref = self._directory_ref(ident, account)
            relations = self._directory_relations(ident, account)
            if desired == "active" and task["resource_status"] == "active":
                if not callable(account_context):
                    raise RegistrySyncError("account_context_unavailable")
                scoped = account_context(account)
                if scoped is None:
                    raise RegistrySyncError("account_context_denied")
                service_id = registry.resolve_service_id("servers-manager.inventory", context=scoped)
                if not isinstance(service_id, str) or not service_id:
                    raise RegistrySyncError("service_association_unavailable")
                metadata = {"name": task["name"], "directory_type": task["directory_type"],
                            "environment": task["environment"], "status": task["resource_status"]}
                resource = registry.register(account, service_id, "directory", ident, metadata)
                resource_id, revision = _value(resource, "id"), _value(resource, "revision")
                if not isinstance(resource_id, str) or type(revision) is not int:
                    raise RegistrySyncError("registry_result_invalid")
                self._directory_checkpoint_resource(ident, account, resource_id, revision)
                desired_edges = self._directory_parent_edges(task, resource_id,
                                                             registry, account_context)
                wanted = {edge["key"]: edge for edge in desired_edges}
                for current in relations:
                    edge = wanted.get(current["edge_key"])
                    matches = (edge and current["relation_type"] == edge["relation_type"]
                               and current["source_resource_id"] == edge["source_id"]
                               and current["target_resource_id"] == edge["target_id"])
                    if not matches:
                        self._unrelate_or_already_gone(registry, current["relation_id"])
                        self._directory_drop_relation(ident, account, current["edge_key"])
                current_by_key = {row["edge_key"]: row for row in self._directory_relations(ident, account)}
                for edge in desired_edges:
                    existing = next((row for row in current_by_key.values()
                                     if row["edge_key"] == edge["key"] and
                                     row["relation_type"] == edge["relation_type"] and
                                     row["source_resource_id"] == edge["source_id"] and
                                     row["target_resource_id"] == edge["target_id"]), None)
                    if existing is None:
                        linked = _registry_relate(registry, edge["source_id"],
                                                  edge["relation_type"], edge["target_id"])
                        self._directory_checkpoint_relation(task, edge, linked)
                if self._directory_intent_matches(task, "active"):
                    self._directory_finish_active(task)
            else:
                for relation in relations:
                    self._unrelate_or_already_gone(registry, relation["relation_id"])
                    self._directory_drop_relation(ident, account, relation["edge_key"])
                if ref:
                    try:
                        registry.invalidate(ref["resource_id"], expected_revision=ref["revision"])
                    except Exception as exc:
                        if not (type(exc).__name__ == "ResourceRegistryConflict"
                                and str(exc) == "resource_revision_conflict"
                                and self._directory_intent_matches(task, "revoked")):
                            raise
                self._directory_finish_revoke(task)
        if any(row["desired_status"] == "active" for row in self._directory_pending(ident)):
            raise RegistrySyncError("registry_sync_pending")

    def retry_pending_directories(self, registry, account_context=None, desired_status=None):
        seen = set()
        for task in self._directory_pending(desired_status=desired_status):
            ident = task["directory_id"]
            if ident not in seen:
                self.sync_directory(ident, registry, account_context)
                seen.add(ident)

    @staticmethod
    def _normalize_database_service(form):
        fields = {"name": 120, "description": 1000, "engine": 40, "engine_version": 80,
                  "status": 16, "environment": 32, "ownership": 16,
                  "endpoint": 253, "protocol": 40}
        values = {}
        for key, limit in fields.items():
            value = form.get(key, "")
            if not isinstance(value, str):
                raise InventoryValidationError("field_invalid")
            value = value.strip()
            if len(value) > limit or any(ord(char) < 32 for char in value):
                raise InventoryValidationError("field_invalid")
            values[key] = value
        raw_port = form.get("port", "")
        if raw_port is None:
            raw_port = ""
        if isinstance(raw_port, int) and not isinstance(raw_port, bool):
            raw_port = str(raw_port)
        if not isinstance(raw_port, str) or raw_port.strip() and not raw_port.strip().isdigit():
            raise InventoryValidationError("port_invalid")
        port = int(raw_port) if raw_port.strip() else None
        if port is not None and not 1 <= port <= 65535:
            raise InventoryValidationError("port_invalid")
        if not values["name"]:
            raise InventoryValidationError("name_required")
        if not _DATABASE_ENGINE.fullmatch(values["engine"]):
            raise InventoryValidationError("database_engine_invalid")
        if values["status"] not in _CHOICES["status"] or values["environment"] not in _CHOICES["environment"]:
            raise InventoryValidationError("choice_invalid")
        if values["ownership"] not in _DATABASE_OWNERSHIP:
            raise InventoryValidationError("ownership_invalid")
        values["port"] = port
        return values

    @staticmethod
    def _normalize_database(form):
        fields = {"name": 120, "database_name": 128, "description": 1000,
                  "status": 16, "environment": 32}
        values = {}
        for key, limit in fields.items():
            value = form.get(key, "")
            if not isinstance(value, str):
                raise InventoryValidationError("field_invalid")
            value = value.strip()
            if len(value) > limit or any(ord(char) < 32 for char in value):
                raise InventoryValidationError("field_invalid")
            values[key] = value
        if not values["name"]:
            raise InventoryValidationError("name_required")
        if not values["database_name"]:
            raise InventoryValidationError("database_name_required")
        if values["status"] not in _CHOICES["status"] or values["environment"] not in _CHOICES["environment"]:
            raise InventoryValidationError("choice_invalid")
        return values

    @staticmethod
    def _database_ids(values, field):
        result = []
        for ident in values:
            if not isinstance(ident, str) or not re.fullmatch(r"[a-f0-9]{32}", ident):
                raise InventoryValidationError(f"{field}_invalid")
            if ident not in result:
                result.append(ident)
        return result

    def _check_database_service_host(self, db, status, host_kind, host_id, accounts):
        if host_kind in (None, "") and host_id in (None, ""):
            return None, None
        if host_kind not in _HOST_KINDS or not isinstance(host_id, str) or not re.fullmatch(r"[a-f0-9]{32}", host_id):
            raise InventoryValidationError("host_invalid")
        host_status = self._host_state(db, host_kind, host_id)
        if host_status is None or status == "active" and host_status != "active":
            raise InventoryValidationError("host_unavailable")
        if not set(accounts).issubset(self._host_accounts(db, host_kind, host_id)):
            raise InventoryValidationError("host_account_mismatch")
        return host_kind, host_id

    @staticmethod
    def _database_service_has_children(db, service_id, accounts=None):
        if accounts is None:
            scope, params = "1=1", (service_id,)
        else:
            if not accounts:
                return False
            marks = ",".join("?" for _ in accounts)
            scope, params = f"{{alias}}.account_id IN ({marks})", (service_id, *accounts)
        scope_a = scope.format(alias="a") if accounts is not None else scope
        scope_r = scope.format(alias="r") if accounts is not None else scope
        return bool(
            db.execute(f"SELECT 1 FROM databases d JOIN database_accounts a ON a.database_id=d.id "
                       f"WHERE d.database_service_id=? AND d.status='active' AND {scope_a} LIMIT 1", params).fetchone()
            or db.execute(f"SELECT 1 FROM database_registry_refs r JOIN databases d ON d.id=r.object_id "
                          f"WHERE d.database_service_id=? AND r.resource_kind='database' AND {scope_r} LIMIT 1", params).fetchone()
            or db.execute(f"SELECT 1 FROM database_registry_relations r JOIN databases d ON d.id=r.object_id "
                          f"WHERE d.database_service_id=? AND r.resource_kind='database' AND {scope_r} LIMIT 1", params).fetchone())

    def _has_database_services_on_host(self, db, host_kind, host_id, accounts=None):
        if accounts is None:
            scope, params = "1=1", (host_kind, host_id)
        else:
            if not accounts:
                return False
            marks = ",".join("?" for _ in accounts)
            scope, params = f"{{alias}}.account_id IN ({marks})", (host_kind, host_id, *accounts)
        return bool(
            db.execute(f"SELECT 1 FROM database_services s JOIN database_service_accounts a ON a.database_service_id=s.id "
                       f"WHERE s.host_kind=? AND s.host_id=? AND s.status='active' AND "
                       f"{scope.format(alias='a') if accounts is not None else scope} LIMIT 1", params).fetchone()
            or db.execute(f"SELECT 1 FROM database_registry_refs r JOIN database_services s ON s.id=r.object_id "
                          f"WHERE r.resource_kind='database_service' AND s.host_kind=? AND s.host_id=? AND "
                          f"{scope.format(alias='r') if accounts is not None else scope} LIMIT 1", params).fetchone()
            or db.execute(f"SELECT 1 FROM database_registry_relations r JOIN database_services s ON s.id=r.object_id "
                          f"WHERE r.resource_kind='database_service' AND s.host_kind=? AND s.host_id=? AND "
                          f"{scope.format(alias='r') if accounts is not None else scope} LIMIT 1", params).fetchone())

    def create_database_service(self, form, host_kind, host_id, account_ids):
        values, accounts = self._normalize_database_service(_mapping(form)), self._accounts(account_ids)
        ident, now = uuid.uuid4().hex, _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            host_kind, host_id = self._check_database_service_host(
                db, values["status"], host_kind, host_id, accounts)
            db.execute("INSERT INTO database_services VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (ident, values["name"], values["description"], values["engine"], values["engine_version"],
                 values["status"], values["environment"], values["ownership"], host_kind, host_id,
                 values["endpoint"], values["port"], values["protocol"], now, now))
            db.executemany("INSERT INTO database_service_accounts VALUES(?,?,?)",
                           [(ident, account, now) for account in accounts])
            db.executemany("INSERT INTO database_registry_outbox VALUES('database_service',?,?,?,?,1)",
                           [(ident, account, "active" if values["status"] == "active" else "revoked", now)
                            for account in accounts])
            self._enqueue_audit(db, "servers_manager_database_service_created", {
                "database_service_id": ident, "host_kind": host_kind, "host_id": host_id,
                "account_ids": accounts, "engine": values["engine"],
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self.get_database_service(ident)

    def update_database_service(self, ident, form, host_kind, host_id, account_ids):
        values, accounts = self._normalize_database_service(_mapping(form)), self._accounts(account_ids)
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT * FROM database_services WHERE id=?", (ident,)).fetchone()
            if current is None:
                raise KeyError(ident)
            host_kind, host_id = self._check_database_service_host(db, values["status"], host_kind, host_id, accounts)
            previous = {row[0] for row in db.execute(
                "SELECT account_id FROM database_service_accounts WHERE database_service_id=? UNION "
                "SELECT account_id FROM database_registry_refs WHERE resource_kind='database_service' AND object_id=?", (ident, ident))}
            removed, inactive = previous - set(accounts), values["status"] != "active"
            if removed or inactive:
                scope = sorted(removed) if not inactive else None
                if self._database_service_has_children(db, ident, scope):
                    raise InventoryValidationError("database_service_has_active_databases")
            db.execute("UPDATE database_services SET name=?,description=?,engine=?,engine_version=?,status=?,environment=?,"
                       "ownership=?,host_kind=?,host_id=?,endpoint=?,port=?,protocol=?,updated_at=? WHERE id=?",
                (values["name"], values["description"], values["engine"], values["engine_version"],
                 values["status"], values["environment"], values["ownership"], host_kind, host_id,
                 values["endpoint"], values["port"], values["protocol"], now, ident))
            db.execute("DELETE FROM database_service_accounts WHERE database_service_id=?", (ident,))
            db.executemany("INSERT INTO database_service_accounts VALUES(?,?,?)",
                           [(ident, account, now) for account in accounts])
            for account in previous | set(accounts):
                desired = "active" if account in accounts and values["status"] == "active" else "revoked"
                db.execute("INSERT INTO database_registry_outbox VALUES('database_service',?,?,?,?,1) "
                           "ON CONFLICT(resource_kind,object_id,account_id) DO UPDATE SET desired_status=excluded.desired_status,"
                           "updated_at=excluded.updated_at,generation=database_registry_outbox.generation+1",
                           (ident, account, desired, now))
            self._enqueue_audit(db, "servers_manager_database_service_updated", {
                "database_service_id": ident, "host_kind": host_kind, "host_id": host_id,
                "account_ids": accounts, "engine": values["engine"],
                "status": values["status"], "previous_status": current["status"],
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self.get_database_service(ident)

    def archive_database_service(self, ident):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM database_services WHERE id=?", (ident,)).fetchone() is None:
                raise KeyError(ident)
            if self._database_service_has_children(db, ident):
                raise InventoryValidationError("database_service_has_active_databases")
            now = _now()
            db.execute("UPDATE database_services SET status='archived',updated_at=? WHERE id=?", (now, ident))
            accounts = {row[0] for row in db.execute(
                "SELECT account_id FROM database_service_accounts WHERE database_service_id=? UNION "
                "SELECT account_id FROM database_registry_refs WHERE resource_kind='database_service' AND object_id=?", (ident, ident))}
            db.executemany("INSERT INTO database_registry_outbox VALUES('database_service',?,?, 'revoked', ?,1) "
                           "ON CONFLICT(resource_kind,object_id,account_id) DO UPDATE SET desired_status='revoked',"
                           "updated_at=excluded.updated_at,generation=database_registry_outbox.generation+1",
                           [(ident, account, now) for account in accounts])
            self._enqueue_audit(db, "servers_manager_database_service_archived", {
                "database_service_id": ident, "account_ids": sorted(accounts),
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def get_database_service(self, ident):
        if not isinstance(ident, str) or not re.fullmatch(r"[a-f0-9]{32}", ident):
            return None
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM database_services WHERE id=?", (ident,)).fetchone()
            if row is None:
                return None
            item = dict(row)
            item["accounts"] = [r[0] for r in db.execute(
                "SELECT account_id FROM database_service_accounts WHERE database_service_id=? ORDER BY account_id", (ident,))]
            item["database_ids"] = [r[0] for r in db.execute(
                "SELECT id FROM databases WHERE database_service_id=? ORDER BY name COLLATE NOCASE", (ident,))]
            item["registry_sync"] = "pending" if db.execute(
                "SELECT 1 FROM database_registry_outbox WHERE resource_kind='database_service' AND object_id=? LIMIT 1", (ident,)).fetchone() else "synced"
            return item
        finally:
            db.close()

    def list_database_services(self):
        db = self._connect()
        try:
            ids = [row[0] for row in db.execute("SELECT id FROM database_services ORDER BY name COLLATE NOCASE")]
        finally:
            db.close()
        result = []
        for ident in ids:
            item = self.get_database_service(ident)
            if item["host_kind"] == "server":
                host = self.get(item["host_id"])
            elif item["host_kind"]:
                host = self.get_instance(item["host_id"])
            else:
                host = None
            item["host_name"] = host["name"] if host else "—"
            item["database_count"] = len(item["database_ids"])
            result.append(item)
        return result

    def list_database_services_for_account(self, account_id):
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT s.* FROM database_services s "
                "JOIN database_service_accounts a ON a.database_service_id=s.id "
                "WHERE a.account_id=? ORDER BY s.name COLLATE NOCASE", (account_id,)).fetchall()
            result = []
            for raw in rows:
                item = dict(raw)
                item["accounts"] = [account_id]
                item["database_ids"] = [row[0] for row in db.execute(
                    "SELECT d.id FROM databases d JOIN database_accounts a ON a.database_id=d.id "
                    "WHERE d.database_service_id=? AND a.account_id=? ORDER BY d.name COLLATE NOCASE",
                    (item["id"], account_id))]
                item["registry_sync"] = "pending" if db.execute(
                    "SELECT 1 FROM database_registry_outbox WHERE resource_kind='database_service' "
                    "AND object_id=? AND account_id=? LIMIT 1", (item["id"], account_id)).fetchone() else "synced"
                host = (self.get(item["host_id"]) if item["host_kind"] == "server" else
                        self.get_instance(item["host_id"]) if item["host_kind"] else None)
                item["host_name"] = host["name"] if host else "—"
                item["database_count"] = len(item["database_ids"])
                result.append(item)
            return result
        finally:
            db.close()

    def create_database(self, form, database_service_id, account_ids, site_ids=()):
        values, accounts = self._normalize_database(_mapping(form)), self._accounts(account_ids)
        site_ids = self._database_ids(site_ids, "site")
        ident, now, db = uuid.uuid4().hex, _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            service = db.execute("SELECT status FROM database_services WHERE id=?", (database_service_id,)).fetchone()
            if service is None or values["status"] == "active" and service["status"] != "active":
                raise InventoryValidationError("database_service_unavailable")
            service_accounts = {row[0] for row in db.execute(
                "SELECT account_id FROM database_service_accounts WHERE database_service_id=?", (database_service_id,))}
            if not set(accounts).issubset(service_accounts):
                raise InventoryValidationError("database_service_account_mismatch")
            self._check_database_sites(db, values["status"], accounts, site_ids)
            db.execute("INSERT INTO databases VALUES(?,?,?,?,?,?,?,?,?)",
                (ident, values["name"], values["database_name"], values["description"], values["status"],
                 values["environment"], database_service_id, now, now))
            db.executemany("INSERT INTO database_accounts VALUES(?,?,?)", [(ident, account, now) for account in accounts])
            db.executemany("INSERT INTO site_databases VALUES(?,?,?)", [(site, ident, now) for site in site_ids])
            db.executemany("INSERT INTO database_registry_outbox VALUES('database',?,?,?,?,1)",
                [(ident, account, "active" if values["status"] == "active" else "revoked", now) for account in accounts])
            self._enqueue_audit(db, "servers_manager_database_created", {
                "database_id": ident, "database_service_id": database_service_id,
                "account_ids": accounts, "site_ids": site_ids,
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self.get_database(ident)

    @staticmethod
    def _check_database_sites(db, status, accounts, site_ids):
        for site_id in site_ids:
            site = db.execute("SELECT status FROM sites WHERE id=?", (site_id,)).fetchone()
            if site is None or status == "active" and site["status"] != "active":
                raise InventoryValidationError("site_unavailable")
            site_accounts = {row[0] for row in db.execute("SELECT account_id FROM site_accounts WHERE site_id=?", (site_id,))}
            if not set(accounts).intersection(site_accounts):
                raise InventoryValidationError("database_site_account_mismatch")

    def update_database(self, ident, form, database_service_id, account_ids, site_ids=()):
        values, accounts = self._normalize_database(_mapping(form)), self._accounts(account_ids)
        site_ids = self._database_ids(site_ids, "site")
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT id,status FROM databases WHERE id=?", (ident,)).fetchone()
            if current is None:
                raise KeyError(ident)
            service = db.execute("SELECT status FROM database_services WHERE id=?", (database_service_id,)).fetchone()
            if service is None or values["status"] == "active" and service["status"] != "active":
                raise InventoryValidationError("database_service_unavailable")
            service_accounts = {row[0] for row in db.execute(
                "SELECT account_id FROM database_service_accounts WHERE database_service_id=?", (database_service_id,))}
            if not set(accounts).issubset(service_accounts):
                raise InventoryValidationError("database_service_account_mismatch")
            self._check_database_sites(db, values["status"], accounts, site_ids)
            previous = {row[0] for row in db.execute(
                "SELECT account_id FROM database_accounts WHERE database_id=? UNION "
                "SELECT account_id FROM database_registry_refs WHERE resource_kind='database' AND object_id=?", (ident, ident))}
            db.execute("UPDATE databases SET name=?,database_name=?,description=?,status=?,environment=?,database_service_id=?,updated_at=? WHERE id=?",
                (values["name"], values["database_name"], values["description"], values["status"],
                 values["environment"], database_service_id, now, ident))
            db.execute("DELETE FROM database_accounts WHERE database_id=?", (ident,))
            db.executemany("INSERT INTO database_accounts VALUES(?,?,?)", [(ident, account, now) for account in accounts])
            db.execute("DELETE FROM site_databases WHERE database_id=?", (ident,))
            db.executemany("INSERT INTO site_databases VALUES(?,?,?)", [(site, ident, now) for site in site_ids])
            for account in previous | set(accounts):
                desired = "active" if account in accounts and values["status"] == "active" else "revoked"
                db.execute("INSERT INTO database_registry_outbox VALUES('database',?,?,?,?,1) "
                           "ON CONFLICT(resource_kind,object_id,account_id) DO UPDATE SET desired_status=excluded.desired_status,"
                           "updated_at=excluded.updated_at,generation=database_registry_outbox.generation+1",
                           (ident, account, desired, now))
            self._enqueue_audit(db, "servers_manager_database_updated", {
                "database_id": ident, "database_service_id": database_service_id,
                "account_ids": accounts, "site_ids": site_ids,
                "status": values["status"], "previous_status": current["status"],
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self.get_database(ident)

    def archive_database(self, ident):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM databases WHERE id=?", (ident,)).fetchone() is None:
                raise KeyError(ident)
            now = _now()
            db.execute("UPDATE databases SET status='archived',updated_at=? WHERE id=?", (now, ident))
            accounts = {row[0] for row in db.execute(
                "SELECT account_id FROM database_accounts WHERE database_id=? UNION "
                "SELECT account_id FROM database_registry_refs WHERE resource_kind='database' AND object_id=? UNION "
                "SELECT account_id FROM database_registry_relations WHERE resource_kind='database' AND object_id=?", (ident, ident, ident))}
            db.executemany("INSERT INTO database_registry_outbox VALUES('database',?,?, 'revoked', ?,1) "
                           "ON CONFLICT(resource_kind,object_id,account_id) DO UPDATE SET desired_status='revoked',"
                           "updated_at=excluded.updated_at,generation=database_registry_outbox.generation+1",
                           [(ident, account, now) for account in accounts])
            self._enqueue_audit(db, "servers_manager_database_archived", {
                "database_id": ident, "account_ids": sorted(accounts),
            }, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def get_database(self, ident):
        if not isinstance(ident, str) or not re.fullmatch(r"[a-f0-9]{32}", ident):
            return None
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM databases WHERE id=?", (ident,)).fetchone()
            if row is None:
                return None
            item = dict(row)
            item["accounts"] = [r[0] for r in db.execute(
                "SELECT account_id FROM database_accounts WHERE database_id=? ORDER BY account_id", (ident,))]
            item["site_ids"] = [r[0] for r in db.execute(
                "SELECT site_id FROM site_databases WHERE database_id=? ORDER BY site_id", (ident,))]
            item["registry_sync"] = "pending" if db.execute(
                "SELECT 1 FROM database_registry_outbox WHERE resource_kind='database' AND object_id=? LIMIT 1", (ident,)).fetchone() else "synced"
            return item
        finally:
            db.close()

    def list_databases(self):
        db = self._connect()
        try:
            ids = [row[0] for row in db.execute("SELECT id FROM databases ORDER BY name COLLATE NOCASE")]
        finally:
            db.close()
        sites = {row["id"]: row["name"] for row in self.list_sites()}
        services = {row["id"]: row for row in self.list_database_services()}
        result = []
        for ident in ids:
            item = self.get_database(ident)
            item["database_service_name"] = services.get(item["database_service_id"], {}).get("name", "—")
            item["sites"] = [sites.get(site_id, "—") for site_id in item["site_ids"]]
            result.append(item)
        return result

    def list_databases_for_account(self, account_id):
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT d.*,s.name AS database_service_name,si.id AS account_site_id,si.name AS account_site_name "
                "FROM databases d JOIN database_accounts a ON a.database_id=d.id "
                "JOIN database_services s ON s.id=d.database_service_id "
                "LEFT JOIN site_databases sd ON sd.database_id=d.id "
                "LEFT JOIN sites si ON si.id=sd.site_id "
                "LEFT JOIN site_accounts sa ON sa.site_id=si.id AND sa.account_id=? "
                "WHERE a.account_id=? AND (si.id IS NULL OR sa.site_id IS NOT NULL) "
                "ORDER BY d.name COLLATE NOCASE,si.name COLLATE NOCASE", (account_id, account_id)).fetchall()
            grouped = {}
            for raw in rows:
                item = grouped.get(raw["id"])
                if item is None:
                    item = dict(raw)
                    item.pop("account_site_id", None)
                    item.pop("account_site_name", None)
                    item["accounts"] = [account_id]
                    item["site_ids"] = []
                    item["sites"] = []
                    item["registry_sync"] = "pending" if db.execute(
                        "SELECT 1 FROM database_registry_outbox WHERE resource_kind='database' "
                        "AND object_id=? AND account_id=? LIMIT 1", (item["id"], account_id)).fetchone() else "synced"
                    grouped[item["id"]] = item
                if raw["account_site_id"]:
                    item["site_ids"].append(raw["account_site_id"])
                    item["sites"].append(raw["account_site_name"])
            return list(grouped.values())
        finally:
            db.close()

    def _database_pending(self, kind=None, ident=None, desired_status=None):
        if kind == "database_service":
            sql = ("SELECT o.*,s.name,s.engine,s.status AS resource_status,s.environment,s.host_kind,s.host_id "
                   "FROM database_registry_outbox o JOIN database_services s ON s.id=o.object_id "
                   "WHERE o.resource_kind='database_service'")
        elif kind == "database":
            sql = ("SELECT o.*,d.name,d.status AS resource_status,d.environment,d.database_service_id "
                   "FROM database_registry_outbox o JOIN databases d ON d.id=o.object_id "
                   "WHERE o.resource_kind='database'")
        else:
            sql = ("SELECT o.*,CASE o.resource_kind WHEN 'database_service' THEN s.name ELSE d.name END AS name,"
                   "CASE o.resource_kind WHEN 'database_service' THEN s.status ELSE d.status END AS resource_status "
                   "FROM database_registry_outbox o LEFT JOIN database_services s "
                   "ON o.resource_kind='database_service' AND s.id=o.object_id "
                   "LEFT JOIN databases d ON o.resource_kind='database' AND d.id=o.object_id")
        clauses, params = [], []
        if ident:
            clauses.append("o.object_id=?")
            params.append(ident)
        if desired_status in {"active", "revoked"}:
            clauses.append("o.desired_status=?")
            params.append(desired_status)
        if clauses:
            sql += (" AND " if " WHERE " in sql else " WHERE ") + " AND ".join(clauses)
        sql += " ORDER BY o.updated_at"
        db = self._connect()
        try:
            return [dict(row) for row in db.execute(sql, params)]
        finally:
            db.close()

    def _database_ref(self, kind, ident, account):
        db = self._connect()
        try:
            row = db.execute("SELECT registry_resource_id,revision FROM database_registry_refs "
                             "WHERE resource_kind=? AND object_id=? AND account_id=?", (kind, ident, account)).fetchone()
            return dict(row) if row else None
        finally:
            db.close()

    def _database_relations(self, kind, ident, account):
        db = self._connect()
        try:
            return [dict(row) for row in db.execute(
                "SELECT * FROM database_registry_relations WHERE resource_kind=? AND object_id=? AND account_id=? ORDER BY edge_key",
                (kind, ident, account))]
        finally:
            db.close()

    def _database_intent_matches(self, kind, ident, task, desired_status):
        db = self._connect()
        try:
            row = db.execute("SELECT desired_status,generation FROM database_registry_outbox "
                             "WHERE resource_kind=? AND object_id=? AND account_id=?",
                             (kind, ident, task["account_id"])).fetchone()
            return bool(row and row["desired_status"] == desired_status and row["generation"] == task["generation"])
        finally:
            db.close()

    def _database_edges(self, kind, task, target_id, registry, account_context):
        account, ident, edges = task["account_id"], task["object_id"], []
        if kind == "database_service":
            if task["host_kind"] is None:
                return edges
            host = self._refresh_host_ref(task["host_kind"], task["host_id"],
                                          account, registry, account_context)
            host_resource_id = (host or {}).get("resource_id") or (host or {}).get("registry_resource_id")
            if not isinstance(host_resource_id, str):
                raise RegistrySyncError("database_service_host_registry_reference_unavailable")
            edges.append({"key": "host", "relation_type": _DATABASE_SERVICE_RELATIONS[task["host_kind"]],
                          "source_id": host_resource_id, "target_id": target_id,
                          "source_kind": task["host_kind"], "source_local_id": task["host_id"]})
            return edges
        service = self._database_ref("database_service", task["database_service_id"], account)
        service_resource_id = (service or {}).get("registry_resource_id") or (service or {}).get("resource_id")
        if not isinstance(service_resource_id, str):
            raise RegistrySyncError("database_service_registry_reference_unavailable")
        edges.append({"key": "service", "relation_type": _DATABASE_RELATIONS["database_service"],
                      "source_id": service_resource_id, "target_id": target_id,
                      "source_kind": "database_service", "source_local_id": task["database_service_id"]})
        db = self._connect()
        try:
            sites = [dict(row) for row in db.execute(
                "SELECT s.id FROM site_databases sd JOIN sites s ON s.id=sd.site_id "
                "JOIN site_accounts a ON a.site_id=s.id WHERE sd.database_id=? AND a.account_id=? AND s.status='active'",
                (ident, account))]
        finally:
            db.close()
        for site in sites:
            site_ref = self._logical_ref("site", site["id"], account)
            site_resource_id = (site_ref or {}).get("resource_id") or (site_ref or {}).get("registry_resource_id")
            if not isinstance(site_resource_id, str):
                raise RegistrySyncError("database_site_registry_reference_unavailable")
            edges.append({"key": f"site:{site['id']}", "relation_type": _DATABASE_RELATIONS["site"],
                          "source_id": site_resource_id, "target_id": target_id,
                          "source_kind": "site", "source_local_id": site["id"]})
        return edges

    def _database_checkpoint_resource(self, kind, ident, account, resource_id, revision):
        db = self._connect()
        try:
            db.execute("INSERT INTO database_registry_refs VALUES(?,?,?,?,?) "
                       "ON CONFLICT(resource_kind,object_id,account_id) DO UPDATE SET "
                       "registry_resource_id=excluded.registry_resource_id,revision=excluded.revision",
                       (kind, ident, account, resource_id, revision))
            db.commit()
        finally:
            db.close()

    def _database_checkpoint_relation(self, kind, ident, task, edge, result):
        relation_id, relation_type = _value(result, "id"), _value(result, "type")
        if not isinstance(relation_id, str) or relation_type != edge["relation_type"]:
            raise RegistrySyncError("registry_relation_result_invalid")
        db = self._connect()
        try:
            db.execute("INSERT INTO database_registry_relations VALUES(?,?,?,?,?,?,?,?,?,?) "
                       "ON CONFLICT(resource_kind,object_id,account_id,edge_key) DO UPDATE SET "
                       "relation_id=excluded.relation_id,relation_type=excluded.relation_type,"
                       "source_resource_id=excluded.source_resource_id,target_resource_id=excluded.target_resource_id,"
                       "source_kind=excluded.source_kind,source_local_id=excluded.source_local_id",
                       (kind, ident, task["account_id"], edge["key"], relation_id, relation_type,
                        edge["source_id"], edge["target_id"], edge["source_kind"], edge["source_local_id"]))
            db.commit()
        finally:
            db.close()

    def _database_drop_relation(self, ident, account, edge_key):
        db = self._connect()
        try:
            db.execute("DELETE FROM database_registry_relations WHERE resource_kind='database' AND object_id=? AND account_id=? AND edge_key=?",
                       (ident, account, edge_key))
            db.commit()
        finally:
            db.close()

    def _database_drop_resource_relation(self, kind, ident, account, edge_key):
        db = self._connect()
        try:
            db.execute("DELETE FROM database_registry_relations WHERE resource_kind=? AND object_id=? AND account_id=? AND edge_key=?",
                       (kind, ident, account, edge_key))
            db.commit()
        finally:
            db.close()

    def _database_finish_active(self, kind, ident, task):
        db = self._connect()
        try:
            db.execute("DELETE FROM database_registry_outbox WHERE resource_kind=? AND object_id=? AND account_id=? "
                       "AND generation=? AND desired_status='active'",
                       (kind, ident, task["account_id"], task["generation"]))
            db.commit()
        finally:
            db.close()

    def _database_finish_revoke(self, kind, ident, task):
        db = self._connect()
        try:
            current = db.execute("SELECT desired_status,generation FROM database_registry_outbox "
                                 "WHERE resource_kind=? AND object_id=? AND account_id=?",
                                 (kind, ident, task["account_id"])).fetchone()
            if current and current["desired_status"] == "revoked" and current["generation"] == task["generation"]:
                db.execute("DELETE FROM database_registry_refs WHERE resource_kind=? AND object_id=? AND account_id=?",
                           (kind, ident, task["account_id"]))
                db.execute("DELETE FROM database_registry_relations WHERE resource_kind=? AND object_id=? AND account_id=?",
                           (kind, ident, task["account_id"]))
                db.execute("DELETE FROM database_registry_outbox WHERE resource_kind=? AND object_id=? AND account_id=? AND generation=?",
                           (kind, ident, task["account_id"], task["generation"]))
            db.commit()
        finally:
            db.close()

    def sync_database_resource(self, kind, ident, registry, account_context=None):
        if kind not in {"database_service", "database"}:
            raise InventoryValidationError("database_resource_kind_invalid")
        for task in self._database_pending(kind, ident):
            account, desired = task["account_id"], task["desired_status"]
            if not self._database_intent_matches(kind, ident, task, desired):
                continue
            ref = self._database_ref(kind, ident, account)
            relations = self._database_relations(kind, ident, account)
            if desired == "active" and task["resource_status"] == "active":
                if not callable(account_context):
                    raise RegistrySyncError("account_context_unavailable")
                scoped = account_context(account)
                if scoped is None:
                    raise RegistrySyncError("account_context_denied")
                service_id = registry.resolve_service_id("servers-manager.inventory", context=scoped)
                if not isinstance(service_id, str) or not service_id:
                    raise RegistrySyncError("service_association_unavailable")
                metadata = {"name": task["name"], "environment": task["environment"],
                            "administrative_status": task["resource_status"]}
                if kind == "database_service":
                    metadata["engine"] = task["engine"]
                result = registry.register(account, service_id, kind, ident, metadata)
                resource_id, revision = _value(result, "id"), _value(result, "revision")
                if not isinstance(resource_id, str) or type(revision) is not int:
                    raise RegistrySyncError("registry_result_invalid")
                self._database_checkpoint_resource(kind, ident, account, resource_id, revision)
                desired_edges = self._database_edges(kind, task, resource_id,
                                                     registry, account_context)
                wanted = {edge["key"]: edge for edge in desired_edges}
                for current in relations:
                    edge = wanted.get(current["edge_key"])
                    matches = (edge and current["relation_type"] == edge["relation_type"]
                               and current["source_resource_id"] == edge["source_id"]
                               and current["target_resource_id"] == edge["target_id"])
                    if not matches:
                        self._unrelate_or_already_gone(registry, current["relation_id"])
                        self._database_drop_resource_relation(kind, ident, account, current["edge_key"])
                current_by_key = {row["edge_key"]: row for row in self._database_relations(kind, ident, account)}
                for edge in desired_edges:
                    existing = current_by_key.get(edge["key"])
                    if existing is None:
                        linked = _registry_relate(registry, edge["source_id"],
                                                  edge["relation_type"], edge["target_id"])
                        self._database_checkpoint_relation(kind, ident, task, edge, linked)
                if self._database_intent_matches(kind, ident, task, "active"):
                    self._database_finish_active(kind, ident, task)
            else:
                for relation in relations:
                    self._unrelate_or_already_gone(registry, relation["relation_id"])
                    self._database_drop_resource_relation(kind, ident, account, relation["edge_key"])
                if ref:
                    try:
                        registry.invalidate(ref["registry_resource_id"], expected_revision=ref["revision"])
                    except Exception as exc:
                        if not (type(exc).__name__ == "ResourceRegistryConflict"
                                and str(exc) == "resource_revision_conflict"
                                and self._database_intent_matches(kind, ident, task, "revoked")):
                            raise
                self._database_finish_revoke(kind, ident, task)
        if any(row["desired_status"] == "active" for row in self._database_pending(kind, ident)):
            raise RegistrySyncError("registry_sync_pending")

    def retry_pending_database_resources(self, registry, account_context=None, desired_status=None):
        pending = self._database_pending(desired_status=desired_status)
        ids = list(dict.fromkeys((row["resource_kind"], row["object_id"]) for row in pending))
        services = [item for item in ids if item[0] == "database_service"]
        databases = [item for item in ids if item[0] == "database"]
        for kind, ident in services + databases:
            self.sync_database_resource(kind, ident, registry, account_context)

    def retry_pending_database_services(self, registry, account_context=None, desired_status=None):
        for row in self._database_pending("database_service", desired_status=desired_status):
            self.sync_database_resource("database_service", row["object_id"], registry, account_context)

    def retry_pending_databases(self, registry, account_context=None, desired_status=None):
        for row in self._database_pending("database", desired_status=desired_status):
            self.sync_database_resource("database", row["object_id"], registry, account_context)

    def _logical_pending(self, kind, ident=None, desired_status=None):
        config = _LOGICAL[kind]
        extra = (",x.host_kind,x.host_id" if kind == "hosting" else ",x.hosting_id")
        sql = f"SELECT o.*,x.name,x.status AS resource_status,x.environment" + \
              (",x.hosting_type" if kind == "hosting" else ",x.application_type") + \
              f"{extra} FROM {config['outbox']} o JOIN {config['table']} x ON x.id=o.{config['id_column']}"
        clauses, args = [], []
        if ident:
            clauses.append(f"o.{config['id_column']}=?")
            args.append(ident)
        if desired_status in {"active", "revoked"}:
            clauses.append("o.desired_status=?")
            args.append(desired_status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY o.updated_at"
        db = self._connect()
        try:
            return [dict(row) for row in db.execute(sql, args)]
        finally:
            db.close()

    def _logical_ref(self, kind, ident, account):
        config = _LOGICAL[kind]
        db = self._connect()
        try:
            row = db.execute(f"SELECT resource_id,revision FROM {config['refs']} WHERE {config['id_column']}=? AND account_id=?",
                             (ident, account)).fetchone()
            return dict(row) if row else None
        finally:
            db.close()

    def _logical_relation(self, kind, ident, account):
        config = _LOGICAL[kind]
        db = self._connect()
        try:
            row = db.execute(f"SELECT * FROM {config['relations']} WHERE {config['id_column']}=? AND account_id=?",
                             (ident, account)).fetchone()
            return dict(row) if row else None
        finally:
            db.close()

    def _logical_checkpoint_resource(self, kind, ident, account, resource_id, revision):
        config = _LOGICAL[kind]
        db = self._connect()
        try:
            db.execute(f"INSERT INTO {config['refs']} VALUES(?,?,?,?) ON CONFLICT({config['id_column']},account_id) DO UPDATE SET resource_id=excluded.resource_id,revision=excluded.revision",
                       (ident, account, resource_id, revision))
            db.commit()
        finally:
            db.close()

    def _logical_checkpoint(self, kind, task, resource_id, revision, relation, source_id, target_id):
        config = _LOGICAL[kind]
        relation_id, relation_type = _value(relation, "id"), _value(relation, "type")
        if not isinstance(relation_id, str) or not isinstance(relation_type, str):
            raise RegistrySyncError("registry_relation_result_invalid")
        ident, account = task[config["id_column"]], task["account_id"]
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(f"INSERT INTO {config['refs']} VALUES(?,?,?,?) ON CONFLICT({config['id_column']},account_id) DO UPDATE SET resource_id=excluded.resource_id,revision=excluded.revision",
                       (ident, account, resource_id, revision))
            if kind == "hosting":
                db.execute("INSERT INTO hosting_registry_relations VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(hosting_id,account_id) DO UPDATE SET relation_id=excluded.relation_id,relation_type=excluded.relation_type,source_resource_id=excluded.source_resource_id,target_resource_id=excluded.target_resource_id,host_kind=excluded.host_kind,host_id=excluded.host_id",
                           (ident, account, relation_id, relation_type, source_id, target_id, task["host_kind"], task["host_id"]))
            else:
                db.execute("INSERT INTO site_registry_relations VALUES(?,?,?,?,?,?,?) ON CONFLICT(site_id,account_id) DO UPDATE SET relation_id=excluded.relation_id,relation_type=excluded.relation_type,source_resource_id=excluded.source_resource_id,target_resource_id=excluded.target_resource_id,hosting_id=excluded.hosting_id",
                           (ident, account, relation_id, relation_type, source_id, target_id, task["hosting_id"]))
            db.execute(f"DELETE FROM {config['outbox']} WHERE {config['id_column']}=? AND account_id=? AND generation=? AND desired_status='active'",
                       (ident, account, task["generation"]))
            db.commit()
        finally:
            db.close()

    def _drop_logical_relation(self, kind, ident, account):
        config = _LOGICAL[kind]
        db = self._connect()
        try:
            db.execute(f"DELETE FROM {config['relations']} WHERE {config['id_column']}=? AND account_id=?", (ident, account))
            db.commit()
        finally:
            db.close()

    def _finish_logical_revoke(self, kind, task):
        config = _LOGICAL[kind]
        ident, account = task[config["id_column"]], task["account_id"]
        db = self._connect()
        try:
            row = db.execute(f"SELECT desired_status,generation FROM {config['outbox']} WHERE {config['id_column']}=? AND account_id=?",
                             (ident, account)).fetchone()
            if row and row["desired_status"] == "revoked" and row["generation"] == task["generation"]:
                db.execute(f"DELETE FROM {config['refs']} WHERE {config['id_column']}=? AND account_id=?", (ident, account))
                db.execute(f"DELETE FROM {config['relations']} WHERE {config['id_column']}=? AND account_id=?", (ident, account))
                db.execute(f"DELETE FROM {config['outbox']} WHERE {config['id_column']}=? AND account_id=? AND generation=?",
                           (ident, account, task["generation"]))
            db.commit()
        finally:
            db.close()

    def _logical_intent_matches(self, kind, task, desired_status):
        config = _LOGICAL[kind]
        db = self._connect()
        try:
            row = db.execute(f"SELECT desired_status,generation FROM {config['outbox']} WHERE {config['id_column']}=? AND account_id=?",
                             (task[config["id_column"]], task["account_id"])).fetchone()
            return bool(row and row["desired_status"] == desired_status and row["generation"] == task["generation"])
        finally:
            db.close()

    def sync_logical(self, kind, ident, registry, account_context=None):
        config = _LOGICAL[kind]
        for task in self._logical_pending(kind, ident):
            desired, account = task["desired_status"], task["account_id"]
            if not self._logical_intent_matches(kind, task, desired):
                continue
            ref = self._logical_ref(kind, ident, account)
            relation = self._logical_relation(kind, ident, account)
            if desired == "active" and task["resource_status"] == "active":
                if not callable(account_context):
                    raise RegistrySyncError("account_context_unavailable")
                scoped = account_context(account)
                if scoped is None:
                    raise RegistrySyncError("account_context_denied")
                service = registry.resolve_service_id("servers-manager.inventory", context=scoped)
                if not isinstance(service, str) or not service:
                    raise RegistrySyncError("service_association_unavailable")
                metadata = {"name": task["name"], "environment": task["environment"], "status": task["resource_status"]}
                if kind == "hosting":
                    metadata["hosting_type"] = task["hosting_type"]
                elif task["application_type"]:
                    metadata["application_type"] = task["application_type"]
                result = registry.register(account, service, config["resource_type"], ident, metadata)
                resource_id, revision = _value(result, "id"), _value(result, "revision")
                if not isinstance(resource_id, str) or type(revision) is not int:
                    raise RegistrySyncError("registry_result_invalid")
                self._logical_checkpoint_resource(kind, ident, account, resource_id, revision)
                if kind == "hosting":
                    parent = self._refresh_host_ref(task["host_kind"], task["host_id"],
                                                    account, registry, account_context)
                    relation_type = _HOSTING_RELATIONS[task["host_kind"]]
                    source_id, target_id = (parent or {}).get("resource_id"), resource_id
                    same_target = (relation and relation["relation_type"] == relation_type
                                   and relation["source_resource_id"] == source_id
                                   and relation["target_resource_id"] == target_id)
                else:
                    parent = self._logical_ref("hosting", task["hosting_id"], account)
                    relation_type = "servers-manager.hosting.contains_site"
                    source_id, target_id = (parent or {}).get("resource_id"), resource_id
                    same_target = (relation and relation["relation_type"] == relation_type
                                   and relation["source_resource_id"] == source_id
                                   and relation["target_resource_id"] == target_id)
                if not isinstance(source_id, str):
                    raise RegistrySyncError("parent_registry_reference_unavailable")
                if relation and not same_target:
                    try:
                        registry.unrelate(relation["relation_id"])
                    except Exception as exc:
                        if not (type(exc).__name__ == "ResourceRegistryDenied" and str(exc) == "relation_not_owned"):
                            raise
                    self._drop_logical_relation(kind, ident, account)
                linked = _registry_relate(registry, source_id, relation_type, target_id)
                self._logical_checkpoint(kind, task, resource_id, revision, linked, source_id, target_id)
            else:
                if kind == "site":
                    # Remove site→directory edges before invalidating the site;
                    # Registry v1 does not cascade relation revocation.
                    self._drop_site_directory_relations(ident, account, registry)
                    self._drop_site_database_relations(ident, account, registry)
                if relation:
                    try:
                        registry.unrelate(relation["relation_id"])
                    except Exception as exc:
                        if not (type(exc).__name__ == "ResourceRegistryDenied" and str(exc) == "relation_not_owned"):
                            raise
                    self._drop_logical_relation(kind, ident, account)
                if ref:
                    try:
                        registry.invalidate(ref["resource_id"], expected_revision=ref["revision"])
                    except Exception as exc:
                        if not (type(exc).__name__ == "ResourceRegistryConflict" and str(exc) == "resource_revision_conflict"
                                and self._logical_intent_matches(kind, task, "revoked")):
                            raise
                self._finish_logical_revoke(kind, task)
        if any(row["desired_status"] == "active" for row in self._logical_pending(kind, ident)):
            raise RegistrySyncError("registry_sync_pending")

    def retry_pending_logical(self, kind, registry, account_context=None, desired_status=None):
        for item in self._logical_pending(kind, desired_status=desired_status):
            ident = item[_LOGICAL[kind]["id_column"]]
            self.sync_logical(kind, ident, registry, account_context)

    def retry_pending_hostings(self, registry, account_context=None, desired_status=None):
        self.retry_pending_logical("hosting", registry, account_context, desired_status)

    def retry_pending_sites(self, registry, account_context=None, desired_status=None):
        self.retry_pending_logical("site", registry, account_context, desired_status)
