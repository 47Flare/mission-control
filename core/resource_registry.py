"""Tenant-scoped registry for resources shared across trusted Core plugins.

The registry stores references and declared metadata, not plugin-owned data or
credentials. Plugins receive a provider-bound view from PluginManager; they
never receive a SQLite connection or the unscoped store.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from collections.abc import Mapping
import stat
import threading
from types import MappingProxyType
from uuid import uuid4

from .contracts import AuthorizationRequest, ClientContext


_EDGE_ID = re.compile(r"^[a-z][a-z0-9._-]{0,95}$")

# Provenance is the exact host-approved command action that created an edge.
# Resource ownership/provider remains derived from ``core_resources``.
_RESOURCE_ACCOUNT_EDGE_ACTIONS = {
    "servers-manager.hosting.associate_account": (
        "servers-manager", "hosting", "servers-manager.inventory",
        "servers-manager.inventory-account-association.v1", "1.0.0"),
    "servers-manager.site.associate_account": (
        "servers-manager", "site", "servers-manager.inventory",
        "servers-manager.inventory-account-association.v1", "1.0.0"),
    "servers-manager.database.associate_account": (
        "servers-manager", "database", "servers-manager.inventory",
        "servers-manager.inventory-account-association.v1", "1.0.0"),
    "sql-manager.database.associate": (
        "sql-manager", "database", "sql-manager.sql",
        "sql-manager.database-account-association.v1", "1.0.0"),
    "domain-watcher.domain.associate_account": (
        "domain-watcher", "domain", "domain-watcher.domains",
        "domain-watcher.domain-account-association.v1", "1.0.0"),
}


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _text(value, field, maximum=160):
    if (not isinstance(value, str) or not value.strip() or len(value) > maximum
            or any(ord(char) < 32 for char in value)):
        raise ValueError(f"{field}_invalid")
    return value.strip()


def _metadata(value, schema):
    if not isinstance(value, Mapping) or set(value) - set(schema):
        raise ValueError("resource_metadata_invalid")
    clean = {}
    for key, field_type in schema.items():
        if key not in value:
            continue
        item = value[key]
        if field_type == "string":
            if (not isinstance(item, str) or len(item) > 512
                    or any(ord(char) < 32 for char in item)):
                raise ValueError("resource_metadata_invalid")
        elif field_type == "integer":
            if type(item) is not int or not -(2**63) < item < 2**63:
                raise ValueError("resource_metadata_invalid")
        elif field_type == "boolean":
            if type(item) is not bool:
                raise ValueError("resource_metadata_invalid")
        else:
            raise ValueError("resource_metadata_schema_invalid")
        clean[key] = item
    encoded = json.dumps(clean, ensure_ascii=True, sort_keys=True,
                         separators=(",", ":"))
    if len(encoded.encode("utf-8")) > 8192:
        raise ValueError("resource_metadata_too_large")
    return encoded


def _admin_display_label(resource_type, metadata, resource_id):
    for key in ("name", "label", "display_name", "fqdn", "domain"):
        value = metadata.get(key)
        if not isinstance(value, str):
            continue
        value = value.strip()
        if (value and len(value) <= 160 and "://" not in value
                and "/" not in value and "\\" not in value
                and re.search(r"(?i)(password|passwd|secret|token|credential|private.?key)", value) is None):
            return value
    return f"{resource_type} · {resource_id[-8:]}"


@dataclass(frozen=True)
class Resource:
    id: str
    type: str
    account_id: str
    provider_id: str
    service_id: str
    status: str
    metadata: object
    revision: int
    last_validated_at: str
    external_ref: str | None = None
    account_edge_id: str | None = None
    account_edge_revision: int | None = None


@dataclass(frozen=True)
class ResourceAccountEdge:
    id: str
    resource_id: str
    account_id: str
    provider_id: str
    service_id: str
    relation_type: str
    status: str
    revision: int
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class ResourceAccountEdgeTarget:
    slot: str
    kind: str
    resource_type: str
    resource_id: str
    account_id: str
    service_id: str
    resource_revision: int | None
    service_revision: str
    account_revision: str | None
    edge_id: str | None
    edge_revision: int


@dataclass(frozen=True)
class ResourceAccountEdgeHandoff:
    command_id: str
    binding_digest: str
    command_plugin_id: str
    action_id: str
    action_version: str
    policy_revision: str
    confirmation_resource_revision: str
    payload_digest: str
    idempotency_key_ref: str
    scope_digest: str
    operation: str
    resource_revision: int
    authorization_ref: str
    actor_ref: str
    client_ref: str
    family_ref: str
    correlation_id: str
    source_account_ref: str
    destination_account_ref: str
    resource_ref: str
    relation_type: str
    source: ResourceAccountEdgeTarget
    destination: ResourceAccountEdgeTarget


@dataclass(frozen=True)
class ResourceAccountEdgeReceipt:
    command_id: str
    binding_digest: str
    status: str
    resource_id: str | None = None
    edge_id: str | None = None
    edge_revision: int | None = None
    replayed: bool = False
    reason_code: str | None = None
    action_id: str | None = None
    action_version: str | None = None
    policy_revision: str | None = None


class ResourceAccountEdgeCommand:
    """Short-lived Core capability for one already-authorized edge command.

    The plugin receives this object only from the action broker. It has no
    arguments, cannot select targets, and becomes unusable when the handler
    lease closes. Repeated calls during the same lease return the cached
    receipt instead of performing another Registry write.
    """

    __slots__ = ("_apply", "_active", "_used", "_result", "_lock")

    def __init__(self, apply):
        if not callable(apply):
            raise TypeError("resource_account_edge_command_invalid")
        self._apply = apply
        self._active = True
        self._used = False
        self._result = None
        self._lock = threading.Lock()

    def apply(self):
        with self._lock:
            if not self._active:
                raise ResourceRegistryDenied("resource_account_edge_lease_expired")
            if self._used:
                return self._result
            self._used = True
            try:
                self._result = self._apply()
                return self._result
            except Exception:
                # Never call the mutating port twice within one handler lease.
                raise

    def close(self):
        with self._lock:
            self._active = False


@dataclass(frozen=True)
class ResourceRelation:
    id: str
    type: str
    source_id: str
    target_id: str
    account_id: str
    provider_id: str
    revision: int


class ResourceRegistryError(RuntimeError):
    """Base class for fail-closed registry errors."""

    def __init__(self, safe_code):
        code = str(safe_code)
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code):
            code = "resource_registry_operation_failed"
        self.safe_code = code
        super().__init__(code)


class ResourceRegistryDenied(ResourceRegistryError):
    """The plugin, account, service, resource, or user is outside scope."""


class ResourceRegistryConflict(ResourceRegistryError):
    """A concurrent update changed the expected resource revision."""


class SQLiteResourceRegistry:
    """Private Core-owned resource index with provider and tenant boundaries."""

    def __init__(self, path, *, service_is_active, services_for_account,
                 core_servers_for_account=None, authorization_coordinator=None,
                 account_is_active=None, account_revision=None, service_revision=None,
                 account_edge_authorizer=None,
                 account_edge_relation_is_allowed=None):
        if path is None or str(path).strip() in ("", ":memory:"):
            raise ValueError("an explicit private resource registry path is required")
        self.path = Path(path)
        if not callable(service_is_active) or not callable(services_for_account):
            raise ValueError("Core service association adapters are required")
        self._service_is_active = service_is_active
        self._services_for_account = services_for_account
        self._core_servers_for_account = core_servers_for_account
        self.authorization_coordinator = authorization_coordinator
        self._account_is_active = account_is_active
        self._account_revision = account_revision
        self._service_revision = service_revision
        # These remain unset unless a reviewed Core host policy supplies them.
        self._account_edge_authorizer = account_edge_authorizer
        self._account_edge_relation_is_allowed = account_edge_relation_is_allowed

    def _connect(self):
        if self.path.is_symlink():
            raise ResourceRegistryError("resource_registry_path_invalid")
        if self.path.exists() and os.name != "nt":
            metadata = self.path.stat()
            if (stat.S_IMODE(metadata.st_mode) & 0o077
                    or hasattr(os, "geteuid") and metadata.st_uid != os.geteuid()):
                raise ResourceRegistryError("resource_registry_permissions_invalid")
        old_umask = os.umask(0o077)
        try:
            if self.authorization_coordinator is not None:
                from .authorization_coordinator import coordinated_sqlite_connect
                db = coordinated_sqlite_connect(
                    self.path, coordinator=self.authorization_coordinator,
                    timeout=10, isolation_level=None)
            else:
                db = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
        finally:
            os.umask(old_umask)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def initialize_schema(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        db = self._connect()
        try:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS resource_registry_schema (
                    version INTEGER NOT NULL CHECK(version=1)
                );
                INSERT INTO resource_registry_schema(version)
                    SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM resource_registry_schema);
                CREATE TABLE IF NOT EXISTS resource_registry_providers (
                    plugin_id TEXT PRIMARY KEY,
                    active INTEGER NOT NULL CHECK(active IN (0,1)),
                    epoch INTEGER NOT NULL CHECK(epoch > 0),
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS core_resources (
                    id TEXT PRIMARY KEY,
                    resource_type TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    provider_epoch INTEGER NOT NULL,
                    external_ref TEXT NOT NULL,
                    incarnation INTEGER NOT NULL CHECK(incarnation > 0),
                    status TEXT NOT NULL CHECK(status IN
                        ('active','stale','revoked','unavailable')),
                    metadata_json TEXT NOT NULL,
                    revision INTEGER NOT NULL CHECK(revision > 0),
                    last_validated_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(account_id,provider_id,resource_type,provider_epoch,external_ref,incarnation)
                );
                CREATE INDEX IF NOT EXISTS core_resources_discovery
                    ON core_resources(account_id,resource_type,status);
                CREATE INDEX IF NOT EXISTS core_resources_provider
                    ON core_resources(provider_id,provider_epoch,status);
                CREATE TABLE IF NOT EXISTS core_resource_relations (
                    id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    source_id TEXT NOT NULL REFERENCES core_resources(id),
                    target_id TEXT NOT NULL REFERENCES core_resources(id),
                    relation_type TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    provider_epoch INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','revoked','unavailable')),
                    revision INTEGER NOT NULL CHECK(revision > 0),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(source_id,relation_type,target_id,provider_epoch),
                    CHECK(source_id <> target_id)
                );
                CREATE INDEX IF NOT EXISTS core_resource_relations_lookup
                    ON core_resource_relations(account_id,source_id,relation_type,status);
                CREATE TABLE IF NOT EXISTS resource_account_edge_schema (
                    version INTEGER NOT NULL CHECK(version IN (1,2))
                );
                INSERT INTO resource_account_edge_schema(version)
                    SELECT 2 WHERE NOT EXISTS (SELECT 1 FROM resource_account_edge_schema);
                CREATE TABLE IF NOT EXISTS core_resource_account_edges (
                    id TEXT PRIMARY KEY,
                    resource_id TEXT NOT NULL REFERENCES core_resources(id),
                    account_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    relation_type TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','revoked','unavailable')),
                    revision INTEGER NOT NULL CHECK(revision > 0),
                    provenance TEXT NOT NULL CHECK(provenance IN
                        ('resource_owner','servers-manager.hosting.associate_account',
                         'servers-manager.site.associate_account',
                         'servers-manager.database.associate_account',
                         'sql-manager.database.associate',
                         'domain-watcher.domain.associate_account')),
                    command_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(resource_id,account_id)
                );
                CREATE INDEX IF NOT EXISTS core_resource_account_edges_lookup
                    ON core_resource_account_edges(account_id,status,resource_id);
                CREATE INDEX IF NOT EXISTS core_resource_account_edges_resource
                    ON core_resource_account_edges(resource_id,status);
                CREATE TABLE IF NOT EXISTS core_resource_account_edge_commands (
                    command_id TEXT PRIMARY KEY,
                    payload_digest TEXT NOT NULL,
                    binding_digest TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    action_version TEXT NOT NULL,
                    policy_revision TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status='completed'),
                    resource_id TEXT NOT NULL,
                    edge_id TEXT NOT NULL,
                    edge_revision INTEGER NOT NULL CHECK(edge_revision > 0),
                    reason_code TEXT NOT NULL CHECK(reason_code IN ('attached','already_associated')),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS core_resource_account_edge_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred_at TEXT NOT NULL,
                    authorization_ref TEXT NOT NULL,
                    actor_ref TEXT NOT NULL,
                    client_ref TEXT NOT NULL,
                    family_ref TEXT NOT NULL,
                    source_account_ref TEXT NOT NULL,
                    destination_account_ref TEXT NOT NULL,
                    resource_ref TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    result TEXT NOT NULL CHECK(result IN ('attached','already_associated')),
                    reason_code TEXT NOT NULL CHECK(reason_code IN
                        ('resource_account_edge_attached','resource_account_edge_exists')),
                    UNIQUE(authorization_ref,result)
                );
                CREATE TABLE IF NOT EXISTS core_resource_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred_at TEXT NOT NULL,
                    actor_plugin TEXT NOT NULL,
                    account_id TEXT,
                    event TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    permission TEXT NOT NULL DEFAULT '',
                    result_count INTEGER NOT NULL DEFAULT 0 CHECK(result_count >= 0)
                );
            """)
            version = db.execute(
                "SELECT version FROM resource_registry_schema LIMIT 1").fetchone()
            if version is None or version[0] != 1:
                raise ResourceRegistryError("resource_registry_schema_unsupported")
            edge_version = db.execute(
                "SELECT version FROM resource_account_edge_schema LIMIT 1").fetchone()
            if edge_version is None or edge_version[0] not in {1, 2}:
                raise ResourceRegistryError("resource_account_edge_schema_unsupported")
            db.execute("BEGIN IMMEDIATE")
            edge_command_columns = {row[1] for row in db.execute(
                "PRAGMA table_info(core_resource_account_edge_commands)")}
            required_receipt_columns = {
                "binding_digest", "action_id", "action_version", "policy_revision"}
            if required_receipt_columns - edge_command_columns:
                legacy_commands = db.execute(
                    "SELECT COUNT(*) FROM core_resource_account_edge_commands").fetchone()[0]
                if legacy_commands:
                    raise ResourceRegistryError(
                        "legacy_resource_account_edge_receipts_require_reconciliation")
                migrations = {
                    "binding_digest": "TEXT NOT NULL DEFAULT ''",
                    "action_id": "TEXT NOT NULL DEFAULT ''",
                    "action_version": "TEXT NOT NULL DEFAULT ''",
                    "policy_revision": "TEXT NOT NULL DEFAULT ''",
                }
                for column in sorted(required_receipt_columns - edge_command_columns):
                    db.execute("ALTER TABLE core_resource_account_edge_commands ADD COLUMN "
                               f"{column} {migrations[column]}")
            if edge_version[0] == 1:
                # The unpublished v1 candidate stored a generic provenance string.
                # Reconstruct the exact action only from its durable command receipt;
                # ambiguous rows abort migration instead of being misattributed.
                old_edges = db.execute("SELECT sql FROM sqlite_master WHERE type='table' "
                    "AND name='core_resource_account_edges'").fetchone()
                if old_edges and "servers_manager.resource_account_edge.v1" in (old_edges[0] or ""):
                    legacy_rows = db.execute("""SELECT e.*,e.provider_id AS edge_provider,
                            c.action_id,
                            c.action_version,c.policy_revision,c.binding_digest,
                            c.payload_digest,c.status AS receipt_status,
                            c.resource_id AS receipt_resource_id,c.edge_id AS receipt_edge_id,
                            c.edge_revision AS receipt_edge_revision,
                            c.reason_code AS receipt_reason_code,
                            r.provider_id AS canonical_provider,r.resource_type AS canonical_type
                        FROM core_resource_account_edges e
                        LEFT JOIN core_resource_account_edge_commands c
                          ON c.command_id=e.command_id
                        LEFT JOIN core_resources r ON r.id=e.resource_id
                        WHERE e.provenance='servers_manager.resource_account_edge.v1'""").fetchall()
                    invalid = any(
                        (expected := _RESOURCE_ACCOUNT_EDGE_ACTIONS.get(row["action_id"])) is None
                        or row["canonical_provider"] != expected[0]
                        or row["edge_provider"] != row["canonical_provider"]
                        or row["canonical_type"] != expected[1]
                        or row["relation_type"] != expected[3]
                        or row["receipt_status"] != "completed"
                        or row["receipt_resource_id"] != row["resource_id"]
                        or row["receipt_edge_id"] != row["id"]
                        or row["receipt_edge_revision"] != row["revision"]
                        or row["action_version"] != expected[4]
                        or not _EDGE_ID.fullmatch(row["policy_revision"] or "")
                        or not re.fullmatch(r"[a-f0-9]{64}", row["binding_digest"] or "")
                        or not re.fullmatch(r"[a-f0-9]{64}", row["payload_digest"] or "")
                        or row["receipt_reason_code"] not in {"attached", "already_associated"}
                        for row in legacy_rows)
                    if invalid:
                        db.rollback()
                        raise ResourceRegistryError(
                            "legacy_resource_account_edges_require_reconciliation")
                    db.execute("DROP INDEX IF EXISTS core_resource_account_edges_lookup")
                    db.execute("DROP INDEX IF EXISTS core_resource_account_edges_resource")
                    db.execute("ALTER TABLE core_resource_account_edges RENAME TO "
                               "core_resource_account_edges_v1")
                    db.execute("""CREATE TABLE core_resource_account_edges (
                        id TEXT PRIMARY KEY,
                        resource_id TEXT NOT NULL REFERENCES core_resources(id),
                        account_id TEXT NOT NULL,
                        provider_id TEXT NOT NULL,
                        service_id TEXT NOT NULL,
                        relation_type TEXT NOT NULL,
                        status TEXT NOT NULL CHECK(status IN ('active','revoked','unavailable')),
                        revision INTEGER NOT NULL CHECK(revision > 0),
                        provenance TEXT NOT NULL CHECK(provenance IN
                            ('resource_owner','servers-manager.hosting.associate_account',
                             'servers-manager.site.associate_account',
                             'servers-manager.database.associate_account',
                             'sql-manager.database.associate',
                             'domain-watcher.domain.associate_account')),
                        command_id TEXT,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        UNIQUE(resource_id,account_id))""")
                    db.execute("""INSERT INTO core_resource_account_edges
                        (id,resource_id,account_id,provider_id,service_id,relation_type,status,
                         revision,provenance,command_id,created_at,updated_at)
                        SELECT e.id,e.resource_id,e.account_id,e.provider_id,e.service_id,
                               e.relation_type,e.status,e.revision,
                               CASE WHEN e.provenance='resource_owner' THEN 'resource_owner'
                                    ELSE c.action_id END,
                               e.command_id,e.created_at,e.updated_at
                        FROM core_resource_account_edges_v1 e
                        LEFT JOIN core_resource_account_edge_commands c
                          ON c.command_id=e.command_id""")
                    db.execute("DROP TABLE core_resource_account_edges_v1")
                    db.execute("CREATE INDEX core_resource_account_edges_lookup "
                        "ON core_resource_account_edges(account_id,status,resource_id)")
                    db.execute("CREATE INDEX core_resource_account_edges_resource "
                        "ON core_resource_account_edges(resource_id,status)")
                    db.execute("ALTER TABLE resource_account_edge_schema RENAME TO "
                               "resource_account_edge_schema_v1")
                    db.execute("CREATE TABLE resource_account_edge_schema "
                               "(version INTEGER NOT NULL CHECK(version=2))")
                    db.execute("INSERT INTO resource_account_edge_schema VALUES(2)")
                    db.execute("DROP TABLE resource_account_edge_schema_v1")
            now = _now()
            db.execute("""INSERT OR IGNORE INTO core_resource_account_edges
                (id,resource_id,account_id,provider_id,service_id,relation_type,status,
                 revision,provenance,command_id,created_at,updated_at)
                SELECT 'edge_' || lower(hex(randomblob(16))),id,account_id,provider_id,
                       service_id,'core.resource_owner',
                       CASE WHEN status='active' THEN 'active' ELSE 'unavailable' END,
                       1,'resource_owner',NULL,created_at,updated_at
                FROM core_resources""")
            db.execute("INSERT OR IGNORE INTO resource_registry_providers VALUES('core',1,1,?)",
                       (_now(),))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        if os.name != "nt":
            self.path.chmod(0o600)

    def synchronize_lifecycle(self, catalog_states):
        """Reconcile activation epochs; reactivation never revives old records."""
        if not isinstance(catalog_states, dict) or any(
                not isinstance(name, str) or type(active) is not bool
                for name, active in catalog_states.items()):
            raise ValueError("plugin_catalog_states_invalid")
        catalog_states = dict(catalog_states)
        catalog_states["core"] = True
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            known = {row[0] for row in db.execute(
                "SELECT plugin_id FROM resource_registry_providers")}
            for plugin_id in known | set(catalog_states):
                requested = catalog_states.get(plugin_id, False)
                row = db.execute("SELECT active,epoch FROM resource_registry_providers "
                                 "WHERE plugin_id=?", (plugin_id,)).fetchone()
                if row is None:
                    db.execute("INSERT INTO resource_registry_providers VALUES(?,?,?,?)",
                               (plugin_id, int(requested), 1, now))
                    continue
                was_active, epoch = bool(row["active"]), row["epoch"]
                if was_active != requested:
                    db.execute("INSERT INTO core_resource_audit(occurred_at,actor_plugin,account_id,event,entity_id) "
                               "VALUES(?,?,NULL,?,?)",
                               (now, "core", "provider." + ("activated" if requested else "deactivated"),
                                plugin_id))
                if was_active and not requested:
                    db.execute("UPDATE core_resources SET status='unavailable',revision=revision+1,updated_at=? "
                               "WHERE provider_id=? AND provider_epoch=? AND status IN ('active','stale')",
                               (now, plugin_id, epoch))
                    db.execute("UPDATE core_resource_relations SET status='unavailable',revision=revision+1,updated_at=? "
                               "WHERE provider_id=? AND provider_epoch=? AND status='active'",
                               (now, plugin_id, epoch))
                    db.execute("""UPDATE core_resource_account_edges SET status='unavailable',
                        revision=revision+1,updated_at=? WHERE provider_id=? AND status='active'
                        AND resource_id IN (SELECT id FROM core_resources
                          WHERE provider_id=? AND provider_epoch=?)""",
                        (now, plugin_id, plugin_id, epoch))
                if not was_active and requested:
                    epoch += 1
                db.execute("UPDATE resource_registry_providers SET active=?,epoch=?,updated_at=? WHERE plugin_id=?",
                           (int(requested), epoch, now, plugin_id))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def for_plugin(self, plugin_id, manifest, *, readable_types=(), identity,
                   readable_relations=(), client_context, authorization,
                   active_plugin, account_context_resolver=None):
        if (not isinstance(plugin_id, str) or manifest.name != plugin_id
                or not isinstance(readable_types, tuple)
                or any(not isinstance(item, str) for item in readable_types)
                or not isinstance(readable_relations, tuple)
                or any(not isinstance(item, str) for item in readable_relations)
                or not callable(active_plugin)):
            raise ValueError("resource registry plugin scope is invalid")
        types = {item["id"]: item for item in manifest.resource_types}
        relations = {item["id"]: item for item in manifest.resource_relations}
        if len(set(readable_types)) != len(readable_types):
            raise ValueError("resource registry read scope is invalid")
        return PluginResourceRegistryView(
            self, plugin_id, types, relations, frozenset(readable_types),
            frozenset(readable_relations),
            frozenset(manifest.permissions), identity, client_context, authorization,
            active_plugin, account_context_resolver, manifest.services)

    def _epoch(self, plugin_id, active_plugin):
        if active_plugin(plugin_id) is not True:
            raise ResourceRegistryDenied("plugin_unavailable")
        db = self._connect()
        try:
            row = db.execute("SELECT active,epoch FROM resource_registry_providers WHERE plugin_id=?",
                             (plugin_id,)).fetchone()
        finally:
            db.close()
        if row is None or not row["active"]:
            raise ResourceRegistryDenied("plugin_unavailable")
        return row["epoch"]

    @staticmethod
    def _resource(row, *, include_external_ref=False, access_account_id=None):
        keys = set(row.keys())
        service_id = (row["access_service_id"] if "access_service_id" in keys
                      else row["service_id"])
        return Resource(
            id=row["id"], type=row["resource_type"],
            account_id=access_account_id or row["account_id"],
            provider_id=row["provider_id"], service_id=service_id,
            status=row["status"],
            metadata=MappingProxyType(json.loads(row["metadata_json"])),
            revision=row["revision"], last_validated_at=row["last_validated_at"],
            external_ref=row["external_ref"] if include_external_ref else None,
            account_edge_id=row["account_edge_id"] if "account_edge_id" in keys else None,
            account_edge_revision=(row["account_edge_revision"]
                                   if "account_edge_revision" in keys else None))

    @staticmethod
    def _ensure_owner_edge(db, resource_row, now):
        row = db.execute("""SELECT * FROM core_resource_account_edges
            WHERE resource_id=? AND account_id=?""",
            (resource_row["id"], resource_row["account_id"])).fetchone()
        if row is None:
            edge_id = "edge_" + uuid4().hex
            status = "active" if resource_row["status"] == "active" else "unavailable"
            db.execute("""INSERT INTO core_resource_account_edges
                (id,resource_id,account_id,provider_id,service_id,relation_type,status,
                 revision,provenance,command_id,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,1,'resource_owner',NULL,?,?)""",
                (edge_id, resource_row["id"], resource_row["account_id"],
                 resource_row["provider_id"], resource_row["service_id"],
                 "core.resource_owner", status, now, now))
            return edge_id
        status = "active" if resource_row["status"] == "active" else "unavailable"
        changed = row["service_id"] != resource_row["service_id"] or row["status"] != status
        if changed:
            db.execute("""UPDATE core_resource_account_edges SET service_id=?,status=?,
                revision=revision+1,updated_at=? WHERE id=?""",
                (resource_row["service_id"], status, now, row["id"]))
        return row["id"]

    @staticmethod
    def _edge_handoff_digest(handoff):
        canonical = {
            "binding_digest": handoff.binding_digest,
            "command_plugin_id": handoff.command_plugin_id,
            "action_id": handoff.action_id,
            "action_version": handoff.action_version,
            "policy_revision": handoff.policy_revision,
            "confirmation_resource_revision": handoff.confirmation_resource_revision,
            "payload_digest": handoff.payload_digest,
            "idempotency_key_ref": handoff.idempotency_key_ref,
            "scope_digest": handoff.scope_digest,
            "operation": handoff.operation,
            "resource_revision": handoff.resource_revision,
            "authorization_ref": handoff.authorization_ref,
            "actor_ref": handoff.actor_ref,
            "client_ref": handoff.client_ref,
            "family_ref": handoff.family_ref,
            "correlation_id": handoff.correlation_id,
            "source_account_ref": handoff.source_account_ref,
            "destination_account_ref": handoff.destination_account_ref,
            "resource_ref": handoff.resource_ref,
            "relation_type": handoff.relation_type,
            "source": handoff.source.__dict__,
            "destination": handoff.destination.__dict__,
        }
        return hashlib.sha256(json.dumps(
            canonical, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True).encode("utf-8")).hexdigest()

    @staticmethod
    def _assistant_action_claim_binding_digest(handoff):
        source, destination = handoff.source, handoff.destination
        target_binding = [
            {"slot": "source", "kind": "resource",
             "resource_type": source.resource_type, "resource_id": source.resource_id,
             "account_id": source.account_id, "service_id": source.service_id,
             "revision": str(source.resource_revision)},
            {"slot": "destination", "kind": "account",
             "resource_type": "account", "resource_id": destination.account_id,
             "account_id": destination.account_id, "service_id": destination.service_id,
             "revision": destination.account_revision},
        ]
        target_digest = hashlib.sha256(json.dumps(
            target_binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        binding = {
            "actor_ref": handoff.actor_ref,
            "client_ref": handoff.client_ref,
            "family_ref": handoff.family_ref,
            "account_ref": handoff.source_account_ref,
            "action_id": handoff.action_id,
            "action_version": handoff.action_version,
            "policy_target_digest": target_digest,
            "policy_revision": handoff.policy_revision,
            "operation": handoff.operation,
            "payload_digest": handoff.payload_digest,
            "idempotency_key_ref": handoff.idempotency_key_ref,
            "resource_revision": handoff.confirmation_resource_revision,
            "scope_digest": handoff.scope_digest,
        }
        from .authorization_coordinator import CoreAuthorizationCoordinator
        return CoreAuthorizationCoordinator.binding_digest(binding)

    @staticmethod
    def _validate_edge_handoff_shape(handoff):
        if not isinstance(handoff, ResourceAccountEdgeHandoff):
            return False
        source, destination = handoff.source, handoff.destination
        valid_id = lambda value: isinstance(value, str) and re.fullmatch(
            r"[a-z][a-z0-9._-]{0,95}", value) is not None
        return bool(
            isinstance(source, ResourceAccountEdgeTarget)
            and isinstance(destination, ResourceAccountEdgeTarget)
            and re.fullmatch(r"[A-Za-z0-9_-]{32,128}", handoff.command_id or "")
            and re.fullmatch(r"[a-f0-9]{64}", handoff.binding_digest or "")
            and valid_id(handoff.command_plugin_id)
            and handoff.action_id.startswith(handoff.command_plugin_id + ".")
            and handoff.action_id in _RESOURCE_ACCOUNT_EDGE_ACTIONS
            and _RESOURCE_ACCOUNT_EDGE_ACTIONS[handoff.action_id][0]
                == handoff.command_plugin_id
            and _RESOURCE_ACCOUNT_EDGE_ACTIONS[handoff.action_id][1]
                == source.resource_type
            and _RESOURCE_ACCOUNT_EDGE_ACTIONS[handoff.action_id][3]
                == handoff.relation_type
            and _RESOURCE_ACCOUNT_EDGE_ACTIONS[handoff.action_id][4]
                == handoff.action_version
            and re.fullmatch(r"\d{1,6}\.\d{1,6}\.\d{1,6}", handoff.action_version or "")
            and valid_id(handoff.policy_revision)
            and re.fullmatch(r"[a-f0-9]{64}", handoff.confirmation_resource_revision or "")
            and re.fullmatch(r"[a-f0-9]{64}", handoff.payload_digest or "")
            and re.fullmatch(r"[a-f0-9]{64}", handoff.idempotency_key_ref or "")
            and re.fullmatch(r"[a-f0-9]{64}", handoff.scope_digest or "")
            and isinstance(handoff.operation, str) and 1 <= len(handoff.operation) <= 64
            and type(handoff.resource_revision) is int and handoff.resource_revision > 0
            and re.fullmatch(r"[A-Za-z0-9_-]{40,128}", handoff.authorization_ref or "")
            and all(re.fullmatch(r"[a-f0-9]{64}", value or "") for value in (
                handoff.actor_ref, handoff.client_ref, handoff.family_ref,
                handoff.source_account_ref, handoff.destination_account_ref,
                handoff.resource_ref))
            and re.fullmatch(r"[a-f0-9]{32}", handoff.correlation_id or "")
            and valid_id(handoff.relation_type)
            and source.slot == "source" and source.kind == "resource"
            and valid_id(source.resource_type)
            and isinstance(source.resource_id, str) and 1 <= len(source.resource_id) <= 64
            and isinstance(source.account_id, str) and 1 <= len(source.account_id) <= 64
            and isinstance(source.service_id, str) and 1 <= len(source.service_id) <= 64
            and type(source.resource_revision) is int and source.resource_revision > 0
            and isinstance(source.service_revision, str) and 1 <= len(source.service_revision) <= 128
            and source.account_revision is None
            and isinstance(source.edge_id, str)
            and re.fullmatch(r"edge_[a-f0-9]{32}", source.edge_id)
            and type(source.edge_revision) is int and source.edge_revision > 0
            and destination.slot == "destination" and destination.kind == "account"
            and destination.resource_type == "account"
            and destination.resource_id == destination.account_id
            and isinstance(destination.account_id, str) and 1 <= len(destination.account_id) <= 64
            and isinstance(destination.service_id, str) and 1 <= len(destination.service_id) <= 64
            and destination.resource_revision is None
            and isinstance(destination.service_revision, str)
            and 1 <= len(destination.service_revision) <= 128
            and isinstance(destination.account_revision, str)
            and 1 <= len(destination.account_revision) <= 128
            and (destination.edge_id is None or re.fullmatch(
                r"edge_[a-f0-9]{32}", destination.edge_id))
            and type(destination.edge_revision) is int and destination.edge_revision >= 0
            and ((destination.edge_id is None) == (destination.edge_revision == 0))
            and source.account_id != destination.account_id)

    def apply_resource_account_edge_handoff(self, handoff, *,
                                            _host_authorizer=None,
                                            _host_relation_is_allowed=None):
        """Apply one host-authorized additive edge; callbacks default to deny."""
        authorizer = (_host_authorizer if callable(_host_authorizer)
                      else self._account_edge_authorizer)
        relation_is_allowed = (_host_relation_is_allowed
                               if callable(_host_relation_is_allowed)
                               else self._account_edge_relation_is_allowed)
        if (not self._validate_edge_handoff_shape(handoff)
                or not callable(authorizer)
                or not callable(relation_is_allowed)
                or not callable(self._account_is_active)
                or not callable(self._service_revision)
                or self.authorization_coordinator is None):
            raise ResourceRegistryDenied("resource_account_edge_not_approved")
        if self._assistant_action_claim_binding_digest(handoff) != handoff.binding_digest:
            raise ResourceRegistryDenied("resource_account_edge_claim_binding_mismatch")
        digest = self._edge_handoff_digest(handoff)
        source, destination, now = handoff.source, handoff.destination, _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            claim = self.authorization_coordinator.claim_state(handoff.command_id)
            if (claim is None or claim.state != "dispatched"
                    or claim.binding_digest != handoff.binding_digest):
                raise ResourceRegistryDenied("resource_account_edge_claim_unavailable")
            prior = db.execute("SELECT * FROM core_resource_account_edge_commands WHERE command_id=?",
                               (handoff.command_id,)).fetchone()
            if prior is not None:
                if prior["payload_digest"] != digest:
                    raise ResourceRegistryConflict("resource_account_edge_idempotency_conflict")
                if (prior["binding_digest"] != handoff.binding_digest
                        or prior["action_id"] != handoff.action_id
                        or prior["action_version"] != handoff.action_version
                        or prior["policy_revision"] != handoff.policy_revision):
                    raise ResourceRegistryConflict("resource_account_edge_binding_conflict")
                db.commit()
                return ResourceAccountEdgeReceipt(
                    handoff.command_id, prior["binding_digest"], prior["status"], prior["resource_id"],
                    prior["edge_id"], prior["edge_revision"], True, prior["reason_code"],
                    prior["action_id"], prior["action_version"], prior["policy_revision"])
            if (authorizer(handoff) is not True
                    or relation_is_allowed(handoff) is not True):
                raise ResourceRegistryDenied("resource_account_edge_authorization_revoked")
            if any(self._account_is_active(account_id) is not True
                   for account_id in (source.account_id, destination.account_id)):
                raise ResourceRegistryDenied("resource_account_edge_account_inactive")
            resource = db.execute("SELECT * FROM core_resources WHERE id=?",
                                  (source.resource_id,)).fetchone()
            provider_id = resource["provider_id"] if resource is not None else None
            expected_action = _RESOURCE_ACCOUNT_EDGE_ACTIONS.get(handoff.action_id)
            provider = (db.execute("SELECT active,epoch FROM resource_registry_providers WHERE plugin_id=?",
                                   (provider_id,)).fetchone() if provider_id else None)
            if (resource is None or provider is None or not provider["active"]
                    or expected_action is None or provider_id != expected_action[0]
                    or resource["status"] != "active"
                    or resource["resource_type"] != source.resource_type
                    or resource["account_id"] != source.account_id
                    or resource["provider_epoch"] != provider["epoch"]
                    or resource["service_id"] != source.service_id
                    or resource["revision"] != source.resource_revision):
                raise ResourceRegistryConflict("resource_account_edge_source_changed")
            if (self._service_is_active(source.account_id, source.service_id, provider_id) is not True
                    or self._service_is_active(destination.account_id, destination.service_id,
                                               provider_id) is not True
                    or self._service_revision(source.account_id, source.service_id, provider_id)
                    != source.service_revision
                    or self._service_revision(destination.account_id, destination.service_id,
                                              provider_id) != destination.service_revision):
                raise ResourceRegistryConflict("resource_account_edge_service_changed")
            source_edge = db.execute("SELECT * FROM core_resource_account_edges "
                "WHERE id=? AND resource_id=? AND account_id=?",
                (source.edge_id, source.resource_id, source.account_id)).fetchone()
            if (source_edge is None or source_edge["status"] != "active"
                    or source_edge["revision"] != source.edge_revision
                    or source_edge["service_id"] != source.service_id):
                raise ResourceRegistryConflict("resource_account_edge_source_edge_changed")
            target_edge = db.execute("SELECT * FROM core_resource_account_edges "
                "WHERE resource_id=? AND account_id=?",
                (source.resource_id, destination.account_id)).fetchone()
            if target_edge is not None and target_edge["status"] == "active":
                if (target_edge["id"] != destination.edge_id
                        or target_edge["revision"] != destination.edge_revision
                        or target_edge["service_id"] != destination.service_id
                        or target_edge["relation_type"] != handoff.relation_type):
                    raise ResourceRegistryConflict("resource_account_edge_destination_changed")
                edge_id, edge_revision = target_edge["id"], target_edge["revision"]
                result, reason = "already_associated", "already_associated"
            elif target_edge is None:
                if destination.edge_id is not None or destination.edge_revision != 0:
                    raise ResourceRegistryConflict("resource_account_edge_destination_changed")
                edge_id, edge_revision = "edge_" + uuid4().hex, 1
                result, reason = "attached", "attached"
                db.execute("""INSERT INTO core_resource_account_edges
                    (id,resource_id,account_id,provider_id,service_id,relation_type,status,
                     revision,provenance,command_id,created_at,updated_at)
                    VALUES(?,?,?,?,?,?,'active',1,?,?,?,?)""",
                    (edge_id, source.resource_id, destination.account_id, provider_id,
                     destination.service_id, handoff.relation_type, handoff.action_id,
                     handoff.command_id, now, now))
            else:
                if (target_edge["id"] != destination.edge_id
                        or target_edge["revision"] != destination.edge_revision
                        or target_edge["status"] != "revoked"
                        or target_edge["relation_type"] != handoff.relation_type):
                    raise ResourceRegistryConflict("resource_account_edge_destination_changed")
                edge_id, edge_revision = target_edge["id"], target_edge["revision"] + 1
                result, reason = "attached", "attached"
                db.execute("UPDATE core_resource_account_edges SET service_id=?,status='active',"
                    "revision=?,provenance=?,command_id=?,updated_at=? WHERE id=?",
                    (destination.service_id, edge_revision, handoff.action_id,
                     handoff.command_id, now, edge_id))
            db.execute("""INSERT INTO core_resource_account_edge_commands
                (command_id,payload_digest,binding_digest,action_id,action_version,policy_revision,
                 status,resource_id,edge_id,edge_revision,reason_code,created_at,updated_at)
                VALUES(?,?,?,?,?,?,'completed',?,?,?,?,?,?)""",
                (handoff.command_id, digest, handoff.binding_digest, handoff.action_id,
                 handoff.action_version, handoff.policy_revision, source.resource_id,
                 edge_id, edge_revision, reason, now, now))
            db.execute("""INSERT INTO core_resource_account_edge_audit
                (occurred_at,authorization_ref,actor_ref,client_ref,family_ref,source_account_ref,
                 destination_account_ref,resource_ref,action_id,correlation_id,result,reason_code)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now, handoff.authorization_ref, handoff.actor_ref, handoff.client_ref,
                 handoff.family_ref, handoff.source_account_ref,
                 handoff.destination_account_ref, handoff.resource_ref,
                 handoff.action_id, handoff.correlation_id, result,
                 "resource_account_edge_exists" if result == "already_associated"
                 else "resource_account_edge_attached"))
            db.commit()
            return ResourceAccountEdgeReceipt(handoff.command_id, handoff.binding_digest, "completed",
                source.resource_id, edge_id, edge_revision, False, reason,
                handoff.action_id, handoff.action_version, handoff.policy_revision)
        except (ResourceRegistryDenied, ResourceRegistryConflict):
            db.rollback()
            raise
        except Exception:
            db.rollback()
            raise ResourceRegistryError("resource_account_edge_unavailable") from None
        finally:
            db.close()

    def resource_account_edge_receipt(self, command_id):
        command_id = _text(command_id, "command_id", 128)
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM core_resource_account_edge_commands WHERE command_id=?",
                             (command_id,)).fetchone()
            if row is None:
                return None
            if not re.fullmatch(r"[a-f0-9]{64}", row["binding_digest"] or ""):
                raise ResourceRegistryError("resource_account_edge_receipt_legacy")
            return ResourceAccountEdgeReceipt(row["command_id"], row["binding_digest"], row["status"],
                row["resource_id"], row["edge_id"], row["edge_revision"], True,
                row["reason_code"], row["action_id"], row["action_version"],
                row["policy_revision"])
        finally:
            db.close()

    def host_account_edge_command(self, handoff, *, authorizer,
                                  relation_is_allowed):
        """Mint a no-argument, short-lived capability for the action broker."""
        if (not self._validate_edge_handoff_shape(handoff)
                or not callable(authorizer) or not callable(relation_is_allowed)):
            raise ResourceRegistryDenied("resource_account_edge_not_approved")
        def apply_once():
            receipt = self.apply_resource_account_edge_handoff(
                handoff, _host_authorizer=authorizer,
                _host_relation_is_allowed=relation_is_allowed)
            return {"status": ("already_associated"
                if receipt.reason_code == "already_associated" else "associated")}
        return ResourceAccountEdgeCommand(apply_once)

    def build_host_account_edge_handoff(self, *, action, parameters,
                                        authorized_targets, command_id,
                                        binding_digest, policy_revision,
                                        confirmation_resource_revision,
                                        target_policy,
                                        payload_digest, idempotency_key_ref,
                                        scope_digest, resource_revision,
                                        authorization_ref, actor_ref, client_ref,
                                        family_ref, correlation_id,
                                        source_account_ref,
                                        destination_account_ref, resource_ref):
        """Resolve every handoff field from Core state plus broker-minted targets."""
        from .resource_authorization import AuthorizedActionTargets
        if (not isinstance(authorized_targets, AuthorizedActionTargets)
                or not isinstance(parameters, Mapping)
                or getattr(action, "operation", None) != "admin"
                or getattr(action, "scope", None) != "resource"
                or getattr(action, "effect", None) != "write"
                or getattr(action, "confirmation_required", None) is not True
                or getattr(action, "resource_type", None)
                   != authorized_targets.for_slot("source").resource_type
                or getattr(action, "id", "").split(".", 1)[0]
                   != getattr(target_policy, "command_plugin_id", None)
                or getattr(action, "service", None)
                   != getattr(target_policy, "command_service_key", None)
                or getattr(action, "capability", None)
                   != getattr(target_policy, "capability", None)
                or getattr(action, "oauth_scope", None)
                   != getattr(target_policy, "oauth_scope", None)
                or getattr(action, "id", None) not in _RESOURCE_ACCOUNT_EDGE_ACTIONS
                or _RESOURCE_ACCOUNT_EDGE_ACTIONS[getattr(action, "id")][0]
                   != getattr(target_policy, "target_provider_id", None)
                or _RESOURCE_ACCOUNT_EDGE_ACTIONS[getattr(action, "id")][2]
                   != getattr(target_policy, "target_service_key", None)
                or _RESOURCE_ACCOUNT_EDGE_ACTIONS[getattr(action, "id")][3]
                   != getattr(target_policy, "relation_type", None)
                or _RESOURCE_ACCOUNT_EDGE_ACTIONS[getattr(action, "id")][4]
                   != getattr(action, "version", None)
                or authorized_targets.for_slot("source").resource_type
                   != getattr(target_policy, "target_resource_type", None)
                or not callable(self._account_is_active)
                or not callable(self._account_revision)
                or not callable(self._service_revision)):
            raise ResourceRegistryDenied("resource_account_edge_not_approved")
        source_binding = authorized_targets.for_slot("source")
        destination_binding = authorized_targets.for_slot("destination")
        try:
            source_revision = int(source_binding.revision)
        except (TypeError, ValueError):
            raise ResourceRegistryDenied("resource_account_edge_target_invalid") from None
        if (str(source_revision) != source_binding.revision
                or destination_binding.revision != self._account_revision(
                    destination_binding.account_id)):
            raise ResourceRegistryConflict("resource_account_edge_target_revision_changed")
        db = self._connect()
        try:
            source = db.execute("""SELECT r.*,e.id AS edge_id,e.revision AS edge_revision,
                    e.status AS edge_status,e.service_id AS edge_service_id
                FROM core_resources r JOIN core_resource_account_edges e
                  ON e.resource_id=r.id AND e.account_id=r.account_id
                WHERE r.id=? AND r.resource_type=? AND r.account_id=?
                  AND r.status='active'""",
                (source_binding.resource_id, source_binding.resource_type,
                 source_binding.account_id)).fetchone()
            if (source is None or source["provider_id"]
                    != _RESOURCE_ACCOUNT_EDGE_ACTIONS[action.id][0]
                    or source["revision"] != source_revision
                    or source["service_id"] != source_binding.service_id
                    or source["edge_status"] != "active"
                    or source["edge_service_id"] != source_binding.service_id):
                raise ResourceRegistryConflict("resource_account_edge_source_changed")
            provider_id = source["provider_id"]
            if provider_id != target_policy.target_provider_id:
                raise ResourceRegistryDenied("resource_account_edge_provider_mismatch")
            for account_id, service_id in (
                    (source_binding.account_id, source_binding.service_id),
                    (destination_binding.account_id, destination_binding.service_id)):
                service_rows = [item for item in self._services_for_account(account_id)
                    if item.get("plugin_id") == target_policy.target_provider_id
                    and item.get("service_key") == target_policy.target_service_key
                    and item.get("id") == service_id
                    and item.get("status") == "active"
                    and item.get("catalog_status") == "active"]
                if len(service_rows) != 1:
                    raise ResourceRegistryDenied(
                        "resource_account_edge_service_binding_changed")
            source_service_revision = self._service_revision(
                source_binding.account_id, source_binding.service_id, provider_id)
            destination_service_revision = self._service_revision(
                destination_binding.account_id, destination_binding.service_id, provider_id)
            if (not isinstance(source_service_revision, str)
                    or not source_service_revision
                    or not isinstance(destination_service_revision, str)
                    or not destination_service_revision
                    or self._account_is_active(source_binding.account_id) is not True
                    or self._account_is_active(destination_binding.account_id) is not True
                    or self._service_is_active(source_binding.account_id,
                        source_binding.service_id, provider_id) is not True
                    or self._service_is_active(destination_binding.account_id,
                        destination_binding.service_id, provider_id) is not True):
                raise ResourceRegistryDenied("resource_account_edge_target_unavailable")
            destination_edge = db.execute("SELECT id,revision,status,service_id "
                "FROM core_resource_account_edges WHERE resource_id=? AND account_id=?",
                (source_binding.resource_id, destination_binding.account_id)).fetchone()
        finally:
            db.close()
        if (not isinstance(confirmation_resource_revision, str)
                or not re.fullmatch(r"[a-f0-9]{64}", confirmation_resource_revision)):
            raise ResourceRegistryDenied("resource_account_edge_claim_revision_invalid")
        if source_binding.account_id == destination_binding.account_id:
            raise ResourceRegistryDenied("resource_account_edge_same_account")
        relation_type = target_policy.relation_type
        source_target = ResourceAccountEdgeTarget(
            "source", "resource", source_binding.resource_type,
            source_binding.resource_id, source_binding.account_id,
            source_binding.service_id, source_revision, source_service_revision,
            None, source["edge_id"], source["edge_revision"])
        existing_edge_id = destination_edge["id"] if destination_edge is not None else None
        existing_edge_revision = (destination_edge["revision"]
                                  if destination_edge is not None else 0)
        destination_target = ResourceAccountEdgeTarget(
            "destination", "account", "account", destination_binding.account_id,
            destination_binding.account_id, destination_binding.service_id, None,
            destination_service_revision, destination_binding.revision,
            existing_edge_id, existing_edge_revision)
        action_id = getattr(action, "id", None)
        action_version = getattr(action, "version", None)
        command_plugin_id = action_id.split(".", 1)[0] if isinstance(action_id, str) else None
        return ResourceAccountEdgeHandoff(
            command_id, binding_digest, command_plugin_id, action_id,
            action_version, policy_revision, confirmation_resource_revision,
            payload_digest, idempotency_key_ref,
            scope_digest, action.operation, source_revision, authorization_ref,
            actor_ref, client_ref, family_ref, correlation_id,
            source_account_ref, destination_account_ref, resource_ref,
            relation_type, source_target, destination_target)

    def resolve_host_account_edge_receipt(self, *, command_id, binding_digest,
                                          action_id, action_version,
                                          policy_revision):
        """Project only a matching durable Registry receipt for the broker."""
        safe_digest = (binding_digest if isinstance(binding_digest, str)
                       and re.fullmatch(r"[a-f0-9]{64}", binding_digest) else None)
        if (safe_digest is None
                or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", command_id or "")
                or not _EDGE_ID.fullmatch(action_id or "")
                or not re.fullmatch(r"\d{1,6}\.\d{1,6}\.\d{1,6}", action_version or "")
                or not _EDGE_ID.fullmatch(policy_revision or "")):
            raise ResourceRegistryDenied("resource_account_edge_receipt_unavailable")
        db = self._connect()
        try:
            row = db.execute("""SELECT c.*,e.account_id
                FROM core_resource_account_edge_commands c
                JOIN core_resource_account_edges e ON e.id=c.edge_id
                WHERE c.command_id=?""", (command_id,)).fetchone()
        finally:
            db.close()
        if row is None:
            return {"status": "uncertain", "binding_digest": safe_digest}
        if (row["binding_digest"] != safe_digest
                or row["action_id"] != action_id
                or row["action_version"] != action_version
                or row["policy_revision"] != policy_revision):
            return {"status": "conflict", "binding_digest": safe_digest}
        if row["status"] != "completed":
            return {"status": "uncertain", "binding_digest": safe_digest}
        return {"status": "completed", "binding_digest": safe_digest,
                "result": {"status": ("already_associated"
                    if row["reason_code"] == "already_associated" else "associated")}}

    def _sync_core_servers(self, account_id):
        """Refresh a minimal index of existing Core servers; Core DB remains source."""
        if self._core_servers_for_account is None:
            return
        source_rows = self._core_servers_for_account(account_id)
        if not isinstance(source_rows, (tuple, list)):
            raise ResourceRegistryError("core_server_projection_invalid")
        current = {}
        for source in source_rows:
            if (not isinstance(source, Mapping) or source.get("account_id") != account_id
                    or not isinstance(source.get("id"), str)
                    or not isinstance(source.get("name"), str)):
                raise ResourceRegistryError("core_server_projection_invalid")
            current[source["id"]] = source
        now, db = _now(), self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            provider = db.execute("SELECT active,epoch FROM resource_registry_providers "
                                  "WHERE plugin_id='core'").fetchone()
            if provider is None or not provider["active"]:
                raise ResourceRegistryError("core_resource_provider_unavailable")
            epoch = provider["epoch"]
            existing = {row["id"]: row for row in db.execute(
                "SELECT * FROM core_resources WHERE account_id=? AND provider_id='core' "
                "AND resource_type='server' AND provider_epoch=?",
                (account_id, epoch)).fetchall()}
            for resource_id, source in current.items():
                metadata = json.dumps({"name": source["name"]}, ensure_ascii=True,
                                      sort_keys=True, separators=(",", ":"))
                row = existing.pop(resource_id, None)
                if row is None:
                    db.execute("INSERT INTO core_resources VALUES(?,?,?,?,?,?,?,?,?,?,1,?,?,?)",
                               (resource_id, "server", account_id, "core",
                                "core.server_inventory", epoch, resource_id, 1,
                                "active", metadata, now, now, now))
                    resource_row = db.execute("SELECT * FROM core_resources WHERE id=?",
                                              (resource_id,)).fetchone()
                    self._ensure_owner_edge(db, resource_row, now)
                    self._audit(db, "core", account_id, "resource.core_server_indexed", resource_id)
                else:
                    changed = row["metadata_json"] != metadata or row["status"] != "active"
                    db.execute("UPDATE core_resources SET metadata_json=?,status='active',"
                               "revision=revision+?,last_validated_at=?,updated_at=? WHERE id=?",
                               (metadata, int(changed), now, now, resource_id))
                    resource_row = db.execute("SELECT * FROM core_resources WHERE id=?",
                                              (resource_id,)).fetchone()
                    self._ensure_owner_edge(db, resource_row, now)
                    if changed:
                        self._audit(db, "core", account_id, "resource.core_server_refreshed", resource_id)
            for resource_id, row in existing.items():
                db.execute("UPDATE core_resources SET status='unavailable',revision=revision+1,"
                           "updated_at=? WHERE id=?", (now, resource_id))
                db.execute("UPDATE core_resource_account_edges SET status='unavailable',"
                    "revision=revision+1,updated_at=? WHERE resource_id=? AND status='active'",
                    (now, resource_id))
                db.execute("UPDATE core_resource_relations SET status='unavailable',revision=revision+1,"
                           "updated_at=? WHERE target_id=? AND status='active'",
                           (now, resource_id))
                self._audit(db, "core", account_id, "resource.core_server_unavailable", resource_id)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _audit(self, db, actor_plugin, account_id, event, entity_id):
        db.execute("INSERT INTO core_resource_audit(occurred_at,actor_plugin,account_id,event,entity_id) "
                   "VALUES(?,?,?,?,?)", (_now(), actor_plugin, account_id, event, entity_id))

    def audit_rows(self):
        """Test/admin read helper; never exposed through plugin-facing views."""
        db = self._connect()
        try:
            return tuple(dict(row) for row in db.execute(
                "SELECT occurred_at,actor_plugin,account_id,event,entity_id "
                "FROM core_resource_audit ORDER BY id"))
        finally:
            db.close()

    def admin_account_snapshot(self, account_id):
        """Return a read-only, account-bounded projection for Core admin routes.

        This is deliberately not part of ``context.resources`` or the plugin
        SDK. Callers must first authorize the current Core Superadmin and
        verify the account through the Core account store. External references
        and raw plugin metadata are never returned by this projection.
        """
        account_id = _text(account_id, "account_id", 64)
        db = self._connect()
        try:
            resources = tuple({
                "id": row["id"], "type": row["resource_type"],
                "provider_id": row["provider_id"], "service_id": row["edge_service_id"],
                "status": row["status"] if row["status"] != "active" else row["edge_status"],
                "account_edge_id": row["account_edge_id"],
                "account_edge_revision": row["account_edge_revision"],
                "label": _admin_display_label(row["resource_type"],
                    json.loads(row["metadata_json"]), row["id"]),
                "provider_active": bool(row["provider_active"]),
                "provider_epoch_current": row["provider_epoch"] == row["current_epoch"],
            } for row in db.execute("""SELECT r.id,r.resource_type,r.provider_id,
                    e.service_id AS edge_service_id,e.id AS account_edge_id,
                    e.revision AS account_edge_revision,e.status AS edge_status,
                    r.provider_epoch,r.status,r.metadata_json,p.active AS provider_active,
                    p.epoch AS current_epoch
                FROM core_resource_account_edges e
                JOIN core_resources r ON r.id=e.resource_id
                LEFT JOIN resource_registry_providers p ON p.plugin_id=r.provider_id
                WHERE e.account_id=? ORDER BY r.resource_type,r.provider_id,r.id""",
                (account_id,)).fetchall())
            relations = tuple({
                "id": row["id"], "type": row["relation_type"],
                "source_id": row["source_id"], "target_id": row["target_id"],
                "provider_id": row["provider_id"], "status": row["status"],
                "provider_active": bool(row["provider_active"]),
                "provider_epoch_current": row["provider_epoch"] == row["current_epoch"],
                "source_status": row["source_status"],
                "target_status": row["target_status"],
            } for row in db.execute("""SELECT x.id,x.relation_type,x.source_id,x.target_id,
                    x.provider_id,x.provider_epoch,x.status,p.active AS provider_active,
                    p.epoch AS current_epoch,s.status AS source_status,t.status AS target_status
                FROM core_resource_relations x
                LEFT JOIN resource_registry_providers p ON p.plugin_id=x.provider_id
                LEFT JOIN core_resources s ON s.id=x.source_id AND s.account_id=x.account_id
                LEFT JOIN core_resources t ON t.id=x.target_id AND t.account_id=x.account_id
                WHERE x.account_id=? ORDER BY x.relation_type,x.id""",
                (account_id,)).fetchall())
            return {"resources": resources, "relations": relations}
        finally:
            db.close()

    def client_account_domain_snapshot(self, *, account_id, identity,
                                       domain_keys_by_type):
        """Return only active canonical domains for the authenticated client account.

        This host-only projection is narrower than the Superadmin snapshot: it
        has no references, labels, relations, or arbitrary metadata. The caller
        supplies canonical domain metadata keys from the trusted, parsed plugin
        manifests; ownership, account edge, provider epoch, and service state are
        rechecked here.
        """
        if (not isinstance(account_id, str) or not account_id
                or identity is None or getattr(identity, "authenticated", None) is not True
                or getattr(identity, "role", None) != "client"
                or getattr(identity, "account_id", None) != account_id
                or not isinstance(domain_keys_by_type, Mapping)
                or len(domain_keys_by_type) > 100):
            raise ResourceRegistryDenied("client_domain_context_required")
        clean_keys = {}
        for resource_type, key in domain_keys_by_type.items():
            if (not isinstance(resource_type, str)
                    or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,79}", resource_type)
                    or not isinstance(key, str)
                    or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", key)
                    or re.search(r"password|secret|token|credential|private.?key|api.?key",
                                 key, re.I)):
                raise ResourceRegistryDenied("client_domain_projection_invalid")
            clean_keys[resource_type] = key
        if not clean_keys:
            return ()
        if self._account_is_active is not None:
            try:
                if self._account_is_active(account_id) is not True:
                    raise ResourceRegistryDenied("client_domain_context_required")
            except ResourceRegistryDenied:
                raise
            except Exception:
                raise ResourceRegistryDenied("client_domain_context_required") from None
        placeholders = ",".join("?" for _ in clean_keys)
        db = self._connect()
        try:
            rows = db.execute(f"""SELECT r.id,r.resource_type,r.provider_id,
                    e.service_id,e.account_id,r.metadata_json,p.active,p.epoch,
                    r.provider_epoch,e.status AS edge_status,r.status AS resource_status
                FROM core_resource_account_edges e
                JOIN core_resources r ON r.id=e.resource_id
                JOIN resource_registry_providers p ON p.plugin_id=r.provider_id
                WHERE e.account_id=? AND e.status='active' AND r.status='active'
                  AND r.resource_type IN ({placeholders})
                ORDER BY r.resource_type,r.provider_id,r.id LIMIT 5000""",
                (account_id, *clean_keys)).fetchall()
        finally:
            db.close()
        output = []
        for row in rows:
            if (not row["active"] or row["epoch"] != row["provider_epoch"]
                    or self._service_is_active(
                        account_id, row["service_id"], row["provider_id"]) is not True):
                continue
            key = clean_keys[row["resource_type"]]
            try:
                metadata = json.loads(row["metadata_json"])
            except (TypeError, ValueError):
                continue
            value = metadata.get(key) if isinstance(metadata, dict) else None
            if not isinstance(value, str) or not value.strip() or len(value) > 253:
                continue
            output.append({"id": row["id"], "type": row["resource_type"],
                           "provider_id": row["provider_id"],
                           "service_id": row["service_id"], "domain": value})
        return tuple(output)

    def is_active_resource(self, *, account_id, plugin_id, service_id,
                           resource_type, resource_id, active_plugin):
        """Host-only current-state check for an externally mediated request.

        This is intentionally not exposed on `PluginResourceRegistryView`.
        It checks current provider epoch, service association, and the exact
        tenant-scoped resource row on each call.
        """
        try:
            account_id = _text(account_id, "account_id", 64)
            plugin_id = _text(plugin_id, "plugin_id", 128)
            service_id = _text(service_id, "service_id", 64)
            resource_type = _text(resource_type, "resource_type", 64)
            resource_id = _text(resource_id, "resource_id", 64)
            if active_plugin(plugin_id) is not True:
                return False
            if self._service_is_active(account_id, service_id, plugin_id) is not True:
                return False
            db = self._connect()
            try:
                row = db.execute("SELECT r.id FROM core_resources r "
                                 "JOIN core_resource_account_edges e ON e.resource_id=r.id "
                                 "JOIN resource_registry_providers p ON p.plugin_id=r.provider_id "
                                 "WHERE r.id=? AND e.account_id=? AND e.service_id=? "
                                 "AND e.status='active' AND r.provider_id=? "
                                 "AND r.resource_type=? AND r.status='active' "
                                 "AND p.active=1 AND r.provider_epoch=p.epoch",
                                 (resource_id, account_id, service_id, plugin_id,
                                  resource_type)).fetchone()
                return row is not None
            finally:
                db.close()
        except Exception:
            return False

    def resolve_active_resource_metadata(self, *, account_id, plugin_id, service_id,
                                         resource_type, resource_id, active_plugin,
                                         allowed_metadata_keys):
        """Return a narrow host-only metadata projection for a trusted adapter.

        This is not exposed by ``PluginResourceRegistryView``. The caller must
        supply the account, provider, service and resource values obtained from
        a currently redeemed host authorization receipt. Provider lifecycle,
        service association and provider epoch are rechecked on every call.
        Only explicitly named metadata keys are returned, so this cannot turn
        the Registry into a general cross-plugin data API.
        """
        try:
            account_id = _text(account_id, "account_id", 64)
            plugin_id = _text(plugin_id, "plugin_id", 128)
            service_id = _text(service_id, "service_id", 64)
            resource_type = _text(resource_type, "resource_type", 64)
            resource_id = _text(resource_id, "resource_id", 64)
            if (not callable(active_plugin) or active_plugin(plugin_id) is not True
                    or self._service_is_active(account_id, service_id, plugin_id) is not True
                    or not isinstance(allowed_metadata_keys, (tuple, frozenset, set))
                    or not allowed_metadata_keys
                    or any(not isinstance(key, str) or not re.fullmatch(
                        r"[a-z][a-z0-9_]{0,63}", key)
                           for key in allowed_metadata_keys)):
                return None
            db = self._connect()
            try:
                row = db.execute("""SELECT r.metadata_json FROM core_resources r
                    JOIN resource_registry_providers p ON p.plugin_id=r.provider_id
                    WHERE r.id=? AND r.account_id=? AND r.provider_id=?
                      AND r.service_id=? AND r.resource_type=? AND r.status='active'
                      AND p.active=1 AND r.provider_epoch=p.epoch""",
                                 (resource_id, account_id, plugin_id, service_id,
                     resource_type)).fetchone()
            finally:
                db.close()
            if row is None:
                return None
            metadata = json.loads(row["metadata_json"])
            if not isinstance(metadata, dict):
                return None
            return {key: metadata[key] for key in allowed_metadata_keys
                    if key in metadata}
        except Exception:
            return None



class PluginResourceRegistryView:
    """Manifest and host-scoped resource operations for one active plugin."""

    def __init__(self, store, plugin_id, resource_types, relations, readable_types,
                 readable_relations,
                 permissions, identity, client_context, authorization,
                 active_plugin, account_context_resolver=None, services=()):
        self._store = store
        self.plugin_id = plugin_id
        self._resource_types = resource_types
        self._service_keys = frozenset(services)
        self._relations = relations
        self._readable_types = readable_types
        self._readable_relations = readable_relations
        self._permissions = permissions
        self._identity = identity
        self._client_context = client_context
        self._authorization = authorization
        self._active_plugin = active_plugin
        self._account_context_resolver = account_context_resolver

    def _epoch(self):
        return self._store._epoch(self.plugin_id, self._active_plugin)

    def _active_access_account(self):
        identity = self._identity.current_identity()
        client = self._client_context()
        if (identity is None or identity.authenticated is not True or client is None
                or not isinstance(client.access_account_id, str)
                or not client.access_account_id):
            raise ResourceRegistryDenied("client_context_required")
        return client.access_account_id

    def register(self, account_id, service_id, resource_type, external_ref, metadata):
        account_id = _text(account_id, "account_id", 64)
        service_id = _text(service_id, "service_id", 64)
        external_ref = _text(external_ref, "external_ref", 255)
        if account_id != self._active_access_account():
            raise ResourceRegistryDenied("resource_owner_account_required")
        return self._register_for_account(
            account_id, service_id, resource_type, external_ref, metadata,
            scope_is_current=lambda: account_id == self._active_access_account(),
            audit_action="resource.registered")

    def register_admin(self, account_id, service_id, resource_type, external_ref,
                       metadata, *, permission, context):
        """Register a provider resource for a Superadmin-selected account.

        This is a separate, explicitly authorized write path.  It accepts only
        a context freshly resolved by the host, a permission declared by this
        plugin and granted for the same account, and the plugin's own active
        service/resource type.  It never changes client-session scoping.
        """
        account_id = _text(account_id, "account_id", 64)
        service_id = _text(service_id, "service_id", 64)
        external_ref = _text(external_ref, "external_ref", 255)
        resource_type = _text(resource_type, "resource_type", 80)
        permission = _text(permission, "permission", 128)
        declaration = self._resource_types.get(resource_type)
        if declaration is None:
            raise ResourceRegistryDenied("resource_type_not_declared")
        if permission not in self._permissions:
            raise ResourceRegistryDenied("permission_not_declared")
        if not self._active_plugin(self.plugin_id):
            raise ResourceRegistryDenied("plugin_unavailable")

        scope_is_current = lambda: self._admin_account_scope_is_current(
            account_id, permission, context)
        if not scope_is_current():
            raise ResourceRegistryDenied("admin_resource_registration_not_authorized")
        return self._register_for_account(
            account_id, service_id, resource_type, external_ref, metadata,
            scope_is_current=scope_is_current,
            audit_action="resource.admin_registered")

    def _admin_account_scope_is_current(self, account_id, permission, context):
        identity = self._identity.current_identity()
        if (identity is None or identity.authenticated is not True
                or identity.role != "superadmin"
                or not isinstance(context, ClientContext)
                or context.access_account_id != account_id
                or not callable(self._account_context_resolver)):
            return False
        try:
            resolved = self._account_context_resolver(account_id)
        except Exception:
            return False
        if resolved != context:
            return False
        try:
            decision = self._authorization.authorize(AuthorizationRequest(
                identity=identity, permission=permission, client=resolved,
                resource_id=account_id, resource_type="account"))
        except Exception:
            return False
        return getattr(decision, "allowed", False) is True

    def _register_for_account(self, account_id, service_id, resource_type,
                              external_ref, metadata, *, scope_is_current,
                              audit_action):
        declaration = self._resource_types.get(resource_type)
        if declaration is None:
            raise ResourceRegistryDenied("resource_type_not_declared")
        if not scope_is_current():
            raise ResourceRegistryDenied("resource_owner_account_required")
        epoch = self._epoch()
        if self._store._service_is_active(account_id, service_id, self.plugin_id) is not True:
            raise ResourceRegistryDenied("service_not_owned_or_active")
        encoded = _metadata(metadata, declaration["metadata"])
        now, db = _now(), self._store._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if not scope_is_current():
                raise ResourceRegistryDenied("resource_owner_account_required")
            if self._store._service_is_active(account_id, service_id, self.plugin_id) is not True:
                raise ResourceRegistryDenied("service_not_owned_or_active")
            row = db.execute("SELECT * FROM core_resources WHERE account_id=? AND provider_id=? "
                             "AND resource_type=? AND provider_epoch=? AND external_ref=? "
                             "ORDER BY incarnation DESC LIMIT 1",
                             (account_id, self.plugin_id, resource_type, epoch, external_ref)).fetchone()
            if row is not None and row["status"] == "revoked":
                row = None
                incarnation = db.execute("SELECT COALESCE(MAX(incarnation),0)+1 FROM core_resources "
                    "WHERE account_id=? AND provider_id=? AND resource_type=? AND provider_epoch=? AND external_ref=?",
                    (account_id, self.plugin_id, resource_type, epoch, external_ref)).fetchone()[0]
            else:
                incarnation = (row["incarnation"] if row is not None else 1)
            if row is None:
                resource_id = "res_" + uuid4().hex
                db.execute("INSERT INTO core_resources VALUES(?,?,?,?,?,?,?,?,?,?,1,?,?,?)",
                           (resource_id, resource_type, account_id, self.plugin_id, service_id,
                            epoch, external_ref, incarnation, "active", encoded, now, now, now))
                result = db.execute("SELECT * FROM core_resources WHERE id=?",
                                    (resource_id,)).fetchone()
                self._store._ensure_owner_edge(db, result, now)
                self._store._audit(db, self.plugin_id, account_id,
                                   audit_action, resource_id)
            else:
                resource_id = row["id"]
                changed = any((row["service_id"] != service_id,
                               row["metadata_json"] != encoded,
                               row["status"] != "active"))
                if row["service_id"] != service_id:
                    db.execute("UPDATE core_resource_account_edges SET status='unavailable',"
                        "revision=revision+1,updated_at=? WHERE resource_id=? AND account_id!=? "
                        "AND status='active'", (now, resource_id, account_id))
                revision = row["revision"] + int(changed)
                db.execute("UPDATE core_resources SET service_id=?,status='active',metadata_json=?,"
                           "revision=?,last_validated_at=?,updated_at=? WHERE id=?",
                           (service_id, encoded, revision, now, now, resource_id))
                result = db.execute("SELECT * FROM core_resources WHERE id=?",
                                    (resource_id,)).fetchone()
                self._store._ensure_owner_edge(db, result, now)
                self._store._audit(db, self.plugin_id, account_id,
                                   audit_action.replace("registered", "validated"), resource_id)
            result = db.execute("SELECT * FROM core_resources WHERE id=?", (resource_id,)).fetchone()
            db.commit()
            return self._store._resource(result, include_external_ref=True)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def update(self, resource_id, *, expected_revision, metadata=None, status=None,
               service_id=None):
        resource_id = _text(resource_id, "resource_id", 64)
        if type(expected_revision) is not int or expected_revision < 1:
            raise ValueError("resource_revision_invalid")
        if status is not None and status not in {"active", "stale", "revoked"}:
            raise ValueError("resource_status_invalid")
        epoch, now, db = self._epoch(), _now(), self._store._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM core_resources WHERE id=? AND provider_id=? AND provider_epoch=?",
                             (resource_id, self.plugin_id, epoch)).fetchone()
            if row is None:
                raise ResourceRegistryDenied("resource_not_owned")
            if row["account_id"] != self._active_access_account():
                raise ResourceRegistryDenied("resource_owner_account_required")
            if row["revision"] != expected_revision:
                raise ResourceRegistryConflict("resource_revision_conflict")
            updated_service = service_id or row["service_id"]
            if self._store._service_is_active(row["account_id"], updated_service,
                                              self.plugin_id) is not True:
                raise ResourceRegistryDenied("service_not_owned_or_active")
            encoded = (row["metadata_json"] if metadata is None else
                       _metadata(metadata, self._resource_types[row["resource_type"]]["metadata"]))
            updated_status = status or row["status"]
            changed = (encoded != row["metadata_json"] or updated_status != row["status"]
                       or updated_service != row["service_id"])
            if changed:
                db.execute("UPDATE core_resources SET service_id=?,status=?,metadata_json=?,revision=revision+1,"
                           "last_validated_at=?,updated_at=? WHERE id=?",
                           (updated_service, updated_status, encoded, now, now, resource_id))
                self._store._audit(db, self.plugin_id, row["account_id"],
                                   "resource.updated", resource_id)
                if updated_service != row["service_id"]:
                    db.execute("UPDATE core_resource_account_edges SET status='unavailable',"
                        "revision=revision+1,updated_at=? WHERE resource_id=? AND account_id!=? "
                        "AND status='active'", (now, resource_id, row["account_id"]))
                if updated_status == "revoked":
                    db.execute("UPDATE core_resource_account_edges SET status='revoked',"
                        "revision=revision+1,updated_at=? WHERE resource_id=? AND status!='revoked'",
                        (now, resource_id))
                elif updated_status == "active":
                    updated_row = db.execute("SELECT * FROM core_resources WHERE id=?",
                                             (resource_id,)).fetchone()
                    self._store._ensure_owner_edge(db, updated_row, now)
            result = db.execute("SELECT * FROM core_resources WHERE id=?", (resource_id,)).fetchone()
            db.commit()
            return self._store._resource(result, include_external_ref=True)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def invalidate(self, resource_id, *, expected_revision):
        return self.update(resource_id, expected_revision=expected_revision, status="revoked")

    def invalidate_admin(self, resource_id, *, expected_revision, permission, context):
        """Revoke one own resource in a Superadmin-selected account context."""
        resource_id = _text(resource_id, "resource_id", 64)
        permission = _text(permission, "permission", 128)
        if type(expected_revision) is not int or expected_revision < 1:
            raise ValueError("resource_revision_invalid")
        if permission not in self._permissions:
            raise ResourceRegistryDenied("permission_not_declared")
        if not self._active_plugin(self.plugin_id):
            raise ResourceRegistryDenied("plugin_unavailable")
        epoch, now, db = self._epoch(), _now(), self._store._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM core_resources WHERE id=? AND provider_id=? "
                             "AND provider_epoch=?", (resource_id, self.plugin_id, epoch)).fetchone()
            if row is None:
                raise ResourceRegistryDenied("resource_not_owned")
            if not self._admin_account_scope_is_current(
                    row["account_id"], permission, context):
                raise ResourceRegistryDenied("admin_resource_invalidation_not_authorized")
            if row["revision"] != expected_revision:
                raise ResourceRegistryConflict("resource_revision_conflict")
            if row["status"] != "revoked":
                db.execute("UPDATE core_resources SET status='revoked',revision=revision+1,"
                           "updated_at=? WHERE id=?", (now, resource_id))
                db.execute("UPDATE core_resource_account_edges SET status='revoked',"
                           "revision=revision+1,updated_at=? WHERE resource_id=? "
                           "AND status!='revoked'", (now, resource_id))
                self._store._audit(db, self.plugin_id, row["account_id"],
                                   "resource.admin_invalidated", resource_id)
            result = db.execute("SELECT * FROM core_resources WHERE id=?",
                                (resource_id,)).fetchone()
            db.commit()
            return self._store._resource(result, include_external_ref=True)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def relate(self, source_id, relation_type, target_id):
        source_id = _text(source_id, "source_id", 64)
        target_id = _text(target_id, "target_id", 64)
        relation = self._relations.get(relation_type)
        if relation is None:
            raise ResourceRegistryDenied("relation_not_declared")
        epoch, now = self._epoch(), _now()
        probe = self._store._connect()
        try:
            source_scope = probe.execute(
                "SELECT account_id FROM core_resources WHERE id=? AND provider_id=? AND provider_epoch=?",
                (source_id, self.plugin_id, epoch)).fetchone()
        finally:
            probe.close()
        if source_scope is None:
            raise ResourceRegistryDenied("resource_not_owned")
        if source_scope["account_id"] != self._active_access_account():
            raise ResourceRegistryDenied("resource_owner_account_required")
        self._store._sync_core_servers(source_scope["account_id"])
        db = self._store._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            source = db.execute("SELECT * FROM core_resources WHERE id=? AND provider_id=? "
                                "AND provider_epoch=? AND status='active'",
                                (source_id, self.plugin_id, epoch)).fetchone()
            target = db.execute("SELECT * FROM core_resources WHERE id=? AND status='active'",
                                (target_id,)).fetchone()
            if (source is None or source["account_id"] != self._active_access_account()
                    or target is None or source["resource_type"] != relation["source_type"]
                    or target["resource_type"] != relation["target_type"]
                    or target["account_id"] != source["account_id"]
                    or not self._active_plugin(target["provider_id"])
                    or self._store._service_is_active(source["account_id"], source["service_id"], self.plugin_id) is not True
                    or self._store._service_is_active(target["account_id"], target["service_id"], target["provider_id"]) is not True):
                raise ResourceRegistryDenied("resource_relation_not_authorized")
            row = db.execute("SELECT * FROM core_resource_relations WHERE source_id=? AND relation_type=? "
                             "AND target_id=? AND provider_epoch=?",
                             (source_id, relation_type, target_id, epoch)).fetchone()
            if row is None:
                relation_id = "rel_" + uuid4().hex
                db.execute("INSERT INTO core_resource_relations VALUES(?,?,?,?,?,?,?, 'active',1,?,?)",
                           (relation_id, source["account_id"], source_id, target_id,
                            relation_type, self.plugin_id, epoch, now, now))
                self._store._audit(db, self.plugin_id, source["account_id"],
                                   "resource.relation_created", relation_id)
            else:
                relation_id = row["id"]
                if row["status"] != "active":
                    db.execute("UPDATE core_resource_relations SET status='active',revision=revision+1,updated_at=? WHERE id=?",
                               (now, relation_id))
                self._store._audit(db, self.plugin_id, source["account_id"],
                                   "resource.relation_validated", relation_id)
            result = db.execute("SELECT * FROM core_resource_relations WHERE id=?", (relation_id,)).fetchone()
            db.commit()
            return self._relation(result)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def unrelate(self, relation_id):
        relation_id = _text(relation_id, "relation_id", 64)
        epoch, now, db = self._epoch(), _now(), self._store._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM core_resource_relations WHERE id=? AND provider_id=? "
                             "AND provider_epoch=? AND status='active'",
                             (relation_id, self.plugin_id, epoch)).fetchone()
            if row is None:
                raise ResourceRegistryDenied("relation_not_owned")
            if row["account_id"] != self._active_access_account():
                raise ResourceRegistryDenied("resource_owner_account_required")
            db.execute("UPDATE core_resource_relations SET status='revoked',revision=revision+1,updated_at=? WHERE id=?",
                       (now, relation_id))
            self._store._audit(db, self.plugin_id, row["account_id"],
                               "resource.relation_revoked", relation_id)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _authorized_context(self, permission, context=None):
        if not isinstance(permission, str) or permission not in self._permissions:
            raise ResourceRegistryDenied("permission_not_declared")
        if not self._active_plugin(self.plugin_id):
            raise ResourceRegistryDenied("plugin_unavailable")
        identity = self._identity.current_identity()
        if identity is None or identity.authenticated is not True:
            raise ResourceRegistryDenied("client_context_required")

        if identity.role == "superadmin":
            if (not isinstance(context, ClientContext)
                    or not isinstance(context.access_account_id, str)
                    or not callable(self._account_context_resolver)):
                self._read_audit(None, "account_context", "admin:accounts:view", 0,
                                 event="resource.admin_denied")
                raise ResourceRegistryDenied("superadmin_account_context_required")
            try:
                resolved = self._account_context_resolver(context.access_account_id)
            except Exception:
                resolved = None
            if resolved != context:
                self._read_audit(None, "account_context", "admin:accounts:view", 0,
                                 event="resource.admin_denied")
                raise ResourceRegistryDenied("superadmin_account_context_invalid")
            # The plugin permission must still be declared, and host read scopes
            # are checked by each operation. Core account-view authority is the
            # effective Superadmin permission for this account-scoped read.
            return (identity, resolved, resolved.access_account_id,
                    "admin:accounts:view", True)

        if identity.role != "client":
            raise ResourceRegistryDenied("client_context_required")
        if context is not None and not isinstance(context, ClientContext):
            raise ResourceRegistryDenied("client_context_invalid")
        client = self._client_context()
        if (client is None or not isinstance(client.access_account_id, str)
                or not client.access_account_id or context is not None and context != client):
            raise ResourceRegistryDenied("client_context_mismatch")
        return identity, client, client.access_account_id, permission, False

    def _authorize(self, identity, client, permission, resource_id, resource_type,
                   *, administrative=False):
        if administrative:
            if (identity.role != "superadmin"
                    or not isinstance(client, ClientContext)
                    or not callable(self._account_context_resolver)):
                return False
            try:
                resolved = self._account_context_resolver(client.access_account_id)
            except Exception:
                resolved = None
            if resolved != client:
                return False
        try:
            decision = self._authorization.authorize(AuthorizationRequest(
                identity=identity, permission=permission, client=client,
                resource_id=resource_id, resource_type=resource_type))
            return getattr(decision, "allowed", False) is True
        except Exception:
            return False

    def discover(self, resource_type, *, permission, context=None, limit=100,
                 service_id=None):
        if resource_type not in self._readable_types:
            raise ResourceRegistryDenied("resource_type_not_approved_for_discovery")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("resource_discovery_limit_invalid")
        if service_id is not None:
            service_id = _text(service_id, "service_id", 64)
        identity, client, account_id, authorized_permission, administrative = (
            self._authorized_context(permission, context))
        self._store._sync_core_servers(account_id)
        db = self._store._connect()
        try:
            visible = []
            after_id = ""
            while len(visible) < limit:
                rows = db.execute("""SELECT r.*,p.epoch,p.active,
                        e.id AS account_edge_id,e.revision AS account_edge_revision,
                        e.service_id AS access_service_id
                    FROM core_resource_account_edges e
                    JOIN core_resources r ON r.id=e.resource_id
                    JOIN resource_registry_providers p ON p.plugin_id=r.provider_id
                    WHERE e.account_id=? AND e.status='active' AND r.resource_type=?
                      AND r.status='active' AND r.id>? AND (? IS NULL OR e.service_id=?)
                    ORDER BY r.id LIMIT 100""",
                    (account_id, resource_type, after_id, service_id, service_id)).fetchall()
                if not rows:
                    break
                after_id = rows[-1]["id"]
                for row in rows:
                    if (not row["active"] or row["epoch"] != row["provider_epoch"]
                            or not self._active_plugin(row["provider_id"])
                            or self._store._service_is_active(
                                account_id, row["access_service_id"],
                                row["provider_id"]) is not True):
                        continue
                    if self._authorize(identity, client, authorized_permission,
                            row["id"], resource_type,
                            administrative=administrative):
                        visible.append(self._store._resource(
                            row, access_account_id=account_id))
                        if len(visible) >= limit:
                            break
                if len(rows) < 100:
                    break
        finally:
            db.close()
        self._read_audit(account_id, resource_type, authorized_permission,
                         len(visible), administrative=administrative)
        return tuple(visible)

    def get(self, resource_id, *, permission, context=None):
        """Re-resolve one resource immediately before a consumer operation."""
        resource_id = _text(resource_id, "resource_id", 64)
        identity, client, account_id, authorized_permission, administrative = (
            self._authorized_context(permission, context))
        self._store._sync_core_servers(account_id)
        db = self._store._connect()
        try:
            row = db.execute("""SELECT r.*,p.epoch,p.active,
                    e.id AS account_edge_id,e.revision AS account_edge_revision,
                    e.service_id AS access_service_id
                FROM core_resource_account_edges e
                JOIN core_resources r ON r.id=e.resource_id
                JOIN resource_registry_providers p ON p.plugin_id=r.provider_id """
                             "WHERE r.id=? AND e.account_id=? AND e.status='active' "
                             "AND r.status='active'",
                             (resource_id, account_id)).fetchone()
        finally:
            db.close()
        if (row is None or row["resource_type"] not in self._readable_types
                or not row["active"] or row["epoch"] != row["provider_epoch"]
                or not self._active_plugin(row["provider_id"])
                or self._store._service_is_active(account_id, row["access_service_id"],
                                                  row["provider_id"]) is not True
                or not self._authorize(identity, client, authorized_permission, resource_id,
                                       row["resource_type"],
                                       administrative=administrative)):
            self._read_audit(account_id, "resource", authorized_permission, 0,
                             administrative=administrative)
            return None
        self._read_audit(account_id, row["resource_type"], authorized_permission, 1,
                         administrative=administrative)
        return self._store._resource(row, access_account_id=account_id)

    def related(self, resource_id, relation_type, *, permission, context=None):
        resource_id = _text(resource_id, "resource_id", 64)
        identity, client, account_id, authorized_permission, administrative = (
            self._authorized_context(permission, context))
        if relation_type not in self._readable_relations:
            raise ResourceRegistryDenied("relation_type_not_approved_for_discovery")
        self._store._sync_core_servers(account_id)
        db = self._store._connect()
        try:
            source = db.execute("""SELECT r.*,p.active,p.epoch,
                    e.service_id AS access_service_id
                FROM core_resource_account_edges e
                JOIN core_resources r ON r.id=e.resource_id
                JOIN resource_registry_providers p ON p.plugin_id=r.provider_id
                WHERE r.id=? AND e.account_id=? AND e.status='active'
                  AND r.status='active'""", (resource_id, account_id)).fetchone()
            if source is None:
                self._read_audit(account_id, relation_type, authorized_permission, 0,
                                 administrative=administrative)
                return ()
            provider = db.execute("SELECT active,epoch FROM resource_registry_providers WHERE plugin_id=?",
                                  (source["provider_id"],)).fetchone()
            if (provider is None or not provider["active"]
                    or provider["epoch"] != source["provider_epoch"]
                    or not self._active_plugin(source["provider_id"])
                    or source["resource_type"] not in self._readable_types
                    or self._store._service_is_active(account_id, source["access_service_id"],
                                                      source["provider_id"]) is not True):
                self._read_audit(account_id, relation_type, authorized_permission, 0,
                                 administrative=administrative)
                return ()
            if not self._authorize(identity, client, authorized_permission,
                                   source["id"], source["resource_type"],
                                   administrative=administrative):
                self._read_audit(account_id, relation_type, authorized_permission, 0,
                                 administrative=administrative)
                return ()
            rows = db.execute("""SELECT t.*,p.epoch,p.active,
                    te.id AS account_edge_id,te.revision AS account_edge_revision,
                    te.service_id AS access_service_id
                FROM core_resource_relations x
                JOIN resource_registry_providers xp ON xp.plugin_id=x.provider_id
                JOIN core_resource_account_edges se
                  ON se.resource_id=x.source_id AND se.account_id=? AND se.status='active'
                JOIN core_resource_account_edges te
                  ON te.resource_id=x.target_id AND te.account_id=se.account_id
                    AND te.status='active'
                JOIN core_resources t ON t.id=x.target_id AND t.status='active'
                JOIN resource_registry_providers p ON p.plugin_id=t.provider_id
                WHERE x.source_id=? AND x.relation_type=? AND x.status='active'
                  AND xp.active=1 AND xp.epoch=x.provider_epoch""",
                (account_id, resource_id, relation_type)).fetchall()
        finally:
            db.close()
        visible = []
        for row in rows:
            if (not row["active"] or row["epoch"] != row["provider_epoch"]
                    or row["resource_type"] not in self._readable_types
                    or not self._active_plugin(row["provider_id"])
                    or self._store._service_is_active(account_id, row["access_service_id"],
                                                      row["provider_id"]) is not True):
                continue
            if self._authorize(identity, client, authorized_permission,
                               row["id"], row["resource_type"],
                               administrative=administrative):
                visible.append(self._store._resource(row, access_account_id=account_id))
        self._read_audit(account_id, relation_type, authorized_permission,
                         len(visible), administrative=administrative)
        return tuple(visible)

    def discover_services(self, resource_type, *, permission, context=None):
        if resource_type not in self._readable_types:
            raise ResourceRegistryDenied("resource_type_not_approved_for_discovery")
        identity, client, account_id, authorized_permission, administrative = (
            self._authorized_context(permission, context))
        resources = self.discover(resource_type, permission=permission, context=context)
        service_ids = {resource.service_id for resource in resources}
        services = [service for service in self._store._services_for_account(account_id)
                    if service.get("id") in service_ids]
        if "core.server_inventory" in service_ids:
            services.append({"id": "core.server_inventory", "name": "Core server inventory",
                             "service_type": "server_inventory", "status": "active",
                             "catalog_status": "active", "plugin_id": "core"})
        visible = []
        for service in services:
            service_id = service.get("id")
            if (not isinstance(service_id, str) or service.get("status") != "active"
                    or service.get("catalog_status") != "active"):
                continue
            if self._authorize(identity, client, authorized_permission, service_id,
                               "service", administrative=administrative):
                visible.append(MappingProxyType(dict(service)))
        self._read_audit(account_id, "service", authorized_permission,
                         len(visible), administrative=administrative)
        return tuple(visible)

    def own_services(self, *, permission=None, context=None):
        """Resolve this provider's active service associations in an authorized account.

        Client calls are bound to the currently selected account and a declared
        plugin permission. Superadmin calls require a context returned by the
        host-approved account-context resolver and Core account-view authority.
        Only this provider's active, non-secret service projection is returned.
        """
        identity = self._identity.current_identity()
        if (identity is None or identity.authenticated is not True
                or not self._active_plugin(self.plugin_id)):
            raise ResourceRegistryDenied("identity_or_plugin_unavailable")
        if identity.role == "superadmin":
            if (not isinstance(context, ClientContext)
                    or not callable(self._account_context_resolver)):
                raise ResourceRegistryDenied("superadmin_account_context_required")
            try:
                resolved = self._account_context_resolver(context.access_account_id)
            except Exception:
                resolved = None
            if resolved != context:
                raise ResourceRegistryDenied("superadmin_account_context_invalid")
            account_id = context.access_account_id
            authorized_permission = "admin:accounts:view"
        else:
            if not isinstance(permission, str) or permission not in self._permissions:
                raise ResourceRegistryDenied("permission_not_declared")
            if context is not None and not isinstance(context, ClientContext):
                raise ResourceRegistryDenied("client_context_invalid")
            current = self._client_context()
            if current is None or (context is not None and context != current):
                raise ResourceRegistryDenied("client_context_mismatch")
            context = current
            account_id = context.access_account_id
            authorized_permission = permission
        decision = self._authorize(identity, context, authorized_permission,
                                    account_id, "account",
                                    administrative=identity.role == "superadmin")
        if not decision:
            raise ResourceRegistryDenied("service_lookup_not_authorized")
        rows = self._store._services_for_account(account_id)
        services = [MappingProxyType({
            "id": row["id"], "name": row["name"],
            "service_type": row["service_type"], "status": row["status"],
            "plugin_id": row["plugin_id"], "service_key": row.get("service_key"),
        }) for row in rows if row.get("plugin_id") == self.plugin_id
            and row.get("status") == "active"
            and row.get("catalog_status") == "active"]
        self._read_audit(account_id, "service", authorized_permission, len(services))
        return tuple(services)

    def resolve_service_id(self, service_key, *, permission=None, context=None):
        """Resolve a manifest-declared service key to this plugin's active association."""
        if not isinstance(service_key, str) or service_key not in self._service_keys:
            raise ResourceRegistryDenied("service_not_declared")
        services = self.own_services(permission=permission, context=context)
        matches = [service for service in services
                   if service.get("service_key") == service_key]
        if len(matches) > 1:
            raise ResourceRegistryDenied("service_association_ambiguous")
        return matches[0]["id"] if matches else None

    def _read_audit(self, account_id, resource_type, permission, result_count,
                    *, administrative=False, event=None):
        db = self._store._connect()
        try:
            db.execute("INSERT INTO core_resource_audit(occurred_at,actor_plugin,account_id,event,entity_id,permission,result_count) "
                       "VALUES(?,?,?,?,?,?,?)", (_now(), self.plugin_id, account_id,
                                             event or ("resource.admin_discovered"
                                                       if administrative else "resource.discovered"),
                                             resource_type,
                                             permission, result_count))
            db.commit()
        finally:
            db.close()

    @staticmethod
    def _relation(row):
        return ResourceRelation(id=row["id"], type=row["relation_type"],
                                source_id=row["source_id"], target_id=row["target_id"],
                                account_id=row["account_id"], provider_id=row["provider_id"],
                                revision=row["revision"])
