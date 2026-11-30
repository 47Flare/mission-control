"""Tenant-scoped registry for resources shared across trusted Core plugins.

The registry stores references and declared metadata, not plugin-owned data or
credentials. Plugins receive a provider-bound view from PluginManager; they
never receive a SQLite connection or the unscoped store.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
from collections.abc import Mapping
import stat
from types import MappingProxyType
from uuid import uuid4

from .contracts import AuthorizationRequest, ClientContext


RESOURCE_CHANGE_RETENTION_DAYS = 30
RESOURCE_CHANGE_MAX_EVENTS = 1_000_000
RESOURCE_CHANGE_PRUNE_BATCH = 5_000


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _record_resource_change(db, event_type, relation, source, target, state,
                            producer_id=None):
    """Append a minimal, metadata-free lifecycle event in the caller's transaction."""
    db.execute("""INSERT INTO core_resource_change_outbox
        (event_id,event_type,occurred_at,account_id,relation_id,relation_type,
         relation_revision,relation_state,source_id,source_type,source_revision,
         target_id,target_type,target_revision,producer_id)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        ("chg_" + uuid4().hex, event_type, _now(), relation["account_id"],
         relation["id"], relation["relation_type"], relation["revision"], state,
         source["id"], source["resource_type"], source["revision"],
         target["id"], target["resource_type"], target["revision"],
         producer_id or relation["provider_id"]))
    sequence = db.execute("SELECT last_insert_rowid()").fetchone()[0]
    if sequence % 100 == 0:
        _prune_resource_change_outbox(db)


def _prune_resource_change_outbox(db, *, now=None):
    """Apply the Core-owned TTL/count cap and retain per-account gap watermarks."""
    moment = now or datetime.now(timezone.utc)
    cutoff = (moment - timedelta(days=RESOURCE_CHANGE_RETENTION_DAYS)).isoformat(
        timespec="seconds")
    expired = db.execute("""SELECT sequence,account_id
        FROM core_resource_change_outbox WHERE occurred_at<?
        ORDER BY sequence LIMIT ?""", (cutoff, RESOURCE_CHANGE_PRUNE_BATCH)).fetchall()
    selected = list(expired)
    if len(selected) < RESOURCE_CHANGE_PRUNE_BATCH:
        count = db.execute(
            "SELECT COUNT(*) FROM core_resource_change_outbox").fetchone()[0]
        excess_after_expiry = max(
            0, count - len(selected) - RESOURCE_CHANGE_MAX_EVENTS)
        needed = min(excess_after_expiry,
                     RESOURCE_CHANGE_PRUNE_BATCH - len(selected))
        if needed:
            selected_ids = {row["sequence"] for row in selected}
            candidates = db.execute("""SELECT sequence,account_id
                FROM core_resource_change_outbox ORDER BY sequence LIMIT ?""",
                (needed + len(selected_ids),)).fetchall()
            selected.extend([row for row in candidates
                             if row["sequence"] not in selected_ids][:needed])
    if not selected:
        return 0
    by_account = {}
    for row in selected:
        by_account[row["account_id"]] = max(
            by_account.get(row["account_id"], 0), row["sequence"])
    db.executemany("""INSERT INTO core_resource_change_watermarks
        (account_id,pruned_sequence,updated_at) VALUES(?,?,?)
        ON CONFLICT(account_id) DO UPDATE SET
            pruned_sequence=MAX(pruned_sequence,excluded.pruned_sequence),
            updated_at=excluded.updated_at""",
        ((account_id, sequence, _now())
         for account_id, sequence in by_account.items()))
    db.executemany("DELETE FROM core_resource_change_outbox WHERE sequence=?",
                   ((row["sequence"],) for row in selected))
    return len(selected)


def _record_related_resource_changes(db, resource_id, event_type, producer_id):
    rows = db.execute("""SELECT x.*,s.resource_type AS source_type,
        s.revision AS source_revision,t.resource_type AS target_type,
        t.revision AS target_revision FROM core_resource_relations x
        JOIN core_resources s ON s.id=x.source_id
        JOIN core_resources t ON t.id=x.target_id
        WHERE x.status='active' AND (x.source_id=? OR x.target_id=?)
        ORDER BY x.id""", (resource_id, resource_id)).fetchall()
    for relation in rows:
        source = {"id": relation["source_id"],
                  "resource_type": relation["source_type"],
                  "revision": relation["source_revision"]}
        target = {"id": relation["target_id"],
                  "resource_type": relation["target_type"],
                  "revision": relation["target_revision"]}
        _record_resource_change(db, event_type, relation, source, target, "active",
                                producer_id=producer_id)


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


class ResourceRegistryDenied(ResourceRegistryError):
    """The plugin, account, service, resource, or user is outside scope."""


class ResourceRegistryConflict(ResourceRegistryError):
    """A concurrent update changed the expected resource revision."""


class SQLiteResourceRegistry:
    """Private Core-owned resource index with provider and tenant boundaries."""

    def __init__(self, path, *, service_is_active, services_for_account,
                 core_servers_for_account=None):
        if path is None or str(path).strip() in ("", ":memory:"):
            raise ValueError("an explicit private resource registry path is required")
        self.path = Path(path)
        if not callable(service_is_active) or not callable(services_for_account):
            raise ValueError("Core service association adapters are required")
        self._service_is_active = service_is_active
        self._services_for_account = services_for_account
        self._core_servers_for_account = core_servers_for_account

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
                CREATE TABLE IF NOT EXISTS core_resource_change_outbox (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL CHECK(event_type IN (
                        'core.resource.relation.attached',
                        'core.resource.relation.detached',
                        'core.resource.updated',
                        'core.resource.revoked')),
                    occurred_at TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    relation_id TEXT NOT NULL,
                    relation_type TEXT NOT NULL,
                    relation_revision INTEGER NOT NULL,
                    relation_state TEXT NOT NULL CHECK(relation_state IN
                        ('active','detached','resource_revoked','provider_unavailable')),
                    source_id TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    source_revision INTEGER NOT NULL,
                    target_id TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_revision INTEGER NOT NULL,
                    producer_id TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS core_resource_change_delivery
                    ON core_resource_change_outbox(account_id,sequence,event_type,relation_type);
                CREATE INDEX IF NOT EXISTS core_resource_change_retention
                    ON core_resource_change_outbox(occurred_at,sequence);
                CREATE TABLE IF NOT EXISTS core_resource_change_cursors (
                    plugin_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    subscription_hash TEXT NOT NULL,
                    acked_sequence INTEGER NOT NULL CHECK(acked_sequence >= 0),
                    last_acked_event_id TEXT,
                    resync_token TEXT,
                    resync_through_sequence INTEGER,
                    last_completed_resync_token TEXT,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(plugin_id,task_id,subscription_hash)
                );
                CREATE INDEX IF NOT EXISTS core_resource_change_cursor_retention
                    ON core_resource_change_cursors(updated_at);
                CREATE TABLE IF NOT EXISTS core_resource_change_watermarks (
                    account_id TEXT PRIMARY KEY,
                    pruned_sequence INTEGER NOT NULL CHECK(pruned_sequence >= 0),
                    updated_at TEXT NOT NULL
                );
            """)
            cursor_columns = {row["name"] for row in db.execute(
                "PRAGMA table_info(core_resource_change_cursors)").fetchall()}
            for column, declaration in (
                    ("last_acked_event_id", "TEXT"),
                    ("resync_token", "TEXT"),
                    ("resync_through_sequence", "INTEGER")):
                if column not in cursor_columns:
                    db.execute(f"ALTER TABLE core_resource_change_cursors "
                               f"ADD COLUMN {column} {declaration}")
            if "last_completed_resync_token" not in cursor_columns:
                db.execute("ALTER TABLE core_resource_change_cursors "
                           "ADD COLUMN last_completed_resync_token TEXT")
            version = db.execute(
                "SELECT version FROM resource_registry_schema LIMIT 1").fetchone()
            if version is None or version[0] != 1:
                raise ResourceRegistryError("resource_registry_schema_unsupported")
            db.execute("INSERT OR IGNORE INTO resource_registry_providers VALUES('core',1,1,?)",
                       (_now(),))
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
                    affected_relations = tuple(row[0] for row in db.execute("""
                        SELECT DISTINCT x.id FROM core_resource_relations x
                        JOIN core_resources s ON s.id=x.source_id
                        JOIN core_resources t ON t.id=x.target_id
                        WHERE x.status='active' AND (
                            (x.provider_id=? AND x.provider_epoch=?) OR
                            (s.provider_id=? AND s.provider_epoch=?) OR
                            (t.provider_id=? AND t.provider_epoch=?))
                        ORDER BY x.id""",
                        (plugin_id, epoch, plugin_id, epoch, plugin_id, epoch)).fetchall())
                    db.execute("UPDATE core_resources SET status='unavailable',revision=revision+1,updated_at=? "
                               "WHERE provider_id=? AND provider_epoch=? AND status IN ('active','stale')",
                               (now, plugin_id, epoch))
                    db.execute("UPDATE core_resource_relations SET status='unavailable',revision=revision+1,updated_at=? "
                               "WHERE provider_id=? AND provider_epoch=? AND status='active'",
                               (now, plugin_id, epoch))
                    for relation_id in affected_relations:
                        joined = db.execute("""SELECT x.*,s.resource_type AS source_type,
                            s.revision AS source_revision,t.resource_type AS target_type,
                            t.revision AS target_revision FROM core_resource_relations x
                            JOIN core_resources s ON s.id=x.source_id
                            JOIN core_resources t ON t.id=x.target_id WHERE x.id=?""",
                            (relation_id,)).fetchone()
                        source = {"id": joined["source_id"],
                                  "resource_type": joined["source_type"],
                                  "revision": joined["source_revision"]}
                        target = {"id": joined["target_id"],
                                  "resource_type": joined["target_type"],
                                  "revision": joined["target_revision"]}
                        _record_resource_change(db, "core.resource.revoked", joined,
                                                source, target,
                                                "provider_unavailable", producer_id="core")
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
    def _resource(row, *, include_external_ref=False):
        return Resource(
            id=row["id"], type=row["resource_type"], account_id=row["account_id"],
            provider_id=row["provider_id"], service_id=row["service_id"],
            status=row["status"],
            metadata=MappingProxyType(json.loads(row["metadata_json"])),
            revision=row["revision"], last_validated_at=row["last_validated_at"],
            external_ref=row["external_ref"] if include_external_ref else None)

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
                    self._audit(db, "core", account_id, "resource.core_server_indexed", resource_id)
                else:
                    changed = row["metadata_json"] != metadata or row["status"] != "active"
                    db.execute("UPDATE core_resources SET metadata_json=?,status='active',"
                               "revision=revision+?,last_validated_at=?,updated_at=? WHERE id=?",
                               (metadata, int(changed), now, now, resource_id))
                    if changed:
                        self._audit(db, "core", account_id, "resource.core_server_refreshed", resource_id)
                        _record_related_resource_changes(
                            db, resource_id, "core.resource.updated", "core")
            for resource_id, row in existing.items():
                db.execute("UPDATE core_resources SET status='unavailable',revision=revision+1,"
                           "updated_at=? WHERE id=?", (now, resource_id))
                affected_relations = tuple(item[0] for item in db.execute(
                    "SELECT id FROM core_resource_relations WHERE status='active' "
                    "AND (source_id=? OR target_id=?) ORDER BY id",
                    (resource_id, resource_id)).fetchall())
                db.execute("UPDATE core_resource_relations SET status='unavailable',revision=revision+1,"
                           "updated_at=? WHERE (source_id=? OR target_id=?) AND status='active'",
                           (now, resource_id, resource_id))
                for relation_id in affected_relations:
                    joined = db.execute("""SELECT x.*,s.resource_type AS source_type,
                        s.revision AS source_revision,t.resource_type AS target_type,
                        t.revision AS target_revision FROM core_resource_relations x
                        JOIN core_resources s ON s.id=x.source_id
                        JOIN core_resources t ON t.id=x.target_id WHERE x.id=?""",
                        (relation_id,)).fetchone()
                    source = {"id": joined["source_id"],
                              "resource_type": joined["source_type"],
                              "revision": joined["source_revision"]}
                    target = {"id": joined["target_id"],
                              "resource_type": joined["target_type"],
                              "revision": joined["target_revision"]}
                    _record_resource_change(db, "core.resource.revoked", joined,
                                            source, target,
                                            "provider_unavailable", producer_id="core")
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
                "provider_id": row["provider_id"], "service_id": row["service_id"],
                "status": row["status"],
                "label": _admin_display_label(row["resource_type"],
                    json.loads(row["metadata_json"]), row["id"]),
                "provider_active": bool(row["provider_active"]),
                "provider_epoch_current": row["provider_epoch"] == row["current_epoch"],
            } for row in db.execute("""SELECT r.id,r.resource_type,r.provider_id,r.service_id,
                    r.provider_epoch,r.status,r.metadata_json,p.active AS provider_active,
                    p.epoch AS current_epoch
                FROM core_resources r LEFT JOIN resource_registry_providers p
                  ON p.plugin_id=r.provider_id
                WHERE r.account_id=? ORDER BY r.resource_type,r.provider_id,r.id""",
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
                                 "JOIN resource_registry_providers p ON p.plugin_id=r.provider_id "
                                 "WHERE r.id=? AND r.account_id=? AND r.provider_id=? "
                                 "AND r.service_id=? AND r.resource_type=? AND r.status='active' "
                                 "AND p.active=1 AND r.provider_epoch=p.epoch",
                                 (resource_id, account_id, plugin_id, service_id,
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

    def register(self, account_id, service_id, resource_type, external_ref, metadata):
        account_id = _text(account_id, "account_id", 64)
        service_id = _text(service_id, "service_id", 64)
        external_ref = _text(external_ref, "external_ref", 255)
        declaration = self._resource_types.get(resource_type)
        if declaration is None:
            raise ResourceRegistryDenied("resource_type_not_declared")
        epoch = self._epoch()
        if self._store._service_is_active(account_id, service_id, self.plugin_id) is not True:
            raise ResourceRegistryDenied("service_not_owned_or_active")
        encoded = _metadata(metadata, declaration["metadata"])
        now, db = _now(), self._store._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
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
                self._store._audit(db, self.plugin_id, account_id,
                                   "resource.registered", resource_id)
            else:
                resource_id = row["id"]
                changed = any((row["service_id"] != service_id,
                               row["metadata_json"] != encoded,
                               row["status"] != "active"))
                revision = row["revision"] + int(changed)
                db.execute("UPDATE core_resources SET service_id=?,status='active',metadata_json=?,"
                           "revision=?,last_validated_at=?,updated_at=? WHERE id=?",
                           (service_id, encoded, revision, now, now, resource_id))
                if changed:
                    _record_related_resource_changes(
                        db, resource_id, "core.resource.updated", self.plugin_id)
                self._store._audit(db, self.plugin_id, account_id,
                                   "resource.validated", resource_id)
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
                revoked_relations = ()
                if updated_status == "revoked" and row["status"] != "revoked":
                    revoked_relations = tuple(item[0] for item in db.execute(
                        "SELECT id FROM core_resource_relations WHERE status='active' "
                        "AND (source_id=? OR target_id=?) ORDER BY id",
                        (resource_id, resource_id)).fetchall())
                db.execute("UPDATE core_resources SET service_id=?,status=?,metadata_json=?,revision=revision+1,"
                           "last_validated_at=?,updated_at=? WHERE id=?",
                           (updated_service, updated_status, encoded, now, now, resource_id))
                for relation_id in revoked_relations:
                    joined = db.execute("""SELECT x.*,s.resource_type AS source_type,
                        s.revision AS source_revision,t.resource_type AS target_type,
                        t.revision AS target_revision FROM core_resource_relations x
                        JOIN core_resources s ON s.id=x.source_id
                        JOIN core_resources t ON t.id=x.target_id WHERE x.id=?""",
                        (relation_id,)).fetchone()
                    source = {"id": joined["source_id"],
                              "resource_type": joined["source_type"],
                              "revision": joined["source_revision"]}
                    target = {"id": joined["target_id"],
                              "resource_type": joined["target_type"],
                              "revision": joined["target_revision"]}
                    _record_resource_change(db, "core.resource.revoked", joined,
                                            source, target, "resource_revoked",
                                            producer_id=self.plugin_id)
                if updated_status != "revoked":
                    _record_related_resource_changes(
                        db, resource_id, "core.resource.updated", self.plugin_id)
                self._store._audit(db, self.plugin_id, row["account_id"],
                                   "resource.updated", resource_id)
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
        self._store._sync_core_servers(source_scope["account_id"])
        db = self._store._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            source = db.execute("SELECT * FROM core_resources WHERE id=? AND provider_id=? "
                                "AND provider_epoch=? AND status='active'",
                                (source_id, self.plugin_id, epoch)).fetchone()
            target = db.execute("SELECT * FROM core_resources WHERE id=? AND status='active'",
                                (target_id,)).fetchone()
            if (source is None or target is None or source["resource_type"] != relation["source_type"]
                    or target["resource_type"] != relation["target_type"]
                    or target["account_id"] != source["account_id"]
                    or not self._active_plugin(target["provider_id"])
                    or self._store._service_is_active(source["account_id"], source["service_id"], self.plugin_id) is not True
                    or self._store._service_is_active(target["account_id"], target["service_id"], target["provider_id"]) is not True):
                raise ResourceRegistryDenied("resource_relation_not_authorized")
            row = db.execute("SELECT * FROM core_resource_relations WHERE source_id=? AND relation_type=? "
                             "AND target_id=? AND provider_epoch=?",
                             (source_id, relation_type, target_id, epoch)).fetchone()
            lifecycle_change = row is None or row["status"] != "active"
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
            if lifecycle_change:
                _record_resource_change(db, "core.resource.relation.attached", result,
                                        source, target, "active",
                                        producer_id=self.plugin_id)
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
            source = db.execute("SELECT * FROM core_resources WHERE id=?",
                                (row["source_id"],)).fetchone()
            target = db.execute("SELECT * FROM core_resources WHERE id=?",
                                (row["target_id"],)).fetchone()
            db.execute("UPDATE core_resource_relations SET status='revoked',revision=revision+1,updated_at=? WHERE id=?",
                       (now, relation_id))
            updated = db.execute("SELECT * FROM core_resource_relations WHERE id=?",
                                 (relation_id,)).fetchone()
            _record_resource_change(db, "core.resource.relation.detached", updated,
                                    source, target, "detached",
                                    producer_id=self.plugin_id)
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

    def discover(self, resource_type, *, permission, context=None):
        if resource_type not in self._readable_types:
            raise ResourceRegistryDenied("resource_type_not_approved_for_discovery")
        identity, client, account_id, authorized_permission, administrative = (
            self._authorized_context(permission, context))
        self._store._sync_core_servers(account_id)
        epoch_by_provider = {}
        db = self._store._connect()
        try:
            rows = db.execute("SELECT r.*,p.epoch,p.active FROM core_resources r "
                              "JOIN resource_registry_providers p ON p.plugin_id=r.provider_id "
                              "WHERE r.account_id=? AND r.resource_type=? AND r.status='active' "
                              "ORDER BY r.id", (account_id, resource_type)).fetchall()
        finally:
            db.close()
        visible = []
        for row in rows:
            if (not row["active"] or row["epoch"] != row["provider_epoch"]
                    or not self._active_plugin(row["provider_id"])):
                continue
            if self._store._service_is_active(account_id, row["service_id"],
                                              row["provider_id"]) is not True:
                continue
            if self._authorize(identity, client, authorized_permission,
                               row["id"], resource_type,
                               administrative=administrative):
                visible.append(self._store._resource(row))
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
            row = db.execute("SELECT r.*,p.epoch,p.active FROM core_resources r "
                             "JOIN resource_registry_providers p ON p.plugin_id=r.provider_id "
                             "WHERE r.id=? AND r.account_id=? AND r.status='active'",
                             (resource_id, account_id)).fetchone()
        finally:
            db.close()
        if (row is None or row["resource_type"] not in self._readable_types
                or not row["active"] or row["epoch"] != row["provider_epoch"]
                or not self._active_plugin(row["provider_id"])
                or self._store._service_is_active(account_id, row["service_id"],
                                                  row["provider_id"]) is not True
                or not self._authorize(identity, client, authorized_permission, resource_id,
                                       row["resource_type"],
                                       administrative=administrative)):
            self._read_audit(account_id, "resource", authorized_permission, 0,
                             administrative=administrative)
            return None
        self._read_audit(account_id, row["resource_type"], authorized_permission, 1,
                         administrative=administrative)
        return self._store._resource(row)

    def related(self, resource_id, relation_type, *, permission, context=None):
        resource_id = _text(resource_id, "resource_id", 64)
        identity, client, account_id, authorized_permission, administrative = (
            self._authorized_context(permission, context))
        if relation_type not in self._readable_relations:
            raise ResourceRegistryDenied("relation_type_not_approved_for_discovery")
        self._store._sync_core_servers(account_id)
        db = self._store._connect()
        try:
            source = db.execute("SELECT * FROM core_resources WHERE id=? AND account_id=? AND status='active'",
                                (resource_id, account_id)).fetchone()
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
                    or self._store._service_is_active(account_id, source["service_id"],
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
            rows = db.execute("SELECT t.*,p.epoch,p.active FROM core_resource_relations x "
                              "JOIN core_resources t ON t.id=x.target_id "
                              "JOIN resource_registry_providers p ON p.plugin_id=t.provider_id "
                              "WHERE x.source_id=? AND x.relation_type=? AND x.account_id=? "
                              "AND x.status='active' AND t.status='active'",
                              (resource_id, relation_type, account_id)).fetchall()
        finally:
            db.close()
        visible = []
        for row in rows:
            if (not row["active"] or row["epoch"] != row["provider_epoch"]
                    or row["resource_type"] not in self._readable_types
                    or not self._active_plugin(row["provider_id"])
                    or self._store._service_is_active(account_id, row["service_id"], row["provider_id"]) is not True):
                continue
            if self._authorize(identity, client, authorized_permission,
                               row["id"], row["resource_type"],
                               administrative=administrative):
                visible.append(self._store._resource(row))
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

