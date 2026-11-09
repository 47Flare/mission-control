"""Host-owned durable desired state for optional Core plugins.

This store records configuration for a future composition. It never imports,
installs, starts, stops, or mutates a live PluginManager.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from types import MappingProxyType
from typing import Mapping


class PluginStateError(RuntimeError):
    """Base class for safe desired-state failures."""


class PluginStateConflict(PluginStateError):
    """A revision or idempotency key conflicts with current state."""


class PluginStateValidationError(PluginStateError):
    """A desired state violates the host's plugin catalog/dependencies."""


@dataclass(frozen=True)
class PluginDesiredState:
    plugin_id: str
    enabled: bool
    revision: int
    updated_at: str | None = None


@dataclass(frozen=True)
class PluginStateChange:
    state: PluginDesiredState
    changed: bool
    event_id: int | None = None


@dataclass(frozen=True)
class PluginStateSnapshot:
    revision: int
    desired: Mapping[str, bool]
    catalog_ids: tuple[str, ...]


def _identifier(value, field, max_length=128):
    if (not isinstance(value, str) or not value or len(value) > max_length
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]*", value)):
        raise PluginStateValidationError(f"invalid {field}")
    return value


class SQLitePluginStateStore:
    """SQLite store whose path and schema creation are explicitly host-owned.

    Construction performs no filesystem or database operation. The host must
    call ``initialize_schema`` against a dedicated synthetic/lab path.
    """

    def __init__(self, path: str | Path):
        if path is None or str(path).strip() in ("", ":memory:"):
            raise ValueError("an explicit persistent plugin-state SQLite path is required")
        self.path = Path(path).expanduser().resolve()

    def _connect(self):
        db = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    @contextmanager
    def _database(self):
        with closing(self._connect()) as db:
            try:
                yield db
                db.commit()
            except Exception:
                db.rollback()
                raise

    def initialize_schema(self):
        """Explicitly create the dedicated store schema; never called implicitly."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._database() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS plugin_desired_state (
                    plugin_id TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
                    revision INTEGER NOT NULL CHECK (revision >= 1),
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS plugin_state_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    plugin_id TEXT NOT NULL,
                    action TEXT NOT NULL CHECK (action IN ('enable', 'disable')),
                    previous_enabled INTEGER NOT NULL CHECK (previous_enabled IN (0, 1)),
                    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
                    revision INTEGER NOT NULL,
                    actor_id TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    plugin_version TEXT NOT NULL DEFAULT '',
                    result TEXT NOT NULL DEFAULT 'pending'
                        CHECK (result IN ('pending', 'applied', 'failed')),
                    applied_enabled INTEGER CHECK (applied_enabled IN (0, 1)),
                    error_code TEXT CHECK (error_code IS NULL OR error_code IN
                        ('plugin_not_enabled', 'plugin_still_enabled'))
                );
                CREATE TABLE IF NOT EXISTS plugin_state_meta (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    revision INTEGER NOT NULL CHECK (revision >= 0)
                );
                INSERT OR IGNORE INTO plugin_state_meta(singleton, revision) VALUES (1, 0);
                CREATE TABLE IF NOT EXISTS plugin_applied_state (
                    plugin_id TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
                    applied_revision INTEGER NOT NULL CHECK (applied_revision >= 0),
                    composition_id TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
            """)
            columns = {row["name"] for row in db.execute(
                "PRAGMA table_info(plugin_state_events)")}
            migrations = {
                "plugin_version": "TEXT NOT NULL DEFAULT ''",
                "result": "TEXT NOT NULL DEFAULT 'pending' CHECK (result IN ('pending', 'applied', 'failed'))",
                "applied_enabled": "INTEGER CHECK (applied_enabled IN (0, 1))",
                "error_code": "TEXT CHECK (error_code IS NULL OR error_code IN ('plugin_not_enabled', 'plugin_still_enabled'))",
            }
            for name, definition in migrations.items():
                if name not in columns:
                    db.execute(f"ALTER TABLE plugin_state_events ADD COLUMN {name} {definition}")

    def get(self, plugin_id: str) -> PluginDesiredState:
        plugin_id = _identifier(plugin_id, "plugin ID", 63)
        with self._database() as db:
            row = db.execute("SELECT * FROM plugin_desired_state WHERE plugin_id = ?",
                             (plugin_id,)).fetchone()
        if row is None:
            return PluginDesiredState(plugin_id, False, 0, None)
        return PluginDesiredState(plugin_id, bool(row["enabled"]), row["revision"],
                                  row["updated_at"])

    def list(self) -> tuple[PluginDesiredState, ...]:
        with self._database() as db:
            rows = db.execute("SELECT * FROM plugin_desired_state ORDER BY plugin_id").fetchall()
        return tuple(PluginDesiredState(row["plugin_id"], bool(row["enabled"]),
                                        row["revision"], row["updated_at"])
                     for row in rows)

    def snapshot(self, catalog_ids: tuple[str, ...] | list[str], *, default_enabled=()) -> PluginStateSnapshot:
        """Capture desired state and its global revision for fresh app composition.

        Defaults preserve host-configured enabled plugins until an administrator
        has persisted an explicit desired-state row for that plugin.
        """
        catalog = tuple(_identifier(name, "plugin ID", 63) for name in catalog_ids)
        if len(set(catalog)) != len(catalog):
            raise PluginStateValidationError("host catalog contains duplicate plugin IDs")
        if isinstance(default_enabled, (str, bytes)):
            raise PluginStateValidationError("default enabled plugins must be a collection of IDs")
        defaults = frozenset(_identifier(name, "default plugin ID", 63)
                             for name in default_enabled)
        if not defaults.issubset(catalog):
            raise PluginStateValidationError("default enabled plugins must belong to the host catalog")
        with self._database() as db:
            db.execute("BEGIN")
            revision = db.execute("SELECT revision FROM plugin_state_meta WHERE singleton=1").fetchone()[0]
            rows = db.execute("SELECT plugin_id, enabled FROM plugin_desired_state").fetchall()
        known = set(catalog)
        stored = {row["plugin_id"]: bool(row["enabled"])
                  for row in rows if row["plugin_id"] in known}
        return PluginStateSnapshot(revision, MappingProxyType(
            {name: stored.get(name, name in defaults) for name in catalog}), catalog)

    def applied(self, plugin_id: str):
        plugin_id = _identifier(plugin_id, "plugin ID", 63)
        with self._database() as db:
            row = db.execute("SELECT * FROM plugin_applied_state WHERE plugin_id = ?",
                             (plugin_id,)).fetchone()
        if row is None:
            return None
        return {"enabled": bool(row["enabled"]), "revision": row["applied_revision"],
                "composition_id": row["composition_id"], "updated_at": row["updated_at"]}

    def record_applied_snapshot(self, snapshot: PluginStateSnapshot,
                                actual_manager_states: Mapping[str, str],
                                composition_id: str) -> bool:
        """CAS-record a successfully built composition; false means stale snapshot."""
        composition_id = _identifier(composition_id, "composition ID")
        if (not isinstance(snapshot, PluginStateSnapshot) or type(snapshot.revision) is not int
                or snapshot.revision < 0 or not isinstance(actual_manager_states, Mapping)
                or not isinstance(snapshot.catalog_ids, tuple)
                or len(set(snapshot.catalog_ids)) != len(snapshot.catalog_ids)):
            raise PluginStateValidationError("invalid composition snapshot")
        catalog = tuple(_identifier(name, "plugin ID", 63) for name in snapshot.catalog_ids)
        if set(actual_manager_states) != set(catalog):
            raise PluginStateValidationError("manager state must cover the complete host catalog")
        if any(value not in {"enabled", "disabled", "missing"} for value in actual_manager_states.values()):
            raise PluginStateValidationError("manager returned an unknown plugin state")
        now_sql = "strftime('%Y-%m-%dT%H:%M:%fZ','now')"
        with self._database() as db:
            db.execute("BEGIN IMMEDIATE")
            current_revision = db.execute("SELECT revision FROM plugin_state_meta WHERE singleton=1").fetchone()[0]
            if current_revision != snapshot.revision:
                return False
            for plugin_id in catalog:
                enabled = actual_manager_states[plugin_id] == "enabled"
                desired_enabled = snapshot.desired[plugin_id]
                result = "applied" if enabled == desired_enabled else "failed"
                error_code = None if result == "applied" else (
                    "plugin_not_enabled" if desired_enabled else "plugin_still_enabled")
                state_row = db.execute(
                    "SELECT revision FROM plugin_desired_state WHERE plugin_id = ?",
                    (plugin_id,)).fetchone()
                plugin_revision = state_row["revision"] if state_row else 0
                db.execute(f"""INSERT INTO plugin_applied_state(plugin_id, enabled, applied_revision,
                    composition_id, updated_at) VALUES (?, ?, ?, ?, {now_sql})
                    ON CONFLICT(plugin_id) DO UPDATE SET enabled=excluded.enabled,
                    applied_revision=excluded.applied_revision,
                    composition_id=excluded.composition_id, updated_at=excluded.updated_at""",
                           (plugin_id, int(enabled), plugin_revision, composition_id))
                if plugin_revision:
                    db.execute("""UPDATE plugin_state_events SET result = ?, applied_enabled = ?,
                        error_code = ? WHERE plugin_id = ? AND revision = ?""",
                               (result, int(enabled), error_code, plugin_id, plugin_revision))
            return True

    def history(self, *, limit=100, plugin_id=None) -> tuple[dict, ...]:
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("history limit must be between 1 and 500")
        if plugin_id is not None:
            plugin_id = _identifier(plugin_id, "plugin ID", 63)
        with self._database() as db:
            query = """SELECT event_id, plugin_id, action, previous_enabled,
                enabled, revision, actor_id, request_id, created_at, plugin_version,
                result, applied_enabled, error_code FROM plugin_state_events"""
            parameters = (limit,)
            if plugin_id is not None:
                query += " WHERE plugin_id = ?"
                parameters = (plugin_id, limit)
            query += " ORDER BY event_id DESC LIMIT ?"
            rows = db.execute(query, parameters).fetchall()
        return tuple({"event_id": row["event_id"], "plugin_id": row["plugin_id"],
                      "action": row["action"], "previous_enabled": bool(row["previous_enabled"]),
                      "enabled": bool(row["enabled"]), "revision": row["revision"],
                      "actor_id": row["actor_id"], "request_id": row["request_id"],
                      "created_at": row["created_at"], "plugin_version": row["plugin_version"],
                      "result": row["result"],
                      "applied_enabled": (None if row["applied_enabled"] is None
                                          else bool(row["applied_enabled"])),
                      "error_code": row["error_code"]} for row in rows)

    def request_state(self, *, plugin_id: str, enabled: bool, expected_revision: int,
                      idempotency_key: str, actor_id: str, request_id: str,
                      dependencies: Mapping[str, tuple[str, ...]], default_enabled=(),
                      plugin_version=""):
        """Atomically validate dependencies, compare revision, update and audit."""
        plugin_id = _identifier(plugin_id, "plugin ID", 63)
        actor_id = _identifier(actor_id, "actor ID")
        request_id = _identifier(request_id, "request ID")
        idempotency_key = _identifier(idempotency_key, "idempotency key")
        if type(enabled) is not bool or type(expected_revision) is not int or expected_revision < 0:
            raise PluginStateValidationError("invalid desired state or revision")
        if (not isinstance(plugin_version, str) or len(plugin_version) > 64
                or (plugin_version and not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}", plugin_version))):
            raise PluginStateValidationError("invalid plugin version")
        if not isinstance(dependencies, Mapping) or plugin_id not in dependencies:
            raise PluginStateValidationError("plugin is not in the host catalog")
        catalog = {}
        for name, deps in dependencies.items():
            name = _identifier(name, "catalog plugin ID", 63)
            if not isinstance(deps, (tuple, list)):
                raise PluginStateValidationError("host catalog dependencies must be sequences")
            normalized = tuple(_identifier(dep, "dependency plugin ID", 63) for dep in deps)
            if len(set(normalized)) != len(normalized) or name in normalized:
                raise PluginStateValidationError("host catalog contains invalid dependencies")
            catalog[name] = normalized
        if any(dep not in catalog for deps in catalog.values() for dep in deps):
            raise PluginStateValidationError("host catalog contains an unknown dependency")
        if isinstance(default_enabled, (str, bytes)):
            raise PluginStateValidationError("default enabled plugins must be a collection of IDs")
        defaults = frozenset(_identifier(name, "default plugin ID", 63)
                             for name in default_enabled)
        if not defaults.issubset(catalog):
            raise PluginStateValidationError("default enabled plugins must belong to the host catalog")
        visiting, visited = set(), set()

        def visit(name):
            if name in visiting:
                raise PluginStateValidationError("host catalog contains a dependency cycle")
            if name in visited:
                return
            visiting.add(name)
            for dependency in catalog[name]:
                visit(dependency)
            visiting.remove(name)
            visited.add(name)

        for name in catalog:
            visit(name)
        now_sql = "strftime('%Y-%m-%dT%H:%M:%fZ','now')"
        with self._database() as db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT * FROM plugin_state_events WHERE idempotency_key = ?",
                               (idempotency_key,)).fetchone()
            if prior is not None:
                same = (prior["plugin_id"] == plugin_id and bool(prior["enabled"]) == enabled
                        and prior["revision"] - 1 == expected_revision
                        and prior["plugin_version"] == plugin_version
                        and prior["actor_id"] == actor_id and prior["request_id"] == request_id)
                if not same:
                    raise PluginStateConflict("idempotency key was used for another request")
                state = PluginDesiredState(plugin_id, bool(prior["enabled"]), prior["revision"],
                                           prior["created_at"])
                return PluginStateChange(state, False, prior["event_id"])

            row = db.execute("SELECT * FROM plugin_desired_state WHERE plugin_id = ?",
                             (plugin_id,)).fetchone()
            old_enabled, revision = ((bool(row["enabled"]), row["revision"]) if row
                                     else (plugin_id in defaults, 0))
            if revision != expected_revision:
                raise PluginStateConflict("plugin desired-state revision changed")
            current = {name: name in defaults for name in catalog}
            current.update({item["plugin_id"]: bool(item["enabled"])
                            for item in db.execute(
                                "SELECT plugin_id, enabled FROM plugin_desired_state")})
            if enabled:
                missing = [dep for dep in catalog[plugin_id] if not current.get(dep, False)]
                if missing:
                    raise PluginStateValidationError("plugin dependencies must be enabled first")
            else:
                dependents = [name for name, deps in catalog.items()
                              if name != plugin_id and current.get(name, False)
                              and plugin_id in deps]
                if dependents:
                    raise PluginStateValidationError("enabled dependent plugins must be disabled first")
            if old_enabled == enabled and row is not None:
                return PluginStateChange(PluginDesiredState(plugin_id, enabled, revision,
                                                             row["updated_at"] if row else None), False)
            next_revision = revision + 1
            db.execute(f"""INSERT INTO plugin_desired_state(plugin_id, enabled, revision, updated_at)
                VALUES (?, ?, ?, {now_sql}) ON CONFLICT(plugin_id) DO UPDATE SET
                enabled=excluded.enabled, revision=excluded.revision, updated_at=excluded.updated_at""",
                       (plugin_id, int(enabled), next_revision))
            db.execute("UPDATE plugin_state_meta SET revision = revision + 1 WHERE singleton = 1")
            db.execute(f"""INSERT INTO plugin_state_events(plugin_id, action, previous_enabled,
                enabled, revision, actor_id, request_id, idempotency_key, created_at, plugin_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, {now_sql}, ?)""",
                       (plugin_id, "enable" if enabled else "disable", int(old_enabled),
                        int(enabled), next_revision, actor_id, request_id, idempotency_key,
                        plugin_version))
            event_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
            state_row = db.execute("SELECT * FROM plugin_desired_state WHERE plugin_id = ?",
                                   (plugin_id,)).fetchone()
            return PluginStateChange(PluginDesiredState(plugin_id, enabled, next_revision,
                                                         state_row["updated_at"]), True, event_id)


def desired_enabled_plugins(store: SQLitePluginStateStore,
                             catalog_ids: tuple[str, ...] | list[str]) -> frozenset[str]:
    """Snapshot for a fresh composition; caller still supplies trusted sources/catalog."""
    known = frozenset(catalog_ids)
    return frozenset(state.plugin_id for state in store.list()
                     if state.plugin_id in known and state.enabled)
