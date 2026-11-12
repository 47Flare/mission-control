"""Typed, scoped Core configuration contracts and SQLite persistence."""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import json
import hashlib
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from .secret_store import SecretStore
from .contracts import (AuthorizationDecision, AuthorizationRequest, ClientContext,
                        CoreServices, Identity)


_PLUGIN = re.compile(r"[a-z][a-z0-9_-]{0,62}\Z")
_KEY = re.compile(r"[a-z][a-z0-9_.-]{0,79}\Z")
_SCOPE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}\Z")
_HOST = re.compile(r"(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\Z")
_SCOPES = {"core", "plugin", "account", "user"}
_TYPES = {"text", "number", "boolean", "select", "url", "hostname",
          "port", "secret", "resource_ref", "service_ref"}


class ConfigurationError(ValueError):
    """A declarative setting or supplied value is outside the host contract."""


class ConfigurationConflict(RuntimeError):
    """The scope revision changed since the caller's read."""


@dataclass(frozen=True)
class ConfigurationField:
    key: str
    field_type: str
    scopes: tuple[str, ...]
    required: bool = False
    default: Any = None
    minimum: float | None = None
    maximum: float | None = None
    options: tuple[str, ...] = ()
    pattern: str | None = None
    label: Mapping[str, str] | None = None
    help_text: Mapping[str, str] | None = None

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ConfigurationField":
        allowed = {"key", "type", "scopes", "required", "default", "minimum",
                   "maximum", "options", "pattern", "label", "help"}
        if not isinstance(value, Mapping) or set(value) - allowed:
            raise ConfigurationError("configuration field has unknown properties")
        key, kind, scopes = value.get("key"), value.get("type"), value.get("scopes")
        if not isinstance(key, str) or _KEY.fullmatch(key) is None:
            raise ConfigurationError("configuration key is invalid")
        if kind not in _TYPES:
            raise ConfigurationError("configuration type is unsupported")
        if (not isinstance(scopes, list) or not scopes or len(set(scopes)) != len(scopes)
                or any(scope not in _SCOPES for scope in scopes)):
            raise ConfigurationError("configuration scopes are invalid")
        if type(value.get("required", False)) is not bool:
            raise ConfigurationError("configuration required flag is invalid")
        options = value.get("options", [])
        if (not isinstance(options, list) or len(options) > 100
                or any(not isinstance(item, str) or not item or len(item) > 100
                       for item in options) or len(set(options)) != len(options)):
            raise ConfigurationError("configuration options are invalid")
        pattern = value.get("pattern")
        if pattern is not None:
            if not isinstance(pattern, str) or len(pattern) > 256:
                raise ConfigurationError("configuration pattern is invalid")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ConfigurationError("configuration pattern is invalid") from exc
        if kind == "select" and not options:
            raise ConfigurationError("select configuration requires options")
        if kind != "select" and options:
            raise ConfigurationError("only select configuration accepts options")
        if kind == "secret" and value.get("default") is not None:
            raise ConfigurationError("secret settings cannot declare defaults")
        for field in ("label", "help"):
            mapping = value.get(field)
            if mapping is not None and (not isinstance(mapping, Mapping)
                    or set(mapping) != {"pt", "en"}
                    or any(not isinstance(text, str) or len(text) > 200
                           for text in mapping.values())):
                raise ConfigurationError(f"configuration {field} must be PT/EN")
        minimum, maximum = value.get("minimum"), value.get("maximum")
        if (minimum is not None and (isinstance(minimum, bool) or not isinstance(minimum, (int, float)))
                or maximum is not None and (isinstance(maximum, bool) or not isinstance(maximum, (int, float)))
                or minimum is not None and maximum is not None and minimum > maximum):
            raise ConfigurationError("configuration range is invalid")
        field = cls(key=key, field_type=kind, scopes=tuple(scopes),
                    required=value.get("required", False), default=value.get("default"),
                    minimum=minimum, maximum=maximum, options=tuple(options),
                    pattern=pattern, label=value.get("label"), help_text=value.get("help"))
        if field.default is not None:
            field.validate(field.default)
        return field

    def validate(self, value: Any) -> Any:
        if self.field_type == "text":
            if not isinstance(value, str) or len(value) > 4096:
                raise ConfigurationError("text setting is invalid")
            if self.required and not value.strip():
                raise ConfigurationError("text setting is required")
            if self.pattern and re.fullmatch(self.pattern, value) is None:
                raise ConfigurationError("text setting does not match its declared format")
        elif self.field_type == "number":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ConfigurationError("number setting is invalid")
            if self.minimum is not None and value < self.minimum:
                raise ConfigurationError("number setting is below its minimum")
            if self.maximum is not None and value > self.maximum:
                raise ConfigurationError("number setting is above its maximum")
        elif self.field_type == "boolean":
            if type(value) is not bool:
                raise ConfigurationError("boolean setting is invalid")
        elif self.field_type == "select":
            if not isinstance(value, str) or value not in self.options:
                raise ConfigurationError("selection is invalid")
        elif self.field_type == "port":
            if type(value) is not int or not 1 <= value <= 65535:
                raise ConfigurationError("port is invalid")
        elif self.field_type == "hostname":
            if not isinstance(value, str) or _HOST.fullmatch(value.rstrip(".")) is None:
                raise ConfigurationError("hostname is invalid")
        elif self.field_type == "url":
            if not isinstance(value, str) or len(value) > 2048:
                raise ConfigurationError("URL is invalid")
            parsed = urlsplit(value)
            if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                    or parsed.username or parsed.password or parsed.fragment):
                raise ConfigurationError("URL is invalid")
        elif self.field_type in {"resource_ref", "service_ref"}:
            if not isinstance(value, str) or _SCOPE_ID.fullmatch(value) is None:
                raise ConfigurationError("resource reference is invalid")
        elif self.field_type == "secret":
            if not isinstance(value, str) or not value.startswith("sec_"):
                raise ConfigurationError("secret must be an opaque Secret Store reference")
        return value


@dataclass(frozen=True)
class ConfigurationSchema:
    plugin_id: str
    version: int
    fields: tuple[ConfigurationField, ...]

    @classmethod
    def from_mapping(cls, plugin_id: str, version: int,
                     value: Mapping[str, Any]) -> "ConfigurationSchema":
        if not isinstance(plugin_id, str) or _PLUGIN.fullmatch(plugin_id) is None:
            raise ConfigurationError("configuration plugin ID is invalid")
        if type(version) is not int or version < 1:
            raise ConfigurationError("configuration schema version is invalid")
        if not isinstance(value, Mapping) or set(value) != {"version", "fields"}:
            raise ConfigurationError("configuration schema has invalid shape")
        if value["version"] != version or not isinstance(value["fields"], list):
            raise ConfigurationError("configuration schema version is inconsistent")
        fields = tuple(ConfigurationField.from_mapping(item) for item in value["fields"])
        if len({item.key for item in fields}) != len(fields):
            raise ConfigurationError("configuration keys must be unique")
        return cls(plugin_id, version, fields)


class CoreSettingsStore:
    """Explicitly initialized settings schema with scoped revisions and audit."""
    schema_version = 2

    def __init__(self, database: str | Path, secret_store: SecretStore | None = None):
        path = Path(database).expanduser()
        if not path.is_absolute() or path.is_symlink():
            raise ValueError("settings database must be an absolute non-symlink path")
        self.database = path.resolve(strict=False)
        self.secret_store = secret_store

    def _connect(self):
        db = sqlite3.connect(str(self.database), timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def initialize_schema(self) -> None:
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("""CREATE TABLE IF NOT EXISTS core_settings_schema (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL)""")
                row = db.execute("SELECT version FROM core_settings_schema WHERE singleton=1").fetchone()
                if row and row["version"] not in {1, self.schema_version}:
                    raise ConfigurationError("settings schema version is unsupported")
                db.execute("""CREATE TABLE IF NOT EXISTS core_setting_scopes (
                    plugin_id TEXT NOT NULL, scope TEXT NOT NULL,
                    scope_id TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>=0),
                    updated_at TEXT NOT NULL, PRIMARY KEY(plugin_id,scope,scope_id))""")
                db.execute("""CREATE TABLE IF NOT EXISTS core_setting_values (
                    plugin_id TEXT NOT NULL, scope TEXT NOT NULL,
                    scope_id TEXT NOT NULL, setting_key TEXT NOT NULL,
                    value_json TEXT NOT NULL, updated_at TEXT NOT NULL,
                    PRIMARY KEY(plugin_id,scope,scope_id,setting_key),
                    FOREIGN KEY(plugin_id,scope,scope_id)
                      REFERENCES core_setting_scopes(plugin_id,scope,scope_id) ON DELETE CASCADE)""")
                db.execute("""CREATE TABLE IF NOT EXISTS core_settings_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at TEXT NOT NULL,
                    actor_ref TEXT NOT NULL, plugin_id TEXT NOT NULL, scope TEXT NOT NULL,
                    scope_id TEXT NOT NULL, setting_key TEXT NOT NULL,
                    action TEXT NOT NULL CHECK(action IN ('created','updated','removed')),
                    revision INTEGER NOT NULL)""")
                db.execute("""CREATE TABLE IF NOT EXISTS core_setting_definitions (
                    plugin_id TEXT PRIMARY KEY, schema_version INTEGER NOT NULL,
                    schema_hash TEXT NOT NULL, updated_at TEXT NOT NULL)""")
                if row is None:
                    db.execute("INSERT INTO core_settings_schema(singleton,version) VALUES(1,?)",
                               (self.schema_version,))
                elif row["version"] == 1:
                    db.execute("UPDATE core_settings_schema SET version=? WHERE singleton=1",
                               (self.schema_version,))
                db.commit()
            except Exception:
                db.rollback()
                raise

    def verify_schema(self) -> None:
        """Read-only schema gate; never creates or upgrades a settings database."""
        with closing(self._connect()) as db:
            try:
                row = db.execute("SELECT version FROM core_settings_schema WHERE singleton=1").fetchone()
            except sqlite3.Error as exc:
                raise ConfigurationError("settings schema is unavailable") from exc
            if row is None or row["version"] != self.schema_version:
                raise ConfigurationError("settings schema is unsupported")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise ConfigurationError("settings schema integrity check failed")

    @staticmethod
    def _schema_hash(schema: ConfigurationSchema) -> str:
        payload = {"version": schema.version, "fields": [{
            "key": field.key, "type": field.field_type, "scopes": list(field.scopes),
            "required": field.required, "default": field.default,
            "minimum": field.minimum, "maximum": field.maximum,
            "options": list(field.options), "pattern": field.pattern,
            "label": dict(field.label) if field.label is not None else None,
            "help": dict(field.help_text) if field.help_text is not None else None,
        } for field in schema.fields]}
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def register_schema(self, schema: ConfigurationSchema) -> None:
        """Explicitly register a host-approved schema; never called by a read."""
        if not isinstance(schema, ConfigurationSchema):
            raise TypeError("a validated configuration schema is required")
        digest = self._schema_hash(schema)
        now = self._now()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                state = db.execute("SELECT version FROM core_settings_schema WHERE singleton=1").fetchone()
                if state is None or state["version"] != self.schema_version:
                    raise ConfigurationError("settings schema must be initialized before registration")
                row = db.execute("SELECT schema_version,schema_hash FROM core_setting_definitions WHERE plugin_id=?",
                                 (schema.plugin_id,)).fetchone()
                if row is not None:
                    if schema.version < row["schema_version"]:
                        raise ConfigurationError("configuration schema downgrade is not permitted")
                    if schema.version == row["schema_version"] and digest != row["schema_hash"]:
                        raise ConfigurationError("configuration schema changed without a version increase")
                    if schema.version > row["schema_version"]:
                        self._validate_schema_upgrade_data(db, schema)
                db.execute("""INSERT INTO core_setting_definitions VALUES(?,?,?,?)
                    ON CONFLICT(plugin_id) DO UPDATE SET schema_version=excluded.schema_version,
                    schema_hash=excluded.schema_hash,updated_at=excluded.updated_at""",
                    (schema.plugin_id, schema.version, digest, now))
                db.commit()
            except Exception:
                db.rollback()
                raise

    @staticmethod
    def _validate_schema_upgrade_data(db, schema: ConfigurationSchema) -> None:
        """Refuse a schema version bump that would orphan or invalidate stored values."""
        fields = {field.key: field for field in schema.fields}
        rows = db.execute("""SELECT scope,setting_key,value_json
            FROM core_setting_values WHERE plugin_id=?""", (schema.plugin_id,)).fetchall()
        for row in rows:
            field = fields.get(row["setting_key"])
            if field is None or row["scope"] not in field.scopes:
                raise ConfigurationError(
                    "configuration schema upgrade would orphan stored values")
            try:
                value = json.loads(row["value_json"])
                field.validate(value)
            except (TypeError, ValueError, json.JSONDecodeError) as exc:
                raise ConfigurationError(
                    "configuration schema upgrade is incompatible with stored values") from exc

    def verify_registered_schema(self, schema: ConfigurationSchema) -> None:
        if not isinstance(schema, ConfigurationSchema):
            raise ConfigurationError("a validated configuration schema is required")
        with closing(self._connect()) as db:
            try:
                row = db.execute("SELECT schema_version,schema_hash FROM core_setting_definitions WHERE plugin_id=?",
                                 (schema.plugin_id,)).fetchone()
            except sqlite3.Error as exc:
                raise ConfigurationError("configuration schema is not registered") from exc
        if (row is None or row["schema_version"] != schema.version
                or row["schema_hash"] != self._schema_hash(schema)):
            raise ConfigurationError("configuration schema is not registered")

    @staticmethod
    def _scope(plugin_id: str, scope: str, scope_id: str) -> tuple[str, str, str]:
        if not isinstance(plugin_id, str) or _PLUGIN.fullmatch(plugin_id) is None:
            raise ConfigurationError("plugin ID is invalid")
        if scope not in _SCOPES:
            raise ConfigurationError("settings scope is invalid")
        if scope in {"core", "plugin"} and scope_id != "global":
            raise ConfigurationError("global settings require the global scope ID")
        if scope == "core" and plugin_id != "core":
            raise ConfigurationError("Core scope belongs to the Core")
        if scope == "plugin" and plugin_id == "core":
            raise ConfigurationError("plugin scope requires a plugin ID")
        if scope in {"account", "user"} and (
                not isinstance(scope_id, str) or _SCOPE_ID.fullmatch(scope_id) is None):
            raise ConfigurationError("scoped settings require a valid scope ID")
        return plugin_id, scope, scope_id

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def read(self, schema: ConfigurationSchema, *, scope: str, scope_id: str) -> dict:
        plugin_id, scope, scope_id = self._scope(schema.plugin_id, scope, scope_id)
        applicable = {field.key: field for field in schema.fields if scope in field.scopes}
        with closing(self._connect()) as db:
            self._verify_registered_schema_on_connection(db, schema)
            row = db.execute("SELECT revision FROM core_setting_scopes WHERE plugin_id=? AND scope=? AND scope_id=?",
                             (plugin_id, scope, scope_id)).fetchone()
            stored = {item["setting_key"]: json.loads(item["value_json"]) for item in db.execute(
                "SELECT setting_key,value_json FROM core_setting_values WHERE plugin_id=? AND scope=? AND scope_id=?",
                (plugin_id, scope, scope_id)).fetchall()}
        values = {}
        for key, field in applicable.items():
            value = stored.get(key, field.default)
            if field.field_type == "secret":
                configured = bool(value and self.secret_store and self.secret_store.is_configured(
                    value, plugin_id=plugin_id, scope=scope, scope_id=scope_id, name=key))
                values[key] = {"configured": configured}
            else:
                values[key] = value
        return {"revision": row["revision"] if row else 0, "values": values,
                "schema_version": schema.version}

    def resolve_secret_for_host(self, schema: ConfigurationSchema, key: str, *,
                                scope: str, scope_id: str) -> str | None:
        """Resolve a registered secret for trusted host services only.

        This is intentionally separate from ``read``: settings snapshots sent
        to plugins or HTTP views contain only a configured boolean. Callers
        must be host-owned code and must never serialize or log the result.
        """
        plugin_id, scope, scope_id = self._scope(schema.plugin_id, scope, scope_id)
        if (plugin_id, scope, scope_id) != ("core", "core", "global"):
            raise ConfigurationError("host secret resolution is restricted to global Core settings")
        field = next((item for item in schema.fields if item.key == key), None)
        if field is None or field.field_type != "secret" or scope not in field.scopes:
            raise ConfigurationError("host secret field is not declared for this scope")
        if self.secret_store is None:
            return None
        with closing(self._connect()) as db:
            self._verify_registered_schema_on_connection(db, schema)
            row = db.execute("""SELECT value_json FROM core_setting_values
                WHERE plugin_id=? AND scope=? AND scope_id=? AND setting_key=?""",
                (plugin_id, scope, scope_id, key)).fetchone()
        if row is None:
            return None
        reference = json.loads(row["value_json"])
        if not self.secret_store.is_configured(reference, plugin_id=plugin_id,
                scope=scope, scope_id=scope_id, name=key):
            return None
        return self.secret_store.get(reference, plugin_id=plugin_id,
            scope=scope, scope_id=scope_id, name=key)

    def write(self, schema: ConfigurationSchema, *, scope: str, scope_id: str,
              values: Mapping[str, Any], actor_ref: str,
              expected_revision: int,
              authorize: Callable[[], bool] | None = None) -> int:
        plugin_id, scope, scope_id = self._scope(schema.plugin_id, scope, scope_id)
        if not isinstance(values, Mapping) or not values:
            raise ConfigurationError("settings update must contain values")
        if not isinstance(actor_ref, str) or not actor_ref or len(actor_ref) > 200:
            raise ConfigurationError("settings actor is required")
        if type(expected_revision) is not int or expected_revision < 0:
            raise ConfigurationError("expected settings revision is invalid")
        fields = {field.key: field for field in schema.fields}
        normalized = {}
        for key, value in values.items():
            field = fields.get(key)
            if field is None or scope not in field.scopes:
                raise ConfigurationError("setting is not declared for this scope")
            normalized[key] = field.validate(value)
            if field.field_type == "secret":
                if self.secret_store is None or not self.secret_store.is_configured(
                        value, plugin_id=plugin_id, scope=scope, scope_id=scope_id, name=key):
                    raise ConfigurationError("secret reference is unavailable in this scope")
        now = self._now()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                self._verify_registered_schema_on_connection(db, schema)
                db.execute("INSERT OR IGNORE INTO core_setting_scopes VALUES(?,?,?,0,?)",
                           (plugin_id, scope, scope_id, now))
                row = db.execute("SELECT revision FROM core_setting_scopes WHERE plugin_id=? AND scope=? AND scope_id=?",
                                 (plugin_id, scope, scope_id)).fetchone()
                if row["revision"] != expected_revision:
                    raise ConfigurationConflict("settings revision changed")
                if authorize is not None and authorize() is not True:
                    raise PermissionError("settings operation is no longer authorized")
                revision = expected_revision + 1
                db.execute("UPDATE core_setting_scopes SET revision=?,updated_at=? WHERE plugin_id=? AND scope=? AND scope_id=?",
                           (revision, now, plugin_id, scope, scope_id))
                for key, value in normalized.items():
                    previous = db.execute("SELECT 1 FROM core_setting_values WHERE plugin_id=? AND scope=? AND scope_id=? AND setting_key=?",
                                          (plugin_id, scope, scope_id, key)).fetchone()
                    db.execute("""INSERT INTO core_setting_values VALUES(?,?,?,?,?,?)
                        ON CONFLICT(plugin_id,scope,scope_id,setting_key) DO UPDATE SET
                        value_json=excluded.value_json,updated_at=excluded.updated_at""",
                        (plugin_id, scope, scope_id, key,
                         json.dumps(value, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":")), now))
                    db.execute("""INSERT INTO core_settings_audit
                        (occurred_at,actor_ref,plugin_id,scope,scope_id,setting_key,action,revision)
                        VALUES(?,?,?,?,?,?,?,?)""",
                        (now, actor_ref, plugin_id, scope, scope_id, key,
                         "updated" if previous else "created", revision))
                persisted = {item["setting_key"]: json.loads(item["value_json"])
                             for item in db.execute("""SELECT setting_key,value_json
                                 FROM core_setting_values WHERE plugin_id=? AND scope=? AND scope_id=?""",
                                 (plugin_id, scope, scope_id)).fetchall()}
                for field in schema.fields:
                    if scope not in field.scopes:
                        continue
                    current = persisted.get(field.key, field.default)
                    if field.required and (current is None or current == ""
                            or field.field_type == "secret" and (
                                self.secret_store is None or not self.secret_store.is_configured(
                                    current, plugin_id=plugin_id, scope=scope,
                                    scope_id=scope_id, name=field.key))):
                        raise ConfigurationError("required setting is not configured")
                db.commit()
                return revision
            except Exception:
                db.rollback()
                raise

    def write_secret(self, schema: ConfigurationSchema, key: str, value: str, *,
                     scope: str, scope_id: str, actor_ref: str,
                     expected_revision: int,
                     authorize: Callable[[], bool] | None = None) -> int:
        """Atomically store a secret and its opaque settings reference.

        The settings and Secret Store must share a SQLite database so the
        encrypted value, reference, and audit rows commit or roll back together.
        """
        plugin_id, scope, scope_id = self._scope(schema.plugin_id, scope, scope_id)
        if (self.secret_store is None
                or self.secret_store.database != self.database):
            raise ConfigurationError("atomic Secret Store is unavailable")
        field = next((item for item in schema.fields if item.key == key), None)
        if field is None or field.field_type != "secret" or scope not in field.scopes:
            raise ConfigurationError("secret setting is not declared for this scope")
        if not isinstance(actor_ref, str) or not actor_ref or len(actor_ref) > 200:
            raise ConfigurationError("settings actor is required")
        if type(expected_revision) is not int or expected_revision < 0:
            raise ConfigurationError("expected settings revision is invalid")

        now = self._now()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                self._verify_registered_schema_on_connection(db, schema)
                db.execute("INSERT OR IGNORE INTO core_setting_scopes VALUES(?,?,?,0,?)",
                           (plugin_id, scope, scope_id, now))
                row = db.execute("SELECT revision FROM core_setting_scopes WHERE plugin_id=? AND scope=? AND scope_id=?",
                                 (plugin_id, scope, scope_id)).fetchone()
                if row["revision"] != expected_revision:
                    raise ConfigurationConflict("settings revision changed")
                if authorize is not None and authorize() is not True:
                    raise PermissionError("settings operation is no longer authorized")

                reference, _secret_revision = self.secret_store._put_in_transaction(
                    db, plugin_id=plugin_id, scope=scope, scope_id=scope_id,
                    name=key, value=value, actor_ref=actor_ref)
                revision = expected_revision + 1
                db.execute("UPDATE core_setting_scopes SET revision=?,updated_at=? WHERE plugin_id=? AND scope=? AND scope_id=?",
                           (revision, now, plugin_id, scope, scope_id))
                previous = db.execute("SELECT 1 FROM core_setting_values WHERE plugin_id=? AND scope=? AND scope_id=? AND setting_key=?",
                    (plugin_id, scope, scope_id, key)).fetchone()
                db.execute("""INSERT INTO core_setting_values VALUES(?,?,?,?,?,?)
                    ON CONFLICT(plugin_id,scope,scope_id,setting_key) DO UPDATE SET
                    value_json=excluded.value_json,updated_at=excluded.updated_at""",
                    (plugin_id, scope, scope_id, key,
                     json.dumps(reference, ensure_ascii=True), now))
                db.execute("""INSERT INTO core_settings_audit
                    (occurred_at,actor_ref,plugin_id,scope,scope_id,setting_key,action,revision)
                    VALUES(?,?,?,?,?,?,?,?)""",
                    (now, actor_ref, plugin_id, scope, scope_id, key,
                     "updated" if previous else "created", revision))

                persisted = {item["setting_key"]: json.loads(item["value_json"])
                    for item in db.execute("""SELECT setting_key,value_json
                        FROM core_setting_values WHERE plugin_id=? AND scope=? AND scope_id=?""",
                        (plugin_id, scope, scope_id)).fetchall()}
                for required_field in schema.fields:
                    if scope not in required_field.scopes or not required_field.required:
                        continue
                    current = persisted.get(required_field.key, required_field.default)
                    if required_field.field_type == "secret":
                        configured = (current == reference if required_field.key == key
                            else bool(self.secret_store and self.secret_store.is_configured(
                                current, plugin_id=plugin_id, scope=scope,
                                scope_id=scope_id, name=required_field.key)))
                        if not configured:
                            raise ConfigurationError("required setting is not configured")
                    elif current is None or current == "":
                        raise ConfigurationError("required setting is not configured")
                db.commit()
                return revision
            except Exception:
                db.rollback()
                raise

    def revoke_secret(self, schema: ConfigurationSchema, key: str, *,
                      scope: str, scope_id: str, actor_ref: str,
                      expected_revision: int,
                      authorize: Callable[[], bool] | None = None) -> int:
        plugin_id, scope, scope_id = self._scope(schema.plugin_id, scope, scope_id)
        if self.secret_store is None or self.secret_store.database != self.database:
            raise ConfigurationError("atomic Secret Store is unavailable")
        field = next((item for item in schema.fields if item.key == key), None)
        if field is None or field.field_type != "secret" or scope not in field.scopes:
            raise ConfigurationError("secret setting is not declared for this scope")
        if field.required:
            raise ConfigurationError("required secrets cannot be removed")
        if not isinstance(actor_ref, str) or not actor_ref or len(actor_ref) > 200:
            raise ConfigurationError("settings actor is required")
        if type(expected_revision) is not int or expected_revision < 0:
            raise ConfigurationError("expected settings revision is invalid")

        now = self._now()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                self._verify_registered_schema_on_connection(db, schema)
                row = db.execute("SELECT revision FROM core_setting_scopes WHERE plugin_id=? AND scope=? AND scope_id=?",
                    (plugin_id, scope, scope_id)).fetchone()
                current_revision = row["revision"] if row else 0
                if current_revision != expected_revision:
                    raise ConfigurationConflict("settings revision changed")
                if authorize is not None and authorize() is not True:
                    raise PermissionError("settings operation is no longer authorized")
                setting = db.execute("""SELECT value_json FROM core_setting_values
                    WHERE plugin_id=? AND scope=? AND scope_id=? AND setting_key=?""",
                    (plugin_id, scope, scope_id, key)).fetchone()
                if setting is None:
                    raise ConfigurationError("secret setting is not configured")
                reference = json.loads(setting["value_json"])
                self.secret_store._revoke_in_transaction(db, reference=reference,
                    plugin_id=plugin_id, scope=scope, scope_id=scope_id,
                    name=key, actor_ref=actor_ref)
                revision = expected_revision + 1
                db.execute("UPDATE core_setting_scopes SET revision=?,updated_at=? WHERE plugin_id=? AND scope=? AND scope_id=?",
                    (revision, now, plugin_id, scope, scope_id))
                db.execute("DELETE FROM core_setting_values WHERE plugin_id=? AND scope=? AND scope_id=? AND setting_key=?",
                    (plugin_id, scope, scope_id, key))
                db.execute("""INSERT INTO core_settings_audit
                    (occurred_at,actor_ref,plugin_id,scope,scope_id,setting_key,action,revision)
                    VALUES(?,?,?,?,?,?,?,?)""",
                    (now, actor_ref, plugin_id, scope, scope_id, key, "removed", revision))
                db.commit()
                return revision
            except Exception:
                db.rollback()
                raise

    def _verify_registered_schema_on_connection(self, db, schema):
        try:
            row = db.execute("SELECT schema_version,schema_hash FROM core_setting_definitions WHERE plugin_id=?",
                             (schema.plugin_id,)).fetchone()
        except sqlite3.Error as exc:
            raise ConfigurationError("configuration schema is not registered") from exc
        if (row is None or row["schema_version"] != schema.version
                or row["schema_hash"] != self._schema_hash(schema)):
            raise ConfigurationError("configuration schema is not registered")


class CoreSettingsAccess:
    """Authorization adapter that derives setting scope from live Core context.

    Callers cannot choose a scope ID. Global Core/plugin settings require the
    host's admin:core grant; account/user settings require a plugin-specific
    configure grant and server-resolved context. Delegations are revalidated
    immediately before a write is persisted.
    """

    def __init__(self, store: CoreSettingsStore, services: CoreServices,
                 schemas: Mapping[str, ConfigurationSchema],
                 actor_ref: Callable[[Identity], str]):
        if not isinstance(store, CoreSettingsStore) or not isinstance(services, CoreServices):
            raise TypeError("settings access requires Core store and services")
        if not isinstance(schemas, Mapping) or not callable(actor_ref):
            raise TypeError("settings schemas and actor resolver are required")
        for plugin_id, schema in schemas.items():
            if (not isinstance(plugin_id, str) or not isinstance(schema, ConfigurationSchema)
                    or schema.plugin_id != plugin_id):
                raise TypeError("each settings schema must be host-bound to its plugin ID")
            store.verify_registered_schema(schema)
        self.store = store
        self.services = services
        self.schemas = dict(schemas)
        self.actor_ref = actor_ref

    def _context(self, plugin_id: str, scope: str):
        schema = self.schemas.get(plugin_id)
        if schema is None or schema.plugin_id != plugin_id:
            raise ConfigurationError("settings schema is unavailable")
        try:
            identity = self.services.identity.current_identity()
        except Exception as exc:
            raise PermissionError("settings identity is unavailable") from exc
        if not isinstance(identity, Identity) or identity.authenticated is not True:
            raise PermissionError("authenticated Core identity is required")
        client = None
        if scope == "core":
            if plugin_id != "core":
                raise ConfigurationError("Core scope belongs to the Core")
            permission, scope_id = "admin:core", "global"
        elif scope == "plugin":
            if plugin_id == "core":
                raise ConfigurationError("plugin scope requires a plugin schema")
            permission, scope_id = "admin:core", "global"
        elif scope == "account":
            if plugin_id == "core" or self.services.client_context is None:
                raise PermissionError("account settings context is unavailable")
            try:
                client = self.services.client_context()
            except Exception as exc:
                raise PermissionError("account settings context is unavailable") from exc
            if not isinstance(client, ClientContext) or not client.owner_account_id:
                raise PermissionError("account settings context is unavailable")
            permission, scope_id = f"{plugin_id}:configure", client.owner_account_id
        elif scope == "user":
            if plugin_id == "core":
                raise ConfigurationError("user scope requires a plugin schema")
            if not isinstance(identity.subject_id, str) or not identity.subject_id:
                raise PermissionError("user settings identity is unavailable")
            permission, scope_id = f"{plugin_id}:configure", identity.subject_id
        else:
            raise ConfigurationError("settings scope is invalid")
        if scope in {"core", "plugin"} and identity.role != "superadmin":
            raise PermissionError("Core settings require a Superadmin identity")
        try:
            decision = self.services.authorization.authorize(
                AuthorizationRequest(identity=identity, permission=permission, client=client))
        except Exception as exc:
            raise PermissionError("settings authorization is unavailable") from exc
        if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
            raise PermissionError("settings operation is not authorized")
        if decision.delegation_id is not None:
            delegation = self.services.delegation
            try:
                active = delegation is not None and delegation.revalidate(
                    decision.delegation_id) is True
            except Exception:
                active = False
            if not active:
                raise PermissionError("settings delegation is no longer active")
        return schema, identity, scope_id

    def read(self, plugin_id: str, *, scope: str) -> dict:
        schema, _identity, scope_id = self._context(plugin_id, scope)
        return self.store.read(schema, scope=scope, scope_id=scope_id)

    def write(self, plugin_id: str, *, scope: str, values: Mapping[str, Any],
              expected_revision: int) -> int:
        schema, identity, scope_id = self._context(plugin_id, scope)
        actor = self.actor_ref(identity)
        if not isinstance(actor, str) or not actor or len(actor) > 200:
            raise PermissionError("settings actor reference is unavailable")

        def reauthorize():
            current_schema, current_identity, current_scope_id = self._context(plugin_id, scope)
            return (current_schema is schema and current_identity == identity
                    and current_scope_id == scope_id)

        return self.store.write(schema, scope=scope, scope_id=scope_id,
                                values=values, actor_ref=actor,
                                expected_revision=expected_revision,
                                authorize=reauthorize)

    def write_secret(self, plugin_id: str, key: str, value: str, *,
                     scope: str, expected_revision: int) -> int:
        if scope not in {"core", "plugin"}:
            raise PermissionError("only Superadmin may configure global secrets")
        schema, identity, scope_id = self._context(plugin_id, scope)
        actor = self.actor_ref(identity)
        if not isinstance(actor, str) or not actor or len(actor) > 200:
            raise PermissionError("settings actor reference is unavailable")

        def reauthorize():
            current_schema, current_identity, current_scope_id = self._context(plugin_id, scope)
            return (current_schema is schema and current_identity == identity
                    and current_scope_id == scope_id)

        return self.store.write_secret(schema, key, value, scope=scope,
            scope_id=scope_id, actor_ref=actor, expected_revision=expected_revision,
            authorize=reauthorize)

    def revoke_secret(self, plugin_id: str, key: str, *, scope: str,
                      expected_revision: int) -> int:
        if scope not in {"core", "plugin"}:
            raise PermissionError("only Superadmin may configure global secrets")
        schema, identity, scope_id = self._context(plugin_id, scope)
        actor = self.actor_ref(identity)
        if not isinstance(actor, str) or not actor or len(actor) > 200:
            raise PermissionError("settings actor reference is unavailable")

        def reauthorize():
            current_schema, current_identity, current_scope_id = self._context(plugin_id, scope)
            return (current_schema is schema and current_identity == identity
                    and current_scope_id == scope_id)

        return self.store.revoke_secret(schema, key, scope=scope,
            scope_id=scope_id, actor_ref=actor, expected_revision=expected_revision,
            authorize=reauthorize)

    def scoped_plugin_ports(self, bindings: Mapping[str, str]):
        """Create immutable per-plugin settings ports; never expose Core/global settings."""
        if not isinstance(bindings, Mapping) or not bindings:
            raise ConfigurationError("plugin settings bindings are invalid")
        ports = {}
        plugin_ids = set()
        for capability, plugin_id in bindings.items():
            if (not isinstance(capability, str) or _KEY.fullmatch(capability) is None
                    or not isinstance(plugin_id, str) or plugin_id == "core"
                    or _PLUGIN.fullmatch(plugin_id) is None
                    or plugin_id not in self.schemas):
                raise ConfigurationError("plugin settings binding is invalid")
            if plugin_id in plugin_ids:
                raise ConfigurationError("plugin settings binding is duplicated")
            plugin_ids.add(plugin_id)
            ports[capability] = _CorePluginSettingsPort(self, plugin_id)
        return MappingProxyType(ports)


class _CorePluginSettingsPort:
    """Plugin facade fixed to one schema and limited to account/user scopes."""

    __slots__ = ("_access", "_plugin_id")

    def __init__(self, access: CoreSettingsAccess, plugin_id: str):
        self._access = access
        self._plugin_id = plugin_id

    @staticmethod
    def _scope(scope):
        if scope not in {"account", "user"}:
            raise PermissionError("plugins cannot access global settings scopes")
        return scope

    def read(self, *, scope: str) -> dict:
        return self._access.read(self._plugin_id, scope=self._scope(scope))

    def write(self, *, scope: str, values: Mapping[str, Any],
              expected_revision: int) -> int:
        return self._access.write(self._plugin_id, scope=self._scope(scope),
                                  values=values, expected_revision=expected_revision)
