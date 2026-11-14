"""Declarative, per-plugin settings schema and private SQLite value store."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from contextlib import closing
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class PluginConfigurationError(ValueError):
    """Manifest settings schema or submitted values are invalid."""


_KEY = re.compile(r"[a-z][a-z0-9_.-]{0,79}\Z")
_FIELD_KEYS = {"key", "type", "label", "required", "description", "secret",
               "choices", "minimum", "maximum", "min_length", "max_length", "default"}
_TYPES = {"string", "integer", "number", "boolean", "choice"}


def validate_configuration_schema(fields, *, legacy_keys=(), plugin_id=None):
    if not isinstance(fields, (tuple, list)) or len(fields) > 100:
        raise PluginConfigurationError("invalid plugin configuration schema")
    result = []
    seen = set()
    for raw in fields:
        if (not isinstance(raw, Mapping) or not {"key", "type", "label", "required"}.issubset(raw)
                or not set(raw).issubset(_FIELD_KEYS)):
            raise PluginConfigurationError("invalid plugin configuration field")
        key, kind = raw["key"], raw["type"]
        if (not isinstance(key, str) or _KEY.fullmatch(key) is None or key in seen
                or kind not in _TYPES or type(raw["required"]) is not bool):
            raise PluginConfigurationError("invalid plugin configuration field identity")
        if key not in legacy_keys:
            raise PluginConfigurationError("configuration schema keys must be listed in configuration")
        if plugin_id is not None and not key.startswith(plugin_id + "."):
            raise PluginConfigurationError("configuration keys must be namespaced by plugin ID")
        label = _localized(raw["label"], "label", 100)
        description = _localized(raw.get("description", {"pt": "", "en": ""}), "description", 300)
        secret = raw.get("secret", False)
        if type(secret) is not bool or (secret and kind != "string"):
            raise PluginConfigurationError("only string settings can be secret")
        field = {"key": key, "type": kind, "label": label,
                 "required": raw["required"], "description": description,
                 "secret": secret}
        if kind == "choice":
            choices = raw.get("choices")
            if (not isinstance(choices, (list, tuple)) or not 1 <= len(choices) <= 50
                    or any(not isinstance(item, str) or not item or len(item) > 100 for item in choices)
                    or len(set(choices)) != len(choices) or secret):
                raise PluginConfigurationError("choice settings need distinct bounded choices")
            field["choices"] = tuple(choices)
        elif "choices" in raw:
            raise PluginConfigurationError("choices only apply to choice fields")
        if kind in {"string", "choice"}:
            min_length, max_length = raw.get("min_length", 0), raw.get("max_length", 4096)
            if (type(min_length) is not int or type(max_length) is not int
                    or not 0 <= min_length <= max_length <= 4096):
                raise PluginConfigurationError("invalid setting length bounds")
            field.update(min_length=min_length, max_length=max_length)
        elif "min_length" in raw or "max_length" in raw:
            raise PluginConfigurationError("length bounds only apply to strings")
        if kind in {"integer", "number"}:
            for bound in ("minimum", "maximum"):
                value = raw.get(bound)
                if bound in raw and (isinstance(value, bool)
                                     or not isinstance(value, (int, float))
                                     or not math.isfinite(value)
                                     or kind == "integer" and type(value) is not int):
                    raise PluginConfigurationError("invalid numeric setting bound")
            if ("minimum" in raw and "maximum" in raw
                    and raw["minimum"] > raw["maximum"]):
                raise PluginConfigurationError("inverted numeric setting bounds")
            field.update({bound: raw[bound] for bound in ("minimum", "maximum") if bound in raw})
        elif "minimum" in raw or "maximum" in raw:
            raise PluginConfigurationError("numeric bounds only apply to number settings")
        if secret and "default" in raw:
            raise PluginConfigurationError("secret settings cannot have manifest defaults")
        if "default" in raw:
            _validate_value(field, raw["default"])
            field["default"] = raw["default"]
        seen.add(key)
        result.append(field)
    encoded = json.dumps(result, ensure_ascii=False, sort_keys=True, default=list,
                         separators=(",", ":"))
    if len(encoded.encode("utf-8")) > 65_536:
        raise PluginConfigurationError("plugin configuration schema exceeds size limit")
    return tuple(result)


def _localized(value, name, max_length):
    if (not isinstance(value, Mapping) or set(value) != {"pt", "en"}
            or any(not isinstance(value[lang], str) or len(value[lang]) > max_length
                   for lang in ("pt", "en"))):
        raise PluginConfigurationError(f"invalid localized setting {name}")
    return {"pt": value["pt"], "en": value["en"]}


def _validate_value(field, value):
    kind = field["type"]
    valid = ((kind == "string" and isinstance(value, str))
             or (kind == "integer" and type(value) is int)
             or (kind == "number" and not isinstance(value, bool)
                 and isinstance(value, (int, float)) and math.isfinite(value))
             or (kind == "boolean" and type(value) is bool)
             or (kind == "choice" and isinstance(value, str)
                 and value in field["choices"]))
    if not valid:
        raise PluginConfigurationError("setting value has the wrong type")
    if kind in {"string", "choice"}:
        if field["required"] and not value.strip():
            raise PluginConfigurationError("required text setting is empty")
        if len(value) < field["min_length"] or len(value) > field["max_length"]:
            raise PluginConfigurationError("setting value is outside length bounds")
    if kind in {"integer", "number"}:
        if ("minimum" in field and value < field["minimum"]
                or "maximum" in field and value > field["maximum"]):
            raise PluginConfigurationError("setting value is outside numeric bounds")
    return value


class PluginConfigurationView:
    """Read-only view scoped to one plugin; secret values are never enumerable."""
    def __init__(self, store: "SQLitePluginConfigurationStore", plugin_id: str, fields):
        self._store, self._plugin_id = store, plugin_id
        self._allowed = {field["key"]: field["secret"] for field in fields}

    def get(self, key: str, default=None):
        if key not in self._allowed or self._allowed[key]:
            return default
        value = self._store.get_value(self._plugin_id, key, secret=False)
        return default if value is None else value

    def get_secret(self, key: str) -> str | None:
        if key not in self._allowed or not self._allowed[key]:
            return None
        value = self._store.get_value(self._plugin_id, key, secret=True)
        return value if isinstance(value, str) else None


class SQLitePluginConfigurationStore:
    """Dedicated host store. Secret values use AES-GCM and stay write-only in admin UI."""
    def __init__(self, path: str | Path, key_path: str | Path):
        raw_path, raw_key_path = Path(path).expanduser(), Path(key_path).expanduser()
        if raw_path.is_symlink() or raw_key_path.is_symlink():
            raise ValueError("plugin configuration files cannot be symlinks")
        self.path, self.key_path = raw_path.resolve(), raw_key_path.resolve()
        if (self.path == self.key_path or self.path.parent != self.key_path.parent
                or self.path.name != "plugin-config.sqlite3"
                or self.key_path.name != "plugin-config.key"):
            raise ValueError("plugin configuration database and key must share a private instance root")
        self._cipher: AESGCM | None = None

    def initialize_schema(self, *, create_key=False):
        root = self.path.parent
        root.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(root, 0o700)
        if self.path.is_symlink() or self.key_path.is_symlink():
            raise PluginConfigurationError("plugin configuration files cannot be symlinks")
        if self.key_path.exists():
            self._check_private_file(self.key_path)
            key = self.key_path.read_bytes()
            if len(key) != 32:
                raise PluginConfigurationError("plugin configuration key is invalid")
        elif create_key and not self.path.exists():
            key = secrets.token_bytes(32)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(self.key_path, flags, 0o600)
            except FileExistsError:
                # Another worker initialized the same instance concurrently.
                self._check_private_file(self.key_path)
                key = self.key_path.read_bytes()
            else:
                try:
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(key)
                        handle.flush()
                        os.fsync(handle.fileno())
                except Exception:
                    raise
                if os.name != "nt":
                    os.chmod(self.key_path, 0o600)
        else:
            raise PluginConfigurationError("plugin configuration key is missing")
        self._cipher = AESGCM(key)
        if self.path.exists():
            if self.path.is_symlink() or not self.path.is_file():
                raise PluginConfigurationError("plugin configuration database is not a regular file")
            if os.name != "nt":
                info = self.path.stat()
                if stat.S_IMODE(info.st_mode) & 0o077 or info.st_uid != os.geteuid():
                    raise PluginConfigurationError("plugin configuration database permissions are unsafe")
        old_umask = os.umask(0o077) if os.name != "nt" else None
        try:
            with closing(sqlite3.connect(self.path, timeout=5)) as db:
                db.execute("PRAGMA journal_mode=DELETE")
                db.execute("""CREATE TABLE IF NOT EXISTS plugin_configuration (
                    plugin_id TEXT NOT NULL, setting_key TEXT NOT NULL,
                    value BLOB NOT NULL, secret INTEGER NOT NULL CHECK(secret IN (0,1)),
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY(plugin_id, setting_key))""")
                db.execute("""CREATE TABLE IF NOT EXISTS plugin_configuration_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    plugin_id TEXT NOT NULL, actor_ref TEXT NOT NULL,
                    setting_keys TEXT NOT NULL, secret_keys TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
                db.commit()
        finally:
            if old_umask is not None:
                os.umask(old_umask)
        if self.path.exists():
            if self.path.is_symlink() or not self.path.is_file():
                raise PluginConfigurationError("plugin configuration database is not a regular file")
            if os.name != "nt":
                os.chmod(self.path, 0o600)

    @staticmethod
    def _check_private_file(path):
        if path.is_symlink() or not path.is_file():
            raise PluginConfigurationError("plugin configuration key is not a regular file")
        if os.name != "nt":
            info = path.stat()
            if stat.S_IMODE(info.st_mode) & 0o077 or info.st_uid != os.geteuid():
                raise PluginConfigurationError("plugin configuration key permissions are unsafe")

    def for_plugin(self, plugin_id: str, fields=()) -> PluginConfigurationView:
        if not isinstance(plugin_id, str) or _KEY.fullmatch(plugin_id) is None:
            raise ValueError("invalid plugin ID")
        return PluginConfigurationView(self, plugin_id, fields)

    def _connect(self):
        if self._cipher is None:
            raise PluginConfigurationError("plugin configuration store is not initialized")
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def _aad(plugin_id, setting_key):
        return f"47flare:plugin-config:v1:{plugin_id}:{setting_key}".encode("utf-8")

    def get_value(self, plugin_id, setting_key, *, secret):
        with closing(self._connect()) as db:
            row = db.execute("SELECT value, secret FROM plugin_configuration WHERE plugin_id=? AND setting_key=?",
                             (plugin_id, setting_key)).fetchone()
        if row is None or bool(row["secret"]) is not secret:
            return None
        raw = bytes(row["value"])
        if secret:
            if len(raw) < 13:
                raise PluginConfigurationError("stored plugin secret is invalid")
            raw = self._cipher.decrypt(raw[:12], raw[12:], self._aad(plugin_id, setting_key))
            return raw.decode("utf-8")
        return json.loads(raw.decode("utf-8"))

    def admin_snapshot(self, plugin_id, fields):
        values = {}
        present_secrets = set()
        with closing(self._connect()) as db:
            rows = db.execute("SELECT setting_key, secret FROM plugin_configuration WHERE plugin_id=?",
                              (plugin_id,)).fetchall()
        for row in rows:
            key = row["setting_key"]
            if row["secret"] and any(field["key"] == key and field["secret"] for field in fields):
                present_secrets.add(key)
        for field in fields:
            key = field["key"]
            if field["secret"]:
                values[key] = ""
            else:
                stored = self.get_value(plugin_id, key, secret=False)
                values[key] = field.get("default") if stored is None else stored
        return values, frozenset(present_secrets)

    def save(self, plugin_id, fields, submitted, clear_secrets=(), *,
             clear_fields=(), actor_ref=None):
        by_key = {field["key"]: field for field in fields}
        if not isinstance(submitted, Mapping) or set(submitted) - set(by_key):
            raise PluginConfigurationError("unknown plugin configuration setting")
        clear = set(clear_secrets)
        clear_fields = set(clear_fields)
        if any(key not in by_key or not by_key[key]["secret"] for key in clear):
            raise PluginConfigurationError("invalid secret removal request")
        if any(key not in by_key or by_key[key]["secret"] or by_key[key]["required"]
               for key in clear_fields):
            raise PluginConfigurationError("invalid optional setting removal request")
        if not isinstance(actor_ref, str) or not re.fullmatch(r"admin-[0-9a-f]{64}", actor_ref):
            raise PluginConfigurationError("a pseudonymized Core administrator is required")
        updates = {}
        for key, raw in submitted.items():
            field = by_key[key]
            if field["secret"]:
                if raw is None or raw == "":
                    continue  # A blank password means keep the existing secret.
                if not isinstance(raw, str):
                    raise PluginConfigurationError("secret value must be text")
                _validate_value(field, raw)
                updates[key] = (raw, True)
            else:
                value = _validate_value(field, raw)
                updates[key] = (value, False)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            current = {}
            for field in fields:
                key = field["key"]
                if key in clear and field["required"]:
                    raise PluginConfigurationError("a required setting cannot be cleared")
                row = db.execute("SELECT value, secret FROM plugin_configuration WHERE plugin_id=? AND setting_key=?",
                                 (plugin_id, key)).fetchone()
                value = None
                if row is not None and bool(row["secret"]) is field["secret"]:
                    raw_value = bytes(row["value"])
                    if field["secret"]:
                        if len(raw_value) < 13:
                            raise PluginConfigurationError("stored plugin secret is invalid")
                        raw_value = self._cipher.decrypt(
                            raw_value[:12], raw_value[12:], self._aad(plugin_id, key))
                        value = raw_value.decode("utf-8")
                    else:
                        value = json.loads(raw_value.decode("utf-8"))
                current[key] = value
                if field["required"]:
                    if field["secret"] and key not in updates and value is None:
                        raise PluginConfigurationError("required secret is missing")
                    if not field["secret"] and key not in updates:
                        raise PluginConfigurationError("required setting is missing")
                    if field["secret"] and value is not None:
                        _validate_value(field, value)
            changed = {key for key, (value, _secret) in updates.items()
                       if current.get(key) != value}
            changed.update(key for key in clear if current.get(key) is not None)
            changed.update(key for key in clear_fields if current.get(key) is not None)
            for key in clear | clear_fields:
                if key in changed:
                    db.execute("DELETE FROM plugin_configuration WHERE plugin_id=? AND setting_key=?",
                               (plugin_id, key))
            for key, (value, secret) in updates.items():
                if key not in changed:
                    continue
                if secret:
                    nonce = secrets.token_bytes(12)
                    encoded = nonce + self._cipher.encrypt(
                        nonce, value.encode("utf-8"), self._aad(plugin_id, key))
                else:
                    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                db.execute("""INSERT INTO plugin_configuration(plugin_id, setting_key, value, secret)
                    VALUES(?,?,?,?) ON CONFLICT(plugin_id, setting_key) DO UPDATE SET
                    value=excluded.value, secret=excluded.secret, updated_at=CURRENT_TIMESTAMP""",
                           (plugin_id, key, encoded, int(secret)))
            secret_keys = sorted(key for key in changed if by_key[key]["secret"])
            db.execute("""INSERT INTO plugin_configuration_events(
                plugin_id, actor_ref, setting_keys, secret_keys) VALUES(?,?,?,?)""",
                       (plugin_id, actor_ref,
                        json.dumps(sorted(changed), separators=(",", ":")),
                        json.dumps(secret_keys, separators=(",", ":"))))
            db.commit()
        if os.name != "nt":
            os.chmod(self.path, 0o600)
        return tuple(sorted(changed))

    def history(self, plugin_id, *, limit=20):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise PluginConfigurationError("invalid plugin configuration history limit")
        with closing(self._connect()) as db:
            rows = db.execute("""SELECT plugin_id, actor_ref, setting_keys, secret_keys, created_at
                FROM plugin_configuration_events WHERE plugin_id=?
                ORDER BY event_id DESC LIMIT ?""", (plugin_id, limit)).fetchall()
        return tuple({"plugin_id": row["plugin_id"], "actor_ref": row["actor_ref"],
                      "setting_keys": json.loads(row["setting_keys"]),
                      "secret_keys": json.loads(row["secret_keys"]),
                      "created_at": row["created_at"]} for row in rows)

    def export_secret_names(self, plugin_id, fields):
        """Metadata only, for safe Admin rendering; secret contents stay hidden."""
        _values, present = self.admin_snapshot(plugin_id, fields)
        return present
