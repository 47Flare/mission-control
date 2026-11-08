"""Explicit SQLite-backed audit sink for synthetic Core laboratories only.

This module is never instantiated by an application factory. It requires a
caller-supplied existing lab root and refuses paths outside that root.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
from collections.abc import Mapping
from contextlib import closing


_EVENT = re.compile(r"[a-z][a-z0-9_.:-]{0,95}\Z")
_SENSITIVE = ("secret", "password", "credential", "token", "cookie", "session",
              "authorization", "private_key", "api_key")
_MAX_FIELDS_BYTES = 64 * 1024


class SQLiteLabAuditSink:
    """Append-only test sink; not a production store or schema migration."""

    def __init__(self, database_path, *, lab_root):
        root = Path(lab_root).resolve()
        if not root.is_dir():
            raise ValueError("laboratory root must already exist")
        raw_path = Path(database_path)
        candidate = raw_path if raw_path.is_absolute() else root / raw_path
        if candidate.is_symlink():
            raise ValueError("laboratory audit database cannot be a symlink")
        path = candidate.resolve()
        if path == root or not path.is_relative_to(root):
            raise ValueError("laboratory audit database must be inside lab_root")
        if not path.parent.is_dir():
            raise ValueError("laboratory audit parent directory must already exist")
        self.path = path
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS core_lab_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_at TEXT NOT NULL,
                event TEXT NOT NULL,
                fields_json TEXT NOT NULL
            )""")

    @staticmethod
    def _validate_fields(fields):
        if not isinstance(fields, Mapping):
            raise TypeError("audit fields must be a mapping")

        def check(value):
            if isinstance(value, Mapping):
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise TypeError("audit field names must be strings")
                    normalized = key.casefold().replace("-", "_")
                    if any(part in normalized for part in _SENSITIVE):
                        raise ValueError("sensitive audit field name is forbidden")
                    check(item)
            elif isinstance(value, (list, tuple)):
                for item in value:
                    check(item)
            elif value is not None and not isinstance(value, (str, int, float, bool)):
                raise TypeError("audit values must be JSON scalar or container values")

        check(fields)
        encoded = json.dumps(fields, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > _MAX_FIELDS_BYTES:
            raise ValueError("audit fields exceed the laboratory limit")
        return encoded

    def emit(self, event, fields):
        if not isinstance(event, str) or not _EVENT.fullmatch(event):
            raise ValueError("invalid audit event name")
        encoded = self._validate_fields(fields)
        occurred_at = datetime.now(timezone.utc).isoformat()
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute(
                "INSERT INTO core_lab_audit(occurred_at,event,fields_json) VALUES(?,?,?)",
                (occurred_at, event, encoded),
            )
