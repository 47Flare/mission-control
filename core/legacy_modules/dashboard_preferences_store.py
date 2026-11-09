"""SQLite store for the existing Dashboard pin tables.

The store owns all SQL and receives its connection factory from the host. It
never creates or migrates tables; unavailable schema is reported explicitly.
"""
from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from contextlib import contextmanager
from os import PathLike
from pathlib import Path
from typing import Callable, ContextManager, Literal

from flask import current_app

from core.contracts import DashboardPreferenceScope, DashboardPreferenceState


@contextmanager
def flask_clients_connection_factory():
    """Open the configured legacy clients DB with its connection policy.

    The path is resolved from Flask configuration on each call so hosts can
    inject a different store connection without importing ``clients.py``.
    An existing database file is required before opening so a missing legacy
    path is not silently replaced with an empty preferences database.
    """
    try:
        configured_path = current_app.config.get("CLIENTS_DB")
    except RuntimeError:
        raise RuntimeError("dashboard_preferences_unavailable") from None
    if (not isinstance(configured_path, (str, PathLike))
            or not str(configured_path).strip()):
        raise RuntimeError("dashboard_preferences_unavailable")

    connection = None
    try:
        path = Path(configured_path)
        if not path.is_file():
            raise RuntimeError("dashboard_preferences_unavailable")
        resolved_path = path.resolve(strict=True)
        connection = sqlite3.connect(str(resolved_path), timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")
    except (OSError, sqlite3.Error, TypeError, ValueError, RuntimeError):
        if connection is not None:
            connection.close()
        raise RuntimeError("dashboard_preferences_unavailable") from None

    try:
        with connection:
            yield connection
    finally:
        connection.close()


class SQLiteDashboardPreferencesStore:
    def __init__(self, connection_factory: Callable[[], ContextManager]):
        if not callable(connection_factory):
            raise ValueError("a preference database connection factory is required")
        self._connection_factory = connection_factory

    @staticmethod
    def _available(db) -> bool:
        names = {row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name IN ('dashboard_pins','dashboard_pin_preferences')")}
        return names == {"dashboard_pins", "dashboard_pin_preferences"}

    @staticmethod
    def _scope_values(scope: DashboardPreferenceScope):
        if (not isinstance(scope, DashboardPreferenceScope)
                or any(not isinstance(value, str) or not value
                       for value in (scope.principal, scope.context_id, scope.access_id))):
            raise ValueError("invalid_dashboard_preference_scope")
        return scope.principal, scope.context_id, scope.access_id

    @staticmethod
    def _state(db, scope_values) -> DashboardPreferenceState:
        configured = db.execute(
            "SELECT 1 FROM dashboard_pin_preferences "
            "WHERE principal=? AND context_id=? AND access_id=?", scope_values).fetchone()
        rows = db.execute(
            "SELECT tool_path FROM dashboard_pins "
            "WHERE principal=? AND context_id=? AND access_id=? "
            "ORDER BY position,tool_path", scope_values).fetchall()
        return DashboardPreferenceState(
            configured=configured is not None,
            pinned_paths=tuple(row[0] for row in rows))

    def available(self) -> bool:
        try:
            with self._connection_factory() as db:
                return self._available(db)
        except Exception:
            return False

    def read(self, scope: DashboardPreferenceScope) -> DashboardPreferenceState | None:
        scope_values = self._scope_values(scope)
        try:
            with self._connection_factory() as db:
                if not self._available(db):
                    return None
                return self._state(db, scope_values)
        except sqlite3.OperationalError as error:
            if "no such table" in str(error).lower():
                return None
            raise

    def update(self, scope: DashboardPreferenceScope, path: str,
               action: Literal["pin", "unpin"], visible_paths: Sequence[str],
               default_paths: Sequence[str]) -> DashboardPreferenceState:
        scope_values = self._scope_values(scope)
        if action not in ("pin", "unpin"):
            raise ValueError("invalid_pin_action")
        if (isinstance(visible_paths, (str, bytes))
                or not isinstance(visible_paths, Sequence)
                or any(not isinstance(value, str) for value in visible_paths)):
            raise ValueError("invalid_visible_paths")
        if (isinstance(default_paths, (str, bytes))
                or not isinstance(default_paths, Sequence)
                or any(not isinstance(value, str) for value in default_paths)):
            raise ValueError("invalid_default_paths")
        if not isinstance(path, str) or path not in set(visible_paths):
            raise PermissionError("tool_not_authorized")

        try:
            with self._connection_factory() as db:
                if not self._available(db):
                    raise RuntimeError("dashboard_preferences_unavailable")
                db.execute("BEGIN IMMEDIATE")
                configured = db.execute(
                    "SELECT 1 FROM dashboard_pin_preferences "
                    "WHERE principal=? AND context_id=? AND access_id=?", scope_values)
                # Keep the configured marker and initial defaults in one write
                # transaction so an explicit empty set remains distinguishable.
                if configured.fetchone() is None:
                    db.execute(
                        "INSERT INTO dashboard_pin_preferences VALUES(?,?,?)", scope_values)
                    initial_paths = []
                    seen = set()
                    for default in default_paths:
                        if default in visible_paths and default not in seen:
                            initial_paths.append(default)
                            seen.add(default)
                        if len(initial_paths) == 4:
                            break
                    db.executemany(
                        "INSERT INTO dashboard_pins VALUES(?,?,?,?,?)",
                        [(*scope_values, default, position)
                         for position, default in enumerate(initial_paths)])
                if action == "pin":
                    db.execute(
                        "INSERT OR IGNORE INTO dashboard_pins "
                        "VALUES(?,?,?,?,COALESCE((SELECT MAX(position)+1 FROM dashboard_pins "
                        "WHERE principal=? AND context_id=? AND access_id=?),0))",
                        (*scope_values, path, *scope_values))
                else:
                    db.execute(
                        "DELETE FROM dashboard_pins WHERE principal=? AND context_id=? "
                        "AND access_id=? AND tool_path=?", (*scope_values, path))
                return self._state(db, scope_values)
        except sqlite3.OperationalError as error:
            if "no such table" in str(error).lower():
                raise RuntimeError("dashboard_preferences_unavailable") from error
            raise
