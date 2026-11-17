"""Private, plugin-bound SQLite storage allocation for trusted Core plugins.

The host allocates one database per approved plugin. The scoped handle never
reveals a Core or peer-plugin database path. Plugins own their schemas and must
run schema changes explicitly; opening the handle never applies migrations.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
from collections.abc import Mapping, Callable


_PLUGIN_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")


class PluginStorageError(RuntimeError):
    """Storage is unavailable or violates the private-path contract."""


class SQLitePluginStorage:
    """A plugin-scoped connection factory for that plugin's private database."""

    def __init__(self, root: Path, directory: Path):
        self._root = root
        self._directory = directory
        self._database = directory / "plugin.sqlite3"

    def connect(self) -> sqlite3.Connection:
        """Open the plugin's own DB; caller owns and must close the connection."""
        self._prepare()
        if self._database.is_symlink():
            raise PluginStorageError("plugin_storage_path_invalid")
        if self._database.exists() and os.name != "nt":
            info = self._database.stat()
            if stat.S_IMODE(info.st_mode) & 0o077 or info.st_uid != os.geteuid():
                raise PluginStorageError("plugin_storage_permissions_invalid")
        previous_umask = os.umask(0o077) if os.name != "nt" else None
        try:
            connection = sqlite3.connect(str(self._database), timeout=10,
                                         isolation_level=None)
        except sqlite3.Error as exc:
            raise PluginStorageError("plugin_storage_unavailable") from exc
        finally:
            if previous_umask is not None:
                os.umask(previous_umask)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")
        if os.name != "nt":
            self._database.chmod(0o600)
        return connection

    @contextmanager
    def transaction(self, mode: str = "IMMEDIATE"):
        """Run plugin-owned writes atomically, rolling back on every failure."""
        if mode not in {"DEFERRED", "IMMEDIATE", "EXCLUSIVE"}:
            raise ValueError("plugin_storage_transaction_mode_invalid")
        connection = self.connect()
        try:
            connection.execute(f"BEGIN {mode}")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def migrate(self, migrations: Mapping[int, Callable[[sqlite3.Connection], None]],
                *, target_version: int | None = None) -> int:
        """Apply contiguous, plugin-owned schema migrations atomically.

        Migrations run under ``BEGIN EXCLUSIVE`` and must use the supplied
        connection without committing it. SQLite's ``user_version`` is private
        to this plugin database and serializes competing startup attempts.
        """
        if not isinstance(migrations, Mapping):
            raise ValueError("plugin_migrations_invalid")
        normalized = dict(migrations)
        if (any(type(version) is not int or version < 1 for version in normalized)
                or any(not callable(migration) for migration in normalized.values())):
            raise ValueError("plugin_migrations_invalid")
        target = max(normalized, default=0) if target_version is None else target_version
        if type(target) is not int or target < 0:
            raise ValueError("plugin_migration_target_invalid")
        if any(version > target for version in normalized):
            raise ValueError("plugin_migration_target_invalid")
        connection = self.connect()
        try:
            connection.execute("BEGIN EXCLUSIVE")
            current = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if current > target:
                raise PluginStorageError("plugin_schema_downgrade_rejected")
            for version in range(current + 1, target + 1):
                migration = normalized.get(version)
                if migration is None:
                    raise PluginStorageError("plugin_migration_missing")
                migration(connection)
                if not connection.in_transaction:
                    raise PluginStorageError("plugin_migration_transaction_lost")
                connection.execute(f"PRAGMA user_version={version}")
            connection.commit()
            return target
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def _prepare(self):
        root = self._root
        directory = self._directory
        if root.is_symlink() or directory.is_symlink():
            raise PluginStorageError("plugin_storage_path_invalid")
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not root.is_dir() or not directory.is_dir():
            raise PluginStorageError("plugin_storage_path_invalid")
        if os.name != "nt":
            for path in (root, directory):
                info = path.stat()
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                    raise PluginStorageError("plugin_storage_permissions_invalid")
            directory.chmod(0o700)
            root.chmod(0o700)


class SQLitePluginStorageProvider:
    """Host-only factory. PluginManager must bind it with ``for_plugin``."""

    def __init__(self, root: str | Path):
        self.root = Path(root).expanduser().absolute()
        if self.root.exists() and self.root.is_symlink():
            raise PluginStorageError("plugin_storage_root_invalid")

    def for_plugin(self, plugin_id: str) -> SQLitePluginStorage:
        if not isinstance(plugin_id, str) or _PLUGIN_ID.fullmatch(plugin_id) is None:
            raise ValueError("plugin_storage_plugin_id_invalid")
        if self.root.is_symlink():
            raise PluginStorageError("plugin_storage_root_invalid")
        return SQLitePluginStorage(self.root, self.root / plugin_id)

    def backup_to(self, destination_root: str | Path) -> dict[str, dict[str, str]]:
        """Host-only consistent backup of every allocated plugin database.

        This method is available on the provider, which PluginManager never
        gives to a plugin. It walks only direct, validated plugin directories.
        """
        if self.root.is_symlink():
            raise PluginStorageError("plugin_storage_root_invalid")
        destination = Path(destination_root).expanduser().absolute()
        if destination.is_symlink():
            raise PluginStorageError("plugin_backup_path_invalid")
        destination.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != "nt":
            if destination.stat().st_mode & 0o077:
                raise PluginStorageError("plugin_backup_permissions_invalid")
            destination.chmod(0o700)
        results = {}
        if not self.root.exists():
            return results
        if not self.root.is_dir():
            raise PluginStorageError("plugin_storage_root_invalid")
        for directory in sorted(self.root.iterdir()):
            if directory.is_symlink() or not directory.is_dir():
                raise PluginStorageError("plugin_storage_path_invalid")
            plugin_id = directory.name
            if _PLUGIN_ID.fullmatch(plugin_id) is None:
                raise PluginStorageError("plugin_storage_path_invalid")
            source = directory / "plugin.sqlite3"
            if not source.exists():
                continue
            if source.is_symlink() or not source.is_file():
                raise PluginStorageError("plugin_storage_path_invalid")
            target_dir = destination / plugin_id
            target_dir.mkdir(mode=0o700, exist_ok=True)
            if target_dir.is_symlink():
                raise PluginStorageError("plugin_backup_path_invalid")
            target = target_dir / "plugin.sqlite3.backup"
            src = sqlite3.connect(f"file:{source}?mode=ro", uri=True, timeout=10)
            dst = sqlite3.connect(target, timeout=10)
            try:
                src.backup(dst)
                integrity = dst.execute("PRAGMA integrity_check").fetchone()[0]
                if integrity != "ok":
                    raise PluginStorageError("plugin_backup_integrity_failed")
            except sqlite3.Error as exc:
                raise PluginStorageError("plugin_backup_failed") from exc
            finally:
                dst.close()
                src.close()
            if os.name != "nt":
                target.chmod(0o600)
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            results[plugin_id] = {"path": str(target), "sha256": digest}
        return results
