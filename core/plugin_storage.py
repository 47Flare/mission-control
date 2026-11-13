"""Private, plugin-bound SQLite storage allocation for trusted Core plugins.

The host allocates one database per approved plugin. The scoped handle never
reveals a Core or peer-plugin database path. Plugins own their schemas and must
run schema changes explicitly; opening the handle never applies migrations.
"""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import re
import sqlite3
import stat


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
