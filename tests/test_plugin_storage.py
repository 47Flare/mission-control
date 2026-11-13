import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
import unittest

from core.contracts import AuthorizationDecision, CoreServices, Identity, PluginManifest
from core.csrf import SessionCSRF
from core.plugins import PluginManager, PluginSource
from core.plugin_storage import (PluginStorageError,
                                 SQLitePluginStorageProvider)
from flask import Flask


class _Host:
    def current_identity(self):
        return Identity("synthetic-user", "synthetic-account", "client")

    def authorize(self, _request):
        return AuthorizationDecision(True)

    def emit(self, *_args):
        return None


class PluginStorageTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1] / "devdata"
        root.mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="plugin-storage-", dir=root))
        self.provider = SQLitePluginStorageProvider(self.root / "plugin-data")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_storage_is_durable_and_isolated_by_host_bound_plugin_scope(self):
        alpha = self.provider.for_plugin("alpha")
        beta = self.provider.for_plugin("beta")
        with alpha.transaction() as db:
            db.execute("CREATE TABLE records(value TEXT NOT NULL)")
            db.execute("INSERT INTO records VALUES('synthetic-alpha')")
        with beta.transaction() as db:
            db.execute("CREATE TABLE records(value TEXT NOT NULL)")
            db.execute("INSERT INTO records VALUES('synthetic-beta')")
        db = alpha.connect()
        try:
            self.assertEqual(db.execute("SELECT value FROM records").fetchone()[0],
                             "synthetic-alpha")
        finally:
            db.close()
        db = beta.connect()
        try:
            self.assertEqual(db.execute("SELECT value FROM records").fetchone()[0],
                             "synthetic-beta")
        finally:
            db.close()
        if os.name != "nt":
            self.assertEqual((self.root / "plugin-data" / "alpha").stat().st_mode & 0o777,
                             0o700)
            self.assertEqual((self.root / "plugin-data" / "alpha" / "plugin.sqlite3")
                             .stat().st_mode & 0o777, 0o600)

    def test_transaction_rolls_back_and_plugin_id_is_validated(self):
        store = self.provider.for_plugin("alpha")
        with self.assertRaises(RuntimeError):
            with store.transaction() as db:
                db.execute("CREATE TABLE state(value TEXT)")
                db.execute("INSERT INTO state VALUES('rolled-back')")
                raise RuntimeError("synthetic failure")
        db = store.connect()
        try:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='state'").fetchone())
        finally:
            db.close()
        for invalid in ("../beta", "", "Upper", "a/b"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.provider.for_plugin(invalid)

    def test_versioned_migrations_are_atomic_and_idempotent(self):
        store = self.provider.for_plugin("alpha")
        migrations = {
            1: lambda db: db.execute("CREATE TABLE records(id INTEGER PRIMARY KEY, value TEXT)"),
            2: lambda db: db.execute("ALTER TABLE records ADD COLUMN updated INTEGER NOT NULL DEFAULT 0"),
        }
        self.assertEqual(store.migrate(migrations), 2)
        self.assertEqual(store.migrate(migrations), 2)
        self.assertEqual(store.migrate({1: migrations[1], 2: migrations[2]}, target_version=2), 2)
        with self.assertRaises(PluginStorageError):
            self.provider.for_plugin("beta").migrate({1: migrations[1]}, target_version=2)
        bad = {3: lambda db: (db.execute("INSERT INTO records(value) VALUES('rolled back')"),
                              (_ for _ in ()).throw(RuntimeError("migration failed")))}
        with self.assertRaises(RuntimeError):
            store.migrate({1: migrations[1], 2: migrations[2], **bad}, target_version=3)
        db = store.connect()
        try:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM records").fetchone()[0], 0)
        finally:
            db.close()

    def test_concurrent_writes_are_serialized_and_backup_is_consistent(self):
        store = self.provider.for_plugin("alpha")
        store.migrate({1: lambda db: db.execute(
            "CREATE TABLE counter(value INTEGER NOT NULL)")}, target_version=1)
        with store.transaction() as db:
            db.execute("INSERT INTO counter VALUES(0)")

        def increment(_):
            with store.transaction() as db:
                db.execute("UPDATE counter SET value=value+1")

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(increment, range(20)))
        backup = self.provider.backup_to(self.root / "private-backup")
        self.assertEqual(set(backup), {"alpha"})
        snap = sqlite3.connect(backup["alpha"]["path"])
        try:
            self.assertEqual(snap.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(snap.execute("SELECT value FROM counter").fetchone()[0], 20)
        finally:
            snap.close()

    def test_plugin_manager_binds_storage_only_for_host_approved_sources(self):
        captured = {}

        class Probe:
            def __init__(self, key):
                self.key = key

            def register(self, context):
                captured[self.key] = context.services.plugin_ports

            def initialize(self, _context):
                return None

            def shutdown(self, _context):
                return None

        sources = [
            PluginSource(PluginManifest("approved", "1.0.0", "approved:create_plugin"),
                         lambda: Probe("approved"), port_keys=("core.plugin_storage",)),
            PluginSource(PluginManifest("unapproved", "1.0.0", "unapproved:create_plugin"),
                         lambda: Probe("unapproved")),
        ]
        host = _Host()
        services = CoreServices(identity=host, authorization=host, audit=host,
                                plugin_ports={"core.plugin_storage": self.provider})
        manager = PluginManager(Flask("plugin-storage-scope"), services,
                                trusted_plugins=("approved", "unapproved"),
                                csrf_protector=SessionCSRF())
        manager.discover(sources)
        manager.activate(("approved", "unapproved"))
        handle = captured["approved"]["core.plugin_storage"]
        self.assertEqual(type(handle).__name__, "SQLitePluginStorage")
        self.assertFalse(hasattr(handle, "for_plugin"))
        self.assertFalse(hasattr(handle, "backup_to"))
        self.assertEqual(dict(captured["unapproved"]), {})
        with handle.transaction() as db:
            db.execute("CREATE TABLE private_records(value TEXT)")
        self.assertEqual(manager.states, {"approved": "enabled", "unapproved": "enabled"})

    @unittest.skipIf(os.name == "nt", "symlink permissions differ on Windows")
    def test_database_symlink_is_rejected(self):
        store = self.provider.for_plugin("alpha")
        store._directory.mkdir(parents=True, mode=0o700)
        target = self.root / "outside.sqlite3"
        target.touch(mode=0o600)
        (store._directory / "plugin.sqlite3").symlink_to(target)
        with self.assertRaises(PluginStorageError):
            store.connect()


if __name__ == "__main__":
    unittest.main()
