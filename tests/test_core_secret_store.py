"""Synthetic tests for the Core encrypted Secret Store."""
from pathlib import Path
from contextlib import closing
import tempfile
import unittest
import sqlite3

from core.secret_store import (
    FileSecretKeyProvider,
    SecretAccessDenied,
    SecretConflict,
    SecretNamespace,
    SecretStore,
    SecretUnavailable,
)


class FakeKeyProvider:
    def __init__(self):
        self.keys = {"k1": b"1" * 32}
        self.active_id = "k1"

    def active_key(self):
        return self.active_id, self.keys[self.active_id]

    def key(self, key_id):
        return self.keys.get(key_id)


class CoreSecretStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="core-secret-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.keys = FakeKeyProvider()
        self.database = self.root / "standalone.sqlite3"
        self.store = SecretStore(self.database, self.keys)
        self.store.initialize_schema()

    def put(self, *, plugin="core", scope="core", scope_id="global",
            name="smtp-password", value="synthetic-secret"):
        return self.store.put(plugin_id=plugin, scope=scope, scope_id=scope_id,
                              name=name, value=value, actor_ref="user:test-1")

    def get(self, reference, *, plugin="core", scope="core", scope_id="global",
            name="smtp-password"):
        return self.store.get(reference, plugin_id=plugin, scope=scope,
                              scope_id=scope_id, name=name)

    def test_ciphertext_is_persisted_and_audit_excludes_secret_value(self):
        reference, revision = self.put()
        self.assertEqual(revision, 1)
        self.assertEqual(self.get(reference), "synthetic-secret")
        raw = self.database.read_bytes()
        self.assertNotIn(b"synthetic-secret", raw)
        self.assertTrue(self.store.is_configured(reference, plugin_id="core",
                          scope="core", scope_id="global", name="smtp-password"))
        import sqlite3
        with closing(sqlite3.connect(self.database)) as db:
            audit = db.execute("SELECT actor_ref,action FROM core_secret_audit").fetchall()
        self.assertEqual(audit, [("user:test-1", "created")])

    def test_plugin_namespace_is_bound_to_plugin_and_cannot_access_core_scope(self):
        reference, _ = self.put(plugin="ticker", scope="plugin", scope_id="global",
                                name="imap-password")
        namespace = SecretNamespace(self.store, "ticker")
        self.assertEqual(namespace.get(reference, name="imap-password"), "synthetic-secret")
        with self.assertRaises(SecretAccessDenied):
            self.get(reference, plugin="maily", scope="plugin", name="imap-password")
        self.assertFalse(hasattr(namespace, "put"))

    def test_secret_is_scoped_to_account_and_user(self):
        reference, _ = self.put(plugin="ticker", scope="account", scope_id="acct-1",
                                name="support-password")
        with self.assertRaises(SecretAccessDenied):
            self.get(reference, plugin="ticker", scope="account", scope_id="acct-2",
                     name="support-password")
        with self.assertRaises(SecretAccessDenied):
            self.get(reference, plugin="ticker", scope="user", scope_id="acct-1",
                     name="support-password")

    def test_update_uses_revision_and_replaces_value_atomically(self):
        reference, revision = self.put()
        updated, new_revision = self.store.put(plugin_id="core", scope="core",
            scope_id="global", name="smtp-password", value="next-synthetic-secret",
            actor_ref="user:test-1", expected_revision=revision)
        self.assertEqual(updated, reference)
        self.assertEqual(new_revision, revision + 1)
        self.assertEqual(self.get(reference), "next-synthetic-secret")
        with self.assertRaises(SecretConflict):
            self.store.put(plugin_id="core", scope="core", scope_id="global",
                name="smtp-password", value="stale-write", actor_ref="user:test-1",
                expected_revision=revision)

    def test_revoked_reference_cannot_be_read_or_reported_configured(self):
        reference, _ = self.put()
        self.assertTrue(self.store.revoke(reference, plugin_id="core", scope="core",
            scope_id="global", name="smtp-password", actor_ref="user:test-1"))
        with self.assertRaises(SecretAccessDenied):
            self.get(reference)
        self.assertFalse(self.store.is_configured(reference, plugin_id="core",
            scope="core", scope_id="global", name="smtp-password"))
        replacement, revision = self.put(value="replacement-synthetic-secret")
        self.assertNotEqual(replacement, reference)
        self.assertEqual(revision, 1)
        with self.assertRaises(SecretAccessDenied):
            self.get(reference)
        self.assertEqual(self.get(replacement), "replacement-synthetic-secret")

    def test_key_rotation_reencrypts_and_preserves_readability(self):
        reference, revision = self.put()
        self.keys.keys["k2"] = b"2" * 32
        self.keys.active_id = "k2"
        self.assertEqual(self.store.rotate_encryption_key(actor_ref="user:test-1"), 1)
        self.assertEqual(self.get(reference), "synthetic-secret")
        import sqlite3
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT key_id,revision FROM core_secret_items WHERE reference=?",
                             (reference,)).fetchone()
        self.assertEqual(row, ("k2", revision + 1))

    def test_missing_historical_key_fails_closed(self):
        reference, _ = self.put()
        self.keys.keys.clear()
        with self.assertRaises(SecretUnavailable):
            self.get(reference)

    def test_file_provider_refuses_missing_key_without_creating_it(self):
        directory = self.root / "keys"
        directory.mkdir()
        provider = FileSecretKeyProvider(directory)
        with self.assertRaises(SecretUnavailable):
            provider.active_key()
        self.assertEqual(list(directory.iterdir()), [])

    def test_ciphertext_tampering_fails_authentication(self):
        reference, _ = self.put()
        import sqlite3
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("UPDATE core_secret_items SET ciphertext=? WHERE reference=?",
                       (b"tampered", reference))
            db.commit()
        with self.assertRaises(SecretUnavailable):
            self.get(reference)

    def test_schema_initialization_is_idempotent(self):
        self.store.initialize_schema()
        self.store.initialize_schema()
        import sqlite3
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT version FROM core_secret_schema").fetchone(), (2,))

    def test_v1_upgrade_preserves_revoked_rows_and_allows_fresh_reference(self):
        legacy = self.root / "legacy-secret.sqlite3"
        with closing(sqlite3.connect(legacy)) as db:
            db.executescript("""
                CREATE TABLE core_secret_schema(singleton INTEGER PRIMARY KEY, version INTEGER NOT NULL);
                INSERT INTO core_secret_schema VALUES(1,1);
                CREATE TABLE core_secret_items(
                    reference TEXT PRIMARY KEY, plugin_id TEXT NOT NULL, scope TEXT NOT NULL,
                    scope_id TEXT NOT NULL, name TEXT NOT NULL, key_id TEXT NOT NULL,
                    nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, revision INTEGER NOT NULL,
                    status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    UNIQUE(plugin_id,scope,scope_id,name));
                INSERT INTO core_secret_items VALUES(
                    'sec_old', 'core', 'core', 'global', 'smtp-password', 'k1',
                    x'00', x'', 2, 'revoked', 'old', 'old');
            """)
        upgraded = SecretStore(legacy, self.keys)
        upgraded.initialize_schema()
        with closing(sqlite3.connect(legacy)) as db:
            self.assertEqual(db.execute("SELECT version FROM core_secret_schema").fetchone(), (2,))
            self.assertEqual(db.execute("SELECT reference,status FROM core_secret_items").fetchall(),
                             [("sec_old", "revoked")])
        reference, revision = upgraded.put(plugin_id="core", scope="core", scope_id="global",
            name="smtp-password", value="fresh-secret", actor_ref="user:test-1")
        self.assertEqual(revision, 1)
        self.assertNotEqual(reference, "sec_old")
        with self.assertRaises(SecretAccessDenied):
            upgraded.get("sec_old", plugin_id="core", scope="core", scope_id="global",
                         name="smtp-password")


if __name__ == "__main__":
    unittest.main()
