"""Synthetic tests for scoped, typed Core settings."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from core.configuration import (
    ConfigurationConflict,
    ConfigurationError,
    ConfigurationSchema,
    CoreSettingsStore,
)
from core.secret_store import SecretStore


class FakeKeyProvider:
    def active_key(self):
        return "test-key", b"k" * 32

    def key(self, key_id):
        return b"k" * 32 if key_id == "test-key" else None


def schema(plugin="core"):
    return ConfigurationSchema.from_mapping(plugin, 1, {"version": 1, "fields": [
        {"key": "platform_name", "type": "text", "scopes": ["core"],
         "required": True, "label": {"pt": "Nome", "en": "Name"}},
        {"key": "smtp_port", "type": "port", "scopes": ["core"], "default": 465},
        {"key": "smtp_tls", "type": "select", "scopes": ["core"],
         "options": ["implicit", "starttls"]},
        {"key": "support_mailbox", "type": "text", "scopes": ["plugin"],
         "default": "support@example.test"},
        {"key": "mail_password", "type": "secret", "scopes": ["plugin"]},
        {"key": "account_region", "type": "select", "scopes": ["account"],
         "options": ["eu", "us"]},
    ]})


class CoreConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="core-config-")
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.database = root / "standalone.sqlite3"
        self.secrets = SecretStore(self.database, FakeKeyProvider())
        self.secrets.initialize_schema()
        self.store = CoreSettingsStore(self.database, self.secrets)
        self.store.initialize_schema()
        self.schema = schema()

    def test_defaults_and_scopes_are_separate(self):
        global_values = self.store.read(self.schema, scope="core", scope_id="global")
        self.assertEqual(global_values["revision"], 0)
        self.assertEqual(global_values["values"]["smtp_port"], 465)
        self.assertNotIn("support_mailbox", global_values["values"])
        plugin_schema = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [{"key": "support_mailbox", "type": "text",
                        "scopes": ["plugin"], "default": "support@example.test"}]})
        self.store.write(plugin_schema, scope="plugin", scope_id="global",
            values={"support_mailbox": "help@example.test"}, actor_ref="admin:synthetic",
            expected_revision=0)
        plugin_values = self.store.read(plugin_schema, scope="plugin", scope_id="global")
        self.assertEqual(plugin_values["values"]["support_mailbox"], "help@example.test")
        self.assertNotIn("support_mailbox", self.store.read(self.schema,
            scope="core", scope_id="global")["values"])

    def test_typed_validation_rejects_bad_url_port_enum_and_unknown_key(self):
        bad = ConfigurationSchema.from_mapping("core", 1, {"version": 1, "fields": [
            {"key": "port", "type": "port", "scopes": ["core"]},
            {"key": "mode", "type": "select", "scopes": ["core"], "options": ["tls"]},
            {"key": "endpoint", "type": "url", "scopes": ["core"]},
        ]})
        for values in ({"port": True}, {"port": 70000}, {"mode": "clear"},
                       {"endpoint": "file:///etc/passwd"}, {"not_declared": 1}):
            with self.subTest(values=values), self.assertRaises(ConfigurationError):
                self.store.write(bad, scope="core", scope_id="global", values=values,
                                 actor_ref="admin:synthetic", expected_revision=0)
        with self.assertRaises(ConfigurationError):
            ConfigurationSchema.from_mapping("core", 1, {"version": 1, "fields": [
                {"key": "mode", "type": "select", "scopes": ["core"]}]})

    def test_required_and_scope_validation(self):
        with self.assertRaises(ConfigurationError):
            self.store.write(self.schema, scope="core", scope_id="global",
                values={"smtp_port": 587}, actor_ref="admin:synthetic", expected_revision=0)
        self.store.write(self.schema, scope="account", scope_id="acct-1",
            values={"account_region": "eu"}, actor_ref="admin:synthetic",
            expected_revision=0)
        account_values = self.store.read(self.schema, scope="account", scope_id="acct-1")
        self.assertEqual(account_values["values"], {"account_region": "eu"})
        with self.assertRaises(ConfigurationError):
            self.store.write(self.schema, scope="core", scope_id="global",
                values={"account_region": "eu"}, actor_ref="admin:synthetic",
                expected_revision=0)
        with self.assertRaises(ConfigurationError):
            self.store.read(self.schema, scope="account", scope_id="")

    def test_scope_revision_rejects_stale_concurrent_write(self):
        self.store.write(self.schema, scope="core", scope_id="global",
            values={"platform_name": "47Flare"}, actor_ref="admin:synthetic",
            expected_revision=0)
        with self.assertRaises(ConfigurationConflict):
            self.store.write(self.schema, scope="core", scope_id="global",
                values={"smtp_port": 587}, actor_ref="admin:synthetic",
                expected_revision=0)
        self.assertEqual(self.store.read(self.schema, scope="core",
            scope_id="global")["revision"], 1)

    def test_secret_values_are_never_returned_or_audited(self):
        reference, _ = self.secrets.put(plugin_id="core", scope="core", scope_id="global",
            name="mail_password", value="never-store-in-plain", actor_ref="admin:synthetic")
        # Core secrets live in Core scope; a plugin's secret cannot be pointed at it.
        plugin_schema = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [{"key": "mail_password", "type": "secret", "scopes": ["plugin"]}]})
        with self.assertRaises(ConfigurationError):
            self.store.write(plugin_schema, scope="plugin", scope_id="global",
                values={"mail_password": reference}, actor_ref="admin:synthetic",
                expected_revision=0)
        core_schema = ConfigurationSchema.from_mapping("core", 1, {"version": 1,
            "fields": [{"key": "mail_password", "type": "secret", "scopes": ["core"]}]})
        self.store.write(core_schema, scope="core", scope_id="global",
            values={"mail_password": reference}, actor_ref="admin:synthetic",
            expected_revision=0)
        view = self.store.read(core_schema, scope="core", scope_id="global")
        self.assertEqual(view["values"]["mail_password"], {"configured": True})
        with closing(sqlite3.connect(self.database)) as db:
            audit = db.execute("SELECT setting_key,action FROM core_settings_audit").fetchall()
        self.assertEqual(audit, [("mail_password", "created")])
        self.assertNotIn("never-store-in-plain", self.database.read_bytes().decode("latin1"))

    def test_schema_initialization_is_idempotent(self):
        self.store.initialize_schema()
        self.store.initialize_schema()
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT version FROM core_settings_schema").fetchone(), (1,))

    def test_unknown_settings_schema_version_fails_closed(self):
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("UPDATE core_settings_schema SET version=0 WHERE singleton=1")
            db.commit()
        with self.assertRaises(ConfigurationError):
            self.store.initialize_schema()


if __name__ == "__main__":
    unittest.main()
