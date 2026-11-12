"""Synthetic tests for scoped, typed Core settings."""
from contextlib import closing
from pathlib import Path
import sqlite3
import threading
import tempfile
import unittest
from types import SimpleNamespace

from core.configuration import (
    ConfigurationConflict,
    ConfigurationError,
    ConfigurationSchema,
    CoreSettingsAccess,
    CoreSettingsStore,
)
from core.contracts import (AuthorizationDecision, ClientContext, CoreServices,
                            Identity)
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

    def _access(self, *, identity, authorization, client_context=None, delegation=None):
        services = CoreServices(
            identity=SimpleNamespace(current_identity=lambda: identity),
            authorization=authorization,
            audit=SimpleNamespace(emit=lambda *_args: None),
            client_context=client_context,
            delegation=delegation,
        )
        account_schema = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [{"key": "region", "type": "text", "scopes": ["account"]}]})
        core_schema = ConfigurationSchema.from_mapping("core", 1, {"version": 1,
            "fields": [{"key": "name", "type": "text", "scopes": ["core"]}]})
        self.store.register_schema(account_schema)
        self.store.register_schema(core_schema)
        return CoreSettingsAccess(self.store, services,
            {"ticker": account_schema, "core": core_schema},
            actor_ref=lambda actor: "actor-synthetic")

    def test_access_derives_account_scope_and_rejects_browser_scope_id(self):
        identity = Identity("user-synthetic", "account-a", "client")
        seen = []
        access = self._access(identity=identity,
            authorization=SimpleNamespace(authorize=lambda request: (
                seen.append(request) or AuthorizationDecision(True))),
            client_context=lambda: ClientContext("account-a", "account-a"))
        access.write("ticker", scope="account", values={"region": "eu"},
                     expected_revision=0)
        self.assertEqual(access.read("ticker", scope="account")["values"], {"region": "eu"})
        self.assertEqual(seen[0].client.owner_account_id, "account-a")
        with self.assertRaises(TypeError):
            access.read("ticker", scope="account", scope_id="account-b")

    def test_access_denial_and_revocation_inside_write_leave_no_rows(self):
        identity = Identity("user-synthetic", "account-a", "client")
        calls = {"auth": 0, "delegation": 0}

        def authorize(_request):
            calls["auth"] += 1
            return AuthorizationDecision(True, delegation_id="delegation-synthetic")

        def revalidate(_delegation_id):
            calls["delegation"] += 1
            return calls["delegation"] == 1

        access = self._access(identity=identity,
            authorization=SimpleNamespace(authorize=authorize),
            client_context=lambda: ClientContext("account-a", "account-a"),
            delegation=SimpleNamespace(revalidate=revalidate))
        with self.assertRaises(PermissionError):
            access.write("ticker", scope="account", values={"region": "eu"},
                         expected_revision=0)
        self.assertEqual(self.store.read(
            ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
                "fields": [{"key": "region", "type": "text", "scopes": ["account"]}]}),
            scope="account", scope_id="account-a")["revision"], 0)
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_settings_audit").fetchone()[0], 0)
        self.assertEqual(calls, {"auth": 2, "delegation": 2})

    def test_global_configuration_requires_authenticated_superadmin_and_core_grant(self):
        schema_core = ConfigurationSchema.from_mapping("core", 1, {"version": 1,
            "fields": [{"key": "name", "type": "text", "scopes": ["core"]}]})
        client = Identity("user-synthetic", None, "client")
        access = self._access(identity=client,
            authorization=SimpleNamespace(authorize=lambda _request: AuthorizationDecision(True)))
        with self.assertRaises(PermissionError):
            access.read("core", scope="core")
        admin = Identity("admin-synthetic", None, "superadmin")
        access = self._access(identity=admin,
            authorization=SimpleNamespace(authorize=lambda request: (
                AuthorizationDecision(request.permission == "admin:core"))))
        self.assertEqual(access.read("core", scope="core")["schema_version"], schema_core.version)

    def test_defaults_and_scopes_are_separate(self):
        self.store.register_schema(self.schema)
        global_values = self.store.read(self.schema, scope="core", scope_id="global")
        self.assertEqual(global_values["revision"], 0)
        self.assertEqual(global_values["values"]["smtp_port"], 465)
        self.assertNotIn("support_mailbox", global_values["values"])
        plugin_schema = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [{"key": "support_mailbox", "type": "text",
                        "scopes": ["plugin"], "default": "support@example.test"}]})
        self.store.register_schema(plugin_schema)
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
        self.store.register_schema(bad)
        for values in ({"port": True}, {"port": 70000}, {"mode": "clear"},
                       {"endpoint": "file:///etc/passwd"}, {"not_declared": 1}):
            with self.subTest(values=values), self.assertRaises(ConfigurationError):
                self.store.write(bad, scope="core", scope_id="global", values=values,
                                 actor_ref="admin:synthetic", expected_revision=0)
        with self.assertRaises(ConfigurationError):
            ConfigurationSchema.from_mapping("core", 1, {"version": 1, "fields": [
                {"key": "mode", "type": "select", "scopes": ["core"]}]})

    def test_required_and_scope_validation(self):
        self.store.register_schema(self.schema)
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
        self.store.register_schema(self.schema)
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
        self.store.register_schema(plugin_schema)
        with self.assertRaises(ConfigurationError):
            self.store.write(plugin_schema, scope="plugin", scope_id="global",
                values={"mail_password": reference}, actor_ref="admin:synthetic",
                expected_revision=0)
        core_schema = ConfigurationSchema.from_mapping("core", 1, {"version": 1,
            "fields": [{"key": "mail_password", "type": "secret", "scopes": ["core"]}]})
        self.store.register_schema(core_schema)
        self.store.write(core_schema, scope="core", scope_id="global",
            values={"mail_password": reference}, actor_ref="admin:synthetic",
            expected_revision=0)
        view = self.store.read(core_schema, scope="core", scope_id="global")
        self.assertEqual(view["values"]["mail_password"], {"configured": True})
        with closing(sqlite3.connect(self.database)) as db:
            audit = db.execute("SELECT setting_key,action FROM core_settings_audit").fetchall()
        self.assertEqual(audit, [("mail_password", "created")])
        self.assertNotIn("never-store-in-plain", self.database.read_bytes().decode("latin1"))

    def test_secret_and_settings_reference_commit_atomically(self):
        core_schema = ConfigurationSchema.from_mapping("core", 1, {"version": 1,
            "fields": [{"key": "mail_password", "type": "secret", "scopes": ["core"]}]})
        self.store.register_schema(core_schema)
        revision = self.store.write_secret(core_schema, "mail_password",
            "synthetic-atomic-password", scope="core", scope_id="global",
            actor_ref="admin:synthetic", expected_revision=0,
            authorize=lambda: True)
        self.assertEqual(revision, 1)
        self.assertEqual(self.store.read(core_schema, scope="core", scope_id="global")
            ["values"]["mail_password"], {"configured": True})
        self.assertNotIn("synthetic-atomic-password", self.database.read_bytes().decode("latin1"))

    def test_secret_write_rolls_back_when_authorization_or_key_provisioning_fails(self):
        core_schema = ConfigurationSchema.from_mapping("core", 1, {"version": 1,
            "fields": [{"key": "mail_password", "type": "secret", "scopes": ["core"]}]})
        self.store.register_schema(core_schema)
        with self.assertRaises(PermissionError):
            self.store.write_secret(core_schema, "mail_password", "synthetic-denied",
                scope="core", scope_id="global", actor_ref="admin:synthetic",
                expected_revision=0, authorize=lambda: False)
        self.secrets.key_provider = type("UnavailableKeys", (), {
            "active_key": lambda _self: (_ for _ in ()).throw(RuntimeError("synthetic key failure")),
            "key": lambda _self, _key_id: None,
        })()
        with self.assertRaisesRegex(RuntimeError, "synthetic key failure"):
            self.store.write_secret(core_schema, "mail_password", "synthetic-key-failure",
                scope="core", scope_id="global", actor_ref="admin:synthetic",
                expected_revision=0, authorize=lambda: True)
        self.assertEqual(self.store.read(core_schema, scope="core", scope_id="global")
            ["revision"], 0)
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_secret_items").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_secret_audit").fetchone(), (0,))

    def test_concurrent_secret_writes_use_settings_revision_cas(self):
        core_schema = ConfigurationSchema.from_mapping("core", 1, {"version": 1,
            "fields": [{"key": "mail_password", "type": "secret", "scopes": ["core"]}]})
        self.store.register_schema(core_schema)
        barrier = threading.Barrier(2)
        outcomes = []

        def write(value):
            barrier.wait()
            try:
                outcomes.append(self.store.write_secret(core_schema, "mail_password", value,
                    scope="core", scope_id="global", actor_ref="admin:synthetic",
                    expected_revision=0, authorize=lambda: True))
            except ConfigurationConflict:
                outcomes.append("conflict")

        threads = [threading.Thread(target=write, args=(value,)) for value in
                   ("synthetic-concurrent-one", "synthetic-concurrent-two")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertCountEqual(outcomes, [1, "conflict"])
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_secret_items").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_secret_audit").fetchone(), (1,))

    def test_schema_initialization_is_idempotent(self):
        self.store.initialize_schema()
        self.store.initialize_schema()
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT version FROM core_settings_schema").fetchone(), (2,))

    def test_unknown_settings_schema_version_fails_closed(self):
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("UPDATE core_settings_schema SET version=0 WHERE singleton=1")
            db.commit()
        with self.assertRaises(ConfigurationError):
            self.store.initialize_schema()

    def test_v1_settings_schema_migrates_additively_and_preserves_rows(self):
        legacy = Path(self.temp.name) / "legacy-v1.sqlite"
        with closing(sqlite3.connect(legacy)) as db:
            db.executescript("""
                CREATE TABLE core_settings_schema(singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL);
                INSERT INTO core_settings_schema VALUES(1,1);
                CREATE TABLE core_setting_scopes(plugin_id TEXT NOT NULL,scope TEXT NOT NULL,scope_id TEXT NOT NULL,revision INTEGER NOT NULL,updated_at TEXT NOT NULL,PRIMARY KEY(plugin_id,scope,scope_id));
                CREATE TABLE core_setting_values(plugin_id TEXT NOT NULL,scope TEXT NOT NULL,scope_id TEXT NOT NULL,setting_key TEXT NOT NULL,value_json TEXT NOT NULL,updated_at TEXT NOT NULL,PRIMARY KEY(plugin_id,scope,scope_id,setting_key),FOREIGN KEY(plugin_id,scope,scope_id) REFERENCES core_setting_scopes(plugin_id,scope,scope_id) ON DELETE CASCADE);
                CREATE TABLE core_settings_audit(id INTEGER PRIMARY KEY AUTOINCREMENT,occurred_at TEXT NOT NULL,actor_ref TEXT NOT NULL,plugin_id TEXT NOT NULL,scope TEXT NOT NULL,scope_id TEXT NOT NULL,setting_key TEXT NOT NULL,action TEXT NOT NULL,revision INTEGER NOT NULL);
                INSERT INTO core_setting_scopes VALUES('ticker','plugin','global',1,'synthetic-time');
                INSERT INTO core_setting_values VALUES('ticker','plugin','global','mailbox','"support@example.test"','synthetic-time');
                INSERT INTO core_settings_audit(occurred_at,actor_ref,plugin_id,scope,scope_id,setting_key,action,revision) VALUES('synthetic-time','actor-synthetic','ticker','plugin','global','mailbox','created',1);
            """)
        legacy_store = CoreSettingsStore(legacy)
        legacy_store.initialize_schema()
        legacy_store.verify_schema()
        upgraded = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [{"key": "mailbox", "type": "text", "scopes": ["plugin"]}]})
        legacy_store.register_schema(upgraded)
        result = legacy_store.read(upgraded, scope="plugin", scope_id="global")
        self.assertEqual(result["revision"], 1)
        self.assertEqual(result["values"]["mailbox"], "support@example.test")
        with closing(sqlite3.connect(legacy)) as db:
            self.assertEqual(db.execute("SELECT version FROM core_settings_schema").fetchone(), (2,))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_settings_audit").fetchone(), (1,))

    def test_schema_registration_is_explicit_immutable_per_version_and_upgradeable(self):
        first = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [{"key": "mailbox", "type": "text", "scopes": ["plugin"]}]})
        with self.assertRaises(ConfigurationError):
            self.store.read(first, scope="plugin", scope_id="global")
        self.store.register_schema(first)
        changed_without_version = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [{"key": "mailbox", "type": "text", "scopes": ["plugin"],
                        "default": "support@example.test"}]})
        with self.assertRaisesRegex(ConfigurationError, "version increase"):
            self.store.register_schema(changed_without_version)
        upgraded = ConfigurationSchema.from_mapping("ticker", 2, {"version": 2,
            "fields": [{"key": "mailbox", "type": "text", "scopes": ["plugin"],
                        "default": "support@example.test"}]})
        self.store.register_schema(upgraded)
        self.assertEqual(self.store.verify_registered_schema(upgraded), None)
        with self.assertRaises(ConfigurationError):
            self.store.register_schema(first)

    def test_schema_upgrade_rejects_incompatible_values_and_rolls_back_ledger(self):
        first = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [{"key": "mailbox_port", "type": "text", "scopes": ["plugin"]}]})
        self.store.register_schema(first)
        self.store.write(first, scope="plugin", scope_id="global",
            values={"mailbox_port": "465"}, actor_ref="actor-synthetic", expected_revision=0)
        changed = ConfigurationSchema.from_mapping("ticker", 2, {"version": 2,
            "fields": [{"key": "mailbox_port", "type": "port", "scopes": ["plugin"]}]})

        with self.assertRaisesRegex(ConfigurationError, "incompatible with stored values"):
            self.store.register_schema(changed)

        self.assertEqual(self.store.read(first, scope="plugin", scope_id="global")
                         ["values"]["mailbox_port"], "465")
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute(
                "SELECT schema_version FROM core_setting_definitions WHERE plugin_id='ticker'")
                .fetchone(), (1,))

    def test_schema_upgrade_rejects_removed_populated_fields_but_allows_compatible_retyping(self):
        first = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [{"key": "region", "type": "text", "scopes": ["plugin"]}]})
        self.store.register_schema(first)
        self.store.write(first, scope="plugin", scope_id="global", values={"region": "eu"},
                         actor_ref="actor-synthetic", expected_revision=0)
        removed = ConfigurationSchema.from_mapping("ticker", 2,
            {"version": 2, "fields": []})
        with self.assertRaisesRegex(ConfigurationError, "orphan stored values"):
            self.store.register_schema(removed)

        compatible = ConfigurationSchema.from_mapping("ticker", 2, {"version": 2,
            "fields": [{"key": "region", "type": "select", "scopes": ["plugin"],
                        "options": ["eu", "us"]}]})
        self.store.register_schema(compatible)
        self.assertEqual(self.store.read(compatible, scope="plugin", scope_id="global")
                         ["values"]["region"], "eu")


if __name__ == "__main__":
    unittest.main()
