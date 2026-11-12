"""Synthetic tests for scoped, typed Core settings."""
from contextlib import closing
from pathlib import Path
import sqlite3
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
