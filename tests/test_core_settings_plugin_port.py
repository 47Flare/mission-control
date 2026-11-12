"""Synthetic host-to-plugin settings capability composition tests."""
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace

from core.app import create_core_app
from core.configuration import ConfigurationSchema, CoreSettingsAccess, CoreSettingsStore
from core.contracts import (AuthorizationDecision, ClientContext, CorePluginSettingsPort,
                            CoreServices, Identity, PluginManifest)
from core.csrf import SessionCSRF
from core.plugins import PluginSource


class CoreSettingsPluginPortTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="core-plugin-settings-")
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "core.sqlite3"
        self.store = CoreSettingsStore(self.database)
        self.store.initialize_schema()
        self.schema = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [
                {"key": "account_label", "type": "text", "scopes": ["account"]},
                {"key": "user_locale", "type": "text", "scopes": ["user"]},
                {"key": "plugin_mode", "type": "text", "scopes": ["plugin"]},
            ]})
        self.manifest_schema = {"version": 1, "fields": [
            {"key": "account_label", "type": "text", "scopes": ["account"]},
            {"key": "user_locale", "type": "text", "scopes": ["user"]},
            {"key": "plugin_mode", "type": "text", "scopes": ["plugin"]},
        ]}
        self.store.register_schema(self.schema)
        self.identity = Identity("user-synthetic", "account-a", "client")
        self.authorized = True
        self.services = CoreServices(
            identity=SimpleNamespace(current_identity=lambda: self.identity),
            authorization=SimpleNamespace(authorize=lambda _request: AuthorizationDecision(
                self.authorized)),
            audit=SimpleNamespace(emit=lambda *_args: None),
            client_context=lambda: ClientContext("account-a", "account-a"))
        self.access = CoreSettingsAccess(self.store, self.services,
            {"ticker": self.schema}, actor_ref=lambda _identity: "actor-synthetic")

    def test_app_injects_fixed_identity_settings_port_to_allowlisted_plugin(self):
        observed = {}

        class Probe:
            def register(inner_self, context):
                port = context.services.plugin_ports["ticker-settings"]
                observed["public_contract"] = isinstance(port, CorePluginSettingsPort)
                observed["has_secret_api"] = hasattr(port, "write_secret")
                observed["read"] = port.read(scope="account")
                observed["revision"] = port.write(scope="account",
                    values={"account_label": "Laboratório"}, expected_revision=0)
                with self.assertRaises(PermissionError):
                    port.read(scope="plugin")

            def initialize(inner_self, _context):
                pass

            def shutdown(inner_self, _context):
                pass

        source = PluginSource(PluginManifest("ticker", "1.0.0", "ticker:create_plugin",
            configuration=tuple(field["key"] for field in self.manifest_schema["fields"]),
            configuration_schema_version=1,
            configuration_schema=self.manifest_schema), Probe,
            port_keys=("ticker-settings",))
        app = create_core_app(
            secret_key="synthetic-settings-plugin-session-key-32",
            services=self.services, sources=(source,), enabled_plugins=("ticker",),
            trusted_plugins=("ticker",), csrf_protector=SessionCSRF(),
            host_config={"FLAREBO_LAB": "1"},
            template_folder=str(Path(__file__).resolve().parents[1] / "templates"),
            settings_access=self.access,
            settings_plugin_bindings={"ticker-settings": "ticker"},
            settings_routes=True)

        self.assertEqual(app.extensions["47flare.plugin_manager"].states["ticker"], "enabled")
        self.assertTrue(observed["public_contract"])
        self.assertFalse(observed["has_secret_api"])
        self.assertEqual(observed["read"]["revision"], 0)
        self.assertEqual(observed["revision"], 1)
        self.assertEqual(self.store.read(self.schema, scope="account", scope_id="account-a")
                         ["values"]["account_label"], "Laboratório")
        client = app.test_client()
        page = client.get("/dashboard/settings")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Definições da conta".encode(), page.data)
        self.assertEqual(client.get("/dashboard/admin/settings").status_code, 403)
        self.assertEqual(client.post("/dashboard/settings/ticker/account", data={
            "revision": "1", "setting.account_label": "sem csrf"}).status_code, 400)

    def test_settings_routes_require_explicit_access_and_boolean_opt_in(self):
        with self.assertRaisesRegex(ValueError, "explicit settings adapter"):
            create_core_app(
                secret_key="synthetic-settings-plugin-session-key-32",
                services=self.services, csrf_protector=SessionCSRF(),
                host_config={"FLAREBO_LAB": "1"}, settings_routes=True)
        with self.assertRaisesRegex(ValueError, "must be boolean"):
            create_core_app(
                secret_key="synthetic-settings-plugin-session-key-32",
                services=self.services, csrf_protector=SessionCSRF(),
                settings_routes=1)

    def test_binding_requires_matching_trusted_plugin_and_capability_allowlist(self):
        services = self.services
        trusted_source = PluginSource(PluginManifest(
            "ticker", "1.0.0", "ticker:create_plugin"), object(), port_keys=("allowed",))
        cases = (
            ((trusted_source,), ("ticker",), {"other": "ticker"}),
            ((trusted_source,), ("ticker",), {"allowed": "other"}),
            ((trusted_source,), (), {"allowed": "ticker"}),
        )
        for sources, trusted, bindings in cases:
            with self.subTest(bindings=bindings, trusted=trusted):
                with self.assertRaises(ValueError):
                    create_core_app(
                        secret_key="synthetic-settings-plugin-session-key-32",
                        services=services, sources=sources, trusted_plugins=trusted,
                        csrf_protector=SessionCSRF(), settings_access=self.access,
                        settings_plugin_bindings=bindings)

    def test_scoped_port_revalidates_authorization_and_cannot_read_global_scope(self):
        port = self.access.scoped_plugin_ports({"ticker-settings": "ticker"})[
            "ticker-settings"]
        with self.assertRaises(PermissionError):
            port.read(scope="plugin")
        self.authorized = False
        with self.assertRaises(PermissionError):
            port.write(scope="account", values={"account_label": "denied"},
                       expected_revision=0)
        snapshot = self.store.read(self.schema, scope="account", scope_id="account-a")
        self.assertEqual(snapshot["revision"], 0)
        self.assertIsNone(snapshot["values"]["account_label"])

    def test_composition_rejects_schema_different_from_approved_manifest(self):
        source = PluginSource(PluginManifest("ticker", "1.0.0", "ticker:create_plugin",
            configuration=("account_label",), configuration_schema_version=1,
            configuration_schema={"version": 1, "fields": [
                {"key": "account_label", "type": "text", "scopes": ["account"]}]}),
            object(), port_keys=("ticker-settings",))
        with self.assertRaisesRegex(ValueError, "schema does not match"):
            create_core_app(
                secret_key="synthetic-settings-plugin-session-key-32",
                services=self.services, sources=(source,), trusted_plugins=("ticker",),
                csrf_protector=SessionCSRF(), settings_access=self.access,
                settings_plugin_bindings={"ticker-settings": "ticker"})


if __name__ == "__main__":
    unittest.main()
