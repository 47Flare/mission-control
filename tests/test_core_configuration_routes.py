"""Synthetic HTTP tests for the opt-in Core settings administration UI."""
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace

from flask import Flask

from core.configuration import ConfigurationSchema, CoreSettingsAccess, CoreSettingsStore
from core.configuration_routes import register_core_settings_routes
from core.contracts import AuthorizationDecision, CoreServices, Identity
from core.csrf import SessionCSRF
from core.secret_store import SecretStore


class KeyProvider:
    def active_key(self):
        return "test-key", b"k" * 32

    def key(self, key_id):
        return b"k" * 32 if key_id == "test-key" else None


class CoreSettingsRoutesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="core-settings-http-")
        self.addCleanup(self.temp.cleanup)
        database = Path(self.temp.name) / "settings.sqlite"
        secrets = SecretStore(database, KeyProvider())
        secrets.initialize_schema()
        self.store = CoreSettingsStore(database, secrets)
        self.store.initialize_schema()
        self.schema = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [
                {"key": "mailbox", "type": "text", "scopes": ["plugin"],
                 "required": True, "default": "support@example.test"},
                {"key": "smtp_password", "type": "secret", "scopes": ["plugin"]},
            ]})
        self.store.register_schema(self.schema)
        self.identity = Identity("admin-synthetic", None, "superadmin")
        self.csrf = SessionCSRF()
        services = CoreServices(
            identity=SimpleNamespace(current_identity=lambda: self.identity),
            authorization=SimpleNamespace(authorize=lambda request:
                AuthorizationDecision(request.permission == "admin:core")),
            audit=SimpleNamespace(emit=lambda *_args: None))
        access = CoreSettingsAccess(self.store, services, {"ticker": self.schema},
                                    actor_ref=lambda _identity: "actor-synthetic")
        self.app = Flask(__name__, template_folder=str(
            Path(__file__).resolve().parents[1] / "templates"))
        self.app.secret_key = "synthetic-settings-session-key-32-bytes"
        self.app.config["FLAREBO_LAB"] = "1"
        self.app.extensions["47flare.csrf"] = self.csrf
        self.app.extensions["47flare.plugin_manager"] = SimpleNamespace(services=services)
        self.assertTrue(register_core_settings_routes(self.app, access))

        @self.app.get("/__csrf")
        def csrf_token():
            return self.csrf.token()

        self.client = self.app.test_client()
        self.token = self.client.get("/__csrf").get_data(as_text=True)

    def test_admin_can_read_and_update_setting_with_csrf(self):
        page = self.client.get("/dashboard/admin/settings")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"support@example.test", page.data)
        response = self.client.post("/dashboard/admin/settings/ticker/plugin", data={
            "csrf_token": self.token, "revision": "0", "setting.mailbox": "help@example.test"})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.store.read(self.schema, scope="plugin",
            scope_id="global")["values"]["mailbox"], "help@example.test")

    def test_csrf_and_superadmin_authorization_are_required(self):
        bad_csrf = self.client.post("/dashboard/admin/settings/ticker/plugin",
                                    data={"revision": "0", "setting.mailbox": "bad"})
        self.assertEqual(bad_csrf.status_code, 400)
        self.identity = Identity("client-synthetic", "account-a", "client")
        self.assertEqual(self.client.get("/dashboard/admin/settings").status_code, 403)

    def test_secret_reference_and_value_never_appear_in_html(self):
        reference, _ = self.app.extensions["47flare.core_settings_access"].store.secret_store.put(
            plugin_id="ticker", scope="plugin", scope_id="global", name="smtp_password",
            value="synthetic-secret-value", actor_ref="actor-synthetic")
        self.store.write(self.schema, scope="plugin", scope_id="global",
            values={"mailbox": "support@example.test", "smtp_password": reference},
            actor_ref="actor-synthetic", expected_revision=0)
        page = self.client.get("/dashboard/admin/settings")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Segredo configurado: sim", page.data)
        self.assertNotIn(reference.encode(), page.data)
        self.assertNotIn(b"synthetic-secret-value", page.data)
        self.assertNotIn(b"setting.smtp_password", page.data)


if __name__ == "__main__":
    unittest.main()
