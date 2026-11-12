"""Synthetic HTTP tests for the opt-in Core settings administration UI."""
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace

from flask import Flask

from core.configuration import ConfigurationSchema, CoreSettingsAccess, CoreSettingsStore
from core.configuration_routes import register_core_settings_routes
from core.contracts import (AuthorizationDecision, ClientContext, CoreServices,
                            Identity)
from core.csrf import SessionCSRF
from core.secret_store import SecretAccessDenied, SecretStore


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
        self.secrets = SecretStore(database, KeyProvider())
        self.secrets.initialize_schema()
        self.store = CoreSettingsStore(database, self.secrets)
        self.store.initialize_schema()
        self.schema = ConfigurationSchema.from_mapping("ticker", 1, {"version": 1,
            "fields": [
                {"key": "mailbox", "type": "text", "scopes": ["plugin"],
                 "required": True, "default": "support@example.test"},
                {"key": "smtp_password", "type": "secret", "scopes": ["plugin"]},
                {"key": "account_label", "type": "text", "scopes": ["account"]},
                {"key": "user_locale", "type": "text", "scopes": ["user"]},
            ]})
        self.store.register_schema(self.schema)
        self.identity = Identity("admin-synthetic", None, "superadmin")
        self.configure_allowed = False
        self.authorization_calls = 0
        self.admin_authorization_calls = 0
        self.deny_admin_on_call = None
        self.revoke_on_second_check = False
        self.csrf = SessionCSRF()
        services = CoreServices(
            identity=SimpleNamespace(current_identity=lambda: self.identity),
            authorization=SimpleNamespace(authorize=self._authorize),
            audit=SimpleNamespace(emit=lambda *_args: None),
            client_context=lambda: ClientContext("account-a", "account-a"))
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

    def _authorize(self, request):
        if request.permission == "admin:core":
            self.admin_authorization_calls += 1
            allowed = self.identity.role == "superadmin"
            if self.deny_admin_on_call == self.admin_authorization_calls:
                allowed = False
            return AuthorizationDecision(allowed)
        if request.permission == "ticker:configure":
            self.authorization_calls += 1
            allowed = self.configure_allowed
            if self.revoke_on_second_check and self.authorization_calls >= 2:
                allowed = False
            return AuthorizationDecision(allowed)
        return AuthorizationDecision(False)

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

    def test_admin_can_set_and_rotate_secret_without_leaking_it(self):
        page = self.client.get("/dashboard/admin/settings")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"/dashboard/admin/settings/ticker/plugin/secret/smtp_password", page.data)
        self.assertIn(b'type="password" name="secret_value"', page.data)
        first = "synthetic-first-password"
        response = self.client.post(
            "/dashboard/admin/settings/ticker/plugin/secret/smtp_password", data={
                "csrf_token": self.token, "revision": "0", "secret_value": first})
        self.assertEqual(response.status_code, 303)
        self.assertNotIn(first.encode(), response.get_data())
        snapshot = self.store.read(self.schema, scope="plugin", scope_id="global")
        self.assertEqual(snapshot["values"]["smtp_password"], {"configured": True})
        self.assertEqual(self._read_secret("smtp_password"), first)
        page = self.client.get("/dashboard/admin/settings")
        self.assertIn(b"Segredo configurado: sim", page.data)
        self.assertNotIn(first.encode(), page.data)

        second = "synthetic-rotated-password"
        rotated = self.client.post(
            "/dashboard/admin/settings/ticker/plugin/secret/smtp_password", data={
                "csrf_token": self.token, "revision": "1", "secret_value": second})
        self.assertEqual(rotated.status_code, 303)
        self.assertEqual(self._read_secret("smtp_password"), second)
        reference = self._read_reference("smtp_password")
        stale = self.client.post(
            "/dashboard/admin/settings/ticker/plugin/secret/smtp_password/revoke", data={
                "csrf_token": self.token, "revision": "1"})
        self.assertEqual(stale.status_code, 303)
        self.assertIn(b"revision_changed", stale.headers["Location"].encode())
        revoked = self.client.post(
            "/dashboard/admin/settings/ticker/plugin/secret/smtp_password/revoke", data={
                "csrf_token": self.token, "revision": "2"})
        self.assertEqual(revoked.status_code, 303)
        self.assertFalse(self.store.read(self.schema, scope="plugin", scope_id="global")
                         ["values"]["smtp_password"]["configured"])
        with self.assertRaises(SecretAccessDenied):
            self.secrets.get(reference, plugin_id="ticker", scope="plugin",
                             scope_id="global", name="smtp_password")
        self.assertNotIn(second.encode(), revoked.get_data())
        raw = (self.store.database).read_bytes()
        self.assertNotIn(first.encode(), raw)
        self.assertNotIn(second.encode(), raw)

    def _read_reference(self, key):
        db = self.store._connect()
        try:
            import json
            return json.loads(db.execute("""SELECT value_json FROM core_setting_values
                WHERE plugin_id='ticker' AND scope='plugin' AND scope_id='global'
                AND setting_key=?""", (key,)).fetchone()[0])
        finally:
            db.close()

    def _read_secret(self, key):
        return self.secrets.get(self._read_reference(key), plugin_id="ticker",
            scope="plugin", scope_id="global", name=key)

    def test_secret_route_requires_csrf_and_live_admin_authorization(self):
        bad_csrf = self.client.post(
            "/dashboard/admin/settings/ticker/plugin/secret/smtp_password", data={
                "revision": "0", "secret_value": "synthetic-secret"})
        self.assertEqual(bad_csrf.status_code, 400)
        self.admin_authorization_calls = 0
        self.deny_admin_on_call = 3
        denied = self.client.post(
            "/dashboard/admin/settings/ticker/plugin/secret/smtp_password", data={
                "csrf_token": self.token, "revision": "0",
                "secret_value": "synthetic-denied-secret"})
        self.assertEqual(denied.status_code, 303)
        self.assertFalse(self.store.read(self.schema, scope="plugin",
            scope_id="global")["values"]["smtp_password"]["configured"])

        created = self.client.post(
            "/dashboard/admin/settings/ticker/plugin/secret/smtp_password", data={
                "csrf_token": self.token, "revision": "0",
                "secret_value": "synthetic-revocation-guard"})
        self.assertEqual(created.status_code, 303)
        self.admin_authorization_calls = 0
        self.deny_admin_on_call = 3
        denied_revoke = self.client.post(
            "/dashboard/admin/settings/ticker/plugin/secret/smtp_password/revoke", data={
                "csrf_token": self.token, "revision": "1"})
        self.assertEqual(denied_revoke.status_code, 303)
        self.assertTrue(self.store.read(self.schema, scope="plugin",
            scope_id="global")["values"]["smtp_password"]["configured"])

    def test_client_scoped_settings_use_core_context_and_permission(self):
        self.identity = Identity("client-user", "account-a", "client")
        self.configure_allowed = True
        page = self.client.get("/dashboard/settings")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"account_label", page.data)
        self.assertIn(b"user_locale", page.data)
        response = self.client.post("/dashboard/settings/ticker/account", data={
            "csrf_token": self.token, "revision": "0",
            "setting.account_label": "Conta A"})
        self.assertEqual(response.status_code, 303)
        result = self.store.read(self.schema, scope="account", scope_id="account-a")
        self.assertEqual(result["values"]["account_label"], "Conta A")

    def test_account_settings_are_isolated_and_scope_id_is_not_client_selectable(self):
        self.identity = Identity("client-user", "account-a", "client")
        self.configure_allowed = True
        self.store.write(self.schema, scope="account", scope_id="account-b",
            values={"account_label": "Private B"}, actor_ref="actor-synthetic",
            expected_revision=0)
        page = self.client.get("/dashboard/settings")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(b"Private B", page.data)
        self.assertEqual(self.client.post("/dashboard/settings/ticker/account", data={
            "csrf_token": self.token, "revision": "0", "scope_id": "account-b",
            "setting.account_label": "Attempt B"}).status_code, 303)
        self.assertEqual(self.store.read(self.schema, scope="account",
            scope_id="account-b")["values"]["account_label"], "Private B")

    def test_revocation_before_transactional_write_prevents_persistence(self):
        self.identity = Identity("client-user", "account-a", "client")
        self.configure_allowed = True
        self.revoke_on_second_check = True
        self.authorization_calls = 0
        response = self.client.post("/dashboard/settings/ticker/account", data={
            "csrf_token": self.token, "revision": "0",
            "setting.account_label": "Should not persist"})
        self.assertEqual(response.status_code, 303)
        result = self.store.read(self.schema, scope="account", scope_id="account-a")
        self.assertNotEqual(result["values"]["account_label"], "Should not persist")

    def test_client_without_configure_grant_sees_no_settings_and_cannot_write(self):
        self.identity = Identity("client-user", "account-a", "client")
        self.configure_allowed = False
        page = self.client.get("/dashboard/settings")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(b"account_label", page.data)
        response = self.client.post("/dashboard/settings/ticker/user", data={
            "csrf_token": self.token, "revision": "0", "setting.user_locale": "pt"})
        self.assertEqual(response.status_code, 303)
        self.assertNotEqual(self.store.read(self.schema, scope="user",
            scope_id="client-user")["values"]["user_locale"], "pt")

    def test_scoped_route_requires_authenticated_identity_and_rejects_unknown_fields(self):
        self.identity = Identity("anonymous", "account-a", "client", authenticated=False)
        self.assertEqual(self.client.get("/dashboard/settings").status_code, 401)
        self.identity = Identity("client-user", "account-a", "client")
        self.configure_allowed = True
        response = self.client.post("/dashboard/settings/ticker/account", data={
            "csrf_token": self.token, "revision": "0",
            "setting.undeclared": "should be rejected"})
        self.assertEqual(response.status_code, 303)
        result = self.store.read(self.schema, scope="account", scope_id="account-a")
        self.assertNotEqual(result["values"]["account_label"], "should be rejected")


if __name__ == "__main__":
    unittest.main()
