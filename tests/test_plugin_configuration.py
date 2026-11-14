from __future__ import annotations

import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from flask import Blueprint, jsonify

from core import create_core_app
from core.contracts import (AuthorizationDecision, CoreServices, Identity)
from core.csrf import SessionCSRF
from core.plugin_configuration import (PluginConfigurationError,
                                       SQLitePluginConfigurationStore,
                                       validate_configuration_schema)
from core.plugin_registry import PluginManifestError, manifest_from_mapping
from core.plugin_state import SQLitePluginStateStore
from core.plugins import PluginSource


PLUGIN_ID = "ticker"
SYNTHETIC_PASSWORD = "synthetic-ticker-secret-not-for-real-use"


def ticker_manifest():
    keys = ("ticker.imap_host", "ticker.imap_port", "ticker.imap_tls",
            "ticker.imap_user", "ticker.imap_password", "ticker.smtp_host",
            "ticker.smtp_port", "ticker.smtp_tls", "ticker.from_address",
            "ticker.auto_process", "ticker.optional_alias")
    schema = [
        {"key": "ticker.imap_host", "type": "string", "label": {"pt": "Host IMAP", "en": "IMAP host"}, "required": True, "max_length": 255},
        {"key": "ticker.imap_port", "type": "integer", "label": {"pt": "Porta IMAP", "en": "IMAP port"}, "required": True, "minimum": 1, "maximum": 65535},
        {"key": "ticker.imap_tls", "type": "boolean", "label": {"pt": "TLS IMAP", "en": "IMAP TLS"}, "required": True},
        {"key": "ticker.imap_user", "type": "string", "label": {"pt": "Utilizador IMAP", "en": "IMAP user"}, "required": True, "max_length": 255},
        {"key": "ticker.imap_password", "type": "string", "label": {"pt": "Password IMAP", "en": "IMAP password"}, "required": True, "secret": True, "max_length": 512},
        {"key": "ticker.smtp_host", "type": "string", "label": {"pt": "Host SMTP", "en": "SMTP host"}, "required": True, "max_length": 255},
        {"key": "ticker.smtp_port", "type": "integer", "label": {"pt": "Porta SMTP", "en": "SMTP port"}, "required": True, "minimum": 1, "maximum": 65535},
        {"key": "ticker.smtp_tls", "type": "boolean", "label": {"pt": "TLS SMTP", "en": "SMTP TLS"}, "required": True},
        {"key": "ticker.from_address", "type": "string", "label": {"pt": "Remetente", "en": "Sender"}, "required": True, "max_length": 255},
        {"key": "ticker.auto_process", "type": "boolean", "label": {"pt": "Processamento automático", "en": "Automatic processing"}, "required": True},
        {"key": "ticker.optional_alias", "type": "string", "label": {"pt": "Alias opcional", "en": "Optional alias"}, "required": False, "max_length": 80},
    ]
    return manifest_from_mapping({
        "name": PLUGIN_ID, "version": "1.0.0", "entrypoint": "ticker_fake:create_plugin",
        "api_min": "1.1.0", "api_max": "1.1.0", "features": ["ticker.tickets"],
        "permissions": ["ticker:view", "ticker:manage"], "services": ["mail.imap", "mail.smtp"],
        "navigation": [{"key": "ticker.home", "path": "/dashboard/ticker",
                        "label": {"pt": "Tickets", "en": "Tickets"},
                        "permission": "ticker:view"}],
        "configuration": list(keys), "configuration_schema": schema,
        "email_integrations": ["ticker.inbound"], "email_templates": ["ticker.ticket-reply"],
        "events": ["ticket.created", "ticket.replied"],
    })


class Host:
    def __init__(self):
        self.identity = Identity("synthetic-superadmin", None, "superadmin")
        self.events = []

    def current_identity(self):
        return self.identity

    def authorize(self, request):
        return AuthorizationDecision(request.permission == "admin:plugins"
                                     or request.permission in {"ticker:view", "ticker:manage"})

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))


class SettingsPlugin:
    def register(self, context):
        bp = Blueprint("ticker_settings_fixture", __name__)

        @bp.get("/dashboard/ticker/settings-check")
        def settings_check():
            return jsonify({
                "imap_host": context.settings.get("ticker.imap_host"),
                "imap_password": context.settings.get_secret("ticker.imap_password"),
                "other_password": context.settings.get_secret("maily.smtp_password"),
            })

        context.add_blueprint(bp, permission="ticker:view")
        context.add_permission("ticker:manage")
        context.add_menu_item({"key": "ticker.home", "label": {"pt": "Tickets", "en": "Tickets"},
                               "endpoint": "ticker_settings_fixture.settings_check",
                               "permission": "ticker:view"})

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


class PluginConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.settings = SQLitePluginConfigurationStore(
            self.root / "plugin-config.sqlite3", self.root / "plugin-config.key")
        self.settings.initialize_schema(create_key=True)
        self.manifest = ticker_manifest()
        self.host = Host()
        self.audit = self.host
        self.plugin_state = SQLitePluginStateStore(self.root / "plugin-state.sqlite")
        self.plugin_state.initialize_schema()
        self.app = self.make_app(enabled=True)
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def make_app(self, *, enabled, plugin_factory=SettingsPlugin):
        services = CoreServices(identity=self.host, authorization=self.host, audit=self.audit,
                                plugin_configuration=self.settings)
        app = create_core_app(
            secret_key="synthetic-settings-host-key-32-bytes-long",
            services=services,
            sources=[PluginSource(self.manifest, plugin_factory)],
            trusted_plugins={PLUGIN_ID}, enabled_plugins={PLUGIN_ID} if enabled else set(),
            csrf_protector=SessionCSRF(form_token_fields=("csrf",)),
            host_config={"FLAREBO_LAB": "1", "FLAREBO_PLUGIN_STATE_ROOT": str(self.root)},
            plugin_state_store=self.plugin_state)
        app.extensions["47flare.plugin_configuration.store"] = self.settings
        return app

    def _csrf(self):
        response = self.client.get("/dashboard/admin/plugins/ticker/settings")
        self.assertEqual(response.status_code, 200)
        match = re.search(rb'name="csrf" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def _valid_form(self, csrf):
        return {
            "csrf": csrf,
            "ticker.imap_host": "imap.synthetic.invalid", "ticker.imap_port": "993",
            "ticker.imap_tls": "true", "ticker.imap_user": "synthetic-user",
            "ticker.imap_password": SYNTHETIC_PASSWORD,
            "ticker.smtp_host": "smtp.synthetic.invalid", "ticker.smtp_port": "587",
            "ticker.smtp_tls": "true", "ticker.from_address": "tickets@synthetic.invalid",
            "ticker.auto_process": "false", "ticker.optional_alias": "synthetic-alias",
        }

    def test_manifest_and_plugin_manager_recognize_declarations(self):
        self.assertEqual(self.manifest.permissions, ("ticker:view", "ticker:manage"))
        self.assertEqual(len(self.manifest.configuration_schema), 11)
        self.assertEqual(self.manifest.events, ("ticket.created", "ticket.replied"))
        self.assertEqual(self.manifest.email_templates, ("ticker.ticket-reply",))
        manager_data = self.client.get("/dashboard/admin/plugins").get_data(as_text=True)
        self.assertIn("configuration_schema", manager_data)
        self.assertIn("ticker.smtp_host", manager_data)
        self.assertEqual(self.app.extensions["47flare.plugin_manager"].states[PLUGIN_ID], "enabled")

    def test_core_renders_admin_form_saves_encrypted_secret_and_scopes_plugin_view(self):
        csrf = self._csrf()
        response = self.client.post("/dashboard/admin/plugins/ticker/settings",
                                    data=self._valid_form(csrf), follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Configura\xc3\xa7\xc3\xb5es guardadas", response.data)
        self.assertNotIn(SYNTHETIC_PASSWORD.encode(), response.data)
        self.assertNotIn(SYNTHETIC_PASSWORD.encode(), response.data)
        snapshot = self.client.get("/dashboard/admin/plugins/ticker/settings")
        self.assertIn(b"A credential is already stored", snapshot.data)
        self.assertNotIn(SYNTHETIC_PASSWORD.encode(), snapshot.data)
        plugin_response = self.client.get("/dashboard/ticker/settings-check")
        self.assertEqual(plugin_response.status_code, 200)
        self.assertEqual(plugin_response.get_json(), {
            "imap_host": "imap.synthetic.invalid", "imap_password": SYNTHETIC_PASSWORD,
            "other_password": None,
        })
        with closing(sqlite3.connect(self.settings.path)) as db:
            cipher = db.execute("SELECT value FROM plugin_configuration WHERE setting_key=?",
                                ("ticker.imap_password",)).fetchone()[0]
        self.assertNotIn(SYNTHETIC_PASSWORD.encode(), cipher)
        self.assertEqual({event for event, _fields in self.host.events},
                         {"plugin_configuration_change_requested", "plugin_configuration_changed"})
        self.assertTrue(all(SYNTHETIC_PASSWORD not in repr(fields)
                            for _event, fields in self.host.events))
        self.assertTrue(all("setting_keys" not in fields and "ticker." not in repr(fields)
                            for _event, fields in self.host.events))
        self.assertEqual(self.settings.history("ticker")[0]["setting_keys"],
                         sorted(self.manifest.configuration))

    def test_blank_secret_preserves_value_and_missing_csrf_is_rejected(self):
        csrf = self._csrf()
        self.client.post("/dashboard/admin/plugins/ticker/settings", data=self._valid_form(csrf))
        form = self._valid_form(self._csrf())
        form["ticker.imap_password"] = ""
        self.client.post("/dashboard/admin/plugins/ticker/settings", data=form)
        self.assertEqual(self.settings.for_plugin(
            PLUGIN_ID, self.manifest.configuration_schema).get_secret("ticker.imap_password"),
                         SYNTHETIC_PASSWORD)
        self.assertEqual(self.settings.history(PLUGIN_ID)[0]["setting_keys"], [])
        before = self.settings.for_plugin(
            PLUGIN_ID, self.manifest.configuration_schema).get("ticker.imap_host")
        rejected = self.client.post("/dashboard/admin/plugins/ticker/settings",
                                    data={**form, "csrf": ""})
        self.assertEqual(rejected.status_code, 400)
        self.assertEqual(self.settings.for_plugin(
            PLUGIN_ID, self.manifest.configuration_schema).get("ticker.imap_host"), before)

    def test_blank_optional_text_field_is_cleared_as_unset(self):
        form = self._valid_form(self._csrf())
        self.client.post("/dashboard/admin/plugins/ticker/settings", data=form)
        self.assertEqual(self.settings.for_plugin(
            PLUGIN_ID, self.manifest.configuration_schema).get("ticker.optional_alias"),
            "synthetic-alias")
        form = self._valid_form(self._csrf())
        form["ticker.optional_alias"] = "   "
        response = self.client.post("/dashboard/admin/plugins/ticker/settings", data=form)
        self.assertEqual(response.status_code, 303)
        self.assertIsNone(self.settings.for_plugin(
            PLUGIN_ID, self.manifest.configuration_schema).get("ticker.optional_alias"))
        self.assertEqual(self.settings.get_value(
            PLUGIN_ID, "ticker.optional_alias", secret=False), None)

    def test_invalid_input_and_unknown_settings_are_not_saved(self):
        form = self._valid_form(self._csrf())
        form["ticker.imap_port"] = "70000"
        response = self.client.post("/dashboard/admin/plugins/ticker/settings", data=form)
        self.assertEqual(response.status_code, 400)
        self.assertIsNone(self.settings.for_plugin(
            PLUGIN_ID, self.manifest.configuration_schema).get("ticker.imap_host"))
        with self.assertRaises(PluginConfigurationError):
            self.settings.save(PLUGIN_ID, self.manifest.configuration_schema,
                               {**self._valid_form(self._csrf()), "other.password": "bad"})

    def test_non_superadmin_and_inactive_plugin_cannot_open_settings(self):
        response = self.client.post("/dashboard/admin/plugins/ticker/settings",
                                    data=self._valid_form(self._csrf()))
        self.assertEqual(response.status_code, 303)
        self.host.identity = Identity("synthetic-client", "account-a", "client")
        self.assertEqual(self.client.get("/dashboard/admin/plugins/ticker/settings").status_code, 403)
        self.host.identity = Identity("synthetic-superadmin", None, "superadmin")
        inactive = self.make_app(enabled=False)
        self.assertEqual(inactive.test_client().get(
            "/dashboard/admin/plugins/ticker/settings").status_code, 404)
        # A disabled composition cannot expose the plugin route or settings view;
        # the host retains historical configuration for an intentional re-enable.
        self.assertEqual(inactive.extensions["47flare.plugin_manager"].states[PLUGIN_ID],
                         "disabled")
        self.assertEqual(self.settings.get_value(PLUGIN_ID, "ticker.imap_host", secret=False),
                         "imap.synthetic.invalid")

    def test_superadmin_can_recover_settings_when_enabled_plugin_failed(self):
        failed = self.make_app(enabled=True)
        manager = failed.extensions["47flare.plugin_manager"]
        client = failed.test_client()

        # The standalone wrapper can retain the declaration while reporting
        # either state as an error after failed composition/reconciliation.
        for error_state in ("failed", "untrusted"):
            with self.subTest(state=error_state):
                manager.states[PLUGIN_ID] = error_state
                page = client.get("/dashboard/admin/plugins/ticker/settings")
                self.assertEqual(page.status_code, 200)
                self.assertNotIn(SYNTHETIC_PASSWORD.encode(), page.data)

                csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
                response = client.post("/dashboard/admin/plugins/ticker/settings",
                                       data=self._valid_form(csrf))
                self.assertEqual(response.status_code, 303)
                self.assertEqual(manager.states[PLUGIN_ID], error_state)
                self.assertEqual(self.settings.for_plugin(
                    PLUGIN_ID, self.manifest.configuration_schema).get("ticker.imap_host"),
                                 "imap.synthetic.invalid")
                self.assertNotIn(SYNTHETIC_PASSWORD.encode(), response.data)

    def test_manifest_rejects_secret_defaults_and_schema_keys_not_declared(self):
        raw = {"name": "demo", "version": "1.0.0", "entrypoint": "demo:create_plugin",
               "api_min": "1.1.0", "api_max": "1.1.0", "configuration": ["demo.password"],
               "configuration_schema": [{"key": "demo.password", "type": "string",
                   "label": {"pt": "Password", "en": "Password"}, "required": False,
                   "secret": True, "default": "do-not-allow"}]}
        with self.assertRaises(PluginManifestError):
            manifest_from_mapping(raw)
        raw["configuration"] = []
        raw["configuration_schema"][0].pop("default")
        with self.assertRaises(PluginManifestError):
            manifest_from_mapping(raw)


if __name__ == "__main__":
    unittest.main()
