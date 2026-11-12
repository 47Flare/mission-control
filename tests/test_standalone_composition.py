import sqlite3
import sys
import tempfile
import types
import unittest
import json
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from flask import Blueprint, abort, session

from core.contracts import AuthorizationDecision, CoreServices, Identity
from core.configuration import ConfigurationSchema, CoreSettingsStore
from core.mail_templates import CoreMailTemplateStore
from core.mail_settings import core_mail_settings_schema
from core.csrf import SessionCSRF
from core.secret_store import FileSecretKeyProvider, SecretStore
from core.standalone import (StandaloneConfigurationError,
                             create_standalone_app,
                             initialize_standalone_mail_outbox,
                             initialize_standalone_instance,
                             initialize_standalone_settings)


class _LocalAuthStore:
    def __init__(self, database_path, *, rate_limit_key=None):
        self.path = Path(database_path)

    def initialize_schema(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute("""CREATE TABLE IF NOT EXISTS standalone_admins (
                admin_id TEXT PRIMARY KEY, username TEXT, active INTEGER,
                created_at TEXT, updated_at TEXT)""")
            db.commit()
        finally:
            db.close()

    def bootstrap_admin(self, username, password):
        db = sqlite3.connect(self.path)
        try:
            db.execute("""INSERT INTO standalone_admins
                VALUES ('synthetic-admin','synthetic-admin',1,'2026-01-01','2026-01-01')""")
            db.commit()
        finally:
            db.close()

    def admin_exists(self):
        if not self.path.is_file():
            return False
        db = sqlite3.connect(self.path)
        try:
            return db.execute("SELECT 1 FROM standalone_admins LIMIT 1").fetchone() is not None
        finally:
            db.close()

    def verify_login(self, username, password, remote_addr=None):
        return self.admin_exists()


class _TestIdentity:
    def current_identity(self):
        if session.get("test_admin") is True:
            return Identity("synthetic-standalone-admin", None, "superadmin", True)
        return None


class _TestAuthorization:
    def authorize(self, request):
        return AuthorizationDecision(
            request.identity.authenticated is True
            and request.identity.role == "superadmin"
            and request.permission in {"admin:plugins", "admin:core"})


class _TestAudit:
    def emit(self, *_args, **_kwargs):
        return None


class _TestSessions:
    def establish(self, identity):
        session.clear()
        session["test_admin"] = True
        self.rotate_csrf()

    def rotate_csrf(self):
        return SessionCSRF().rotate()

    def renew(self):
        return session.get("test_admin") is True

    def expire(self):
        self.invalidate()

    def invalidate(self):
        session.clear()


def _fake_local_auth_module():
    module = types.ModuleType("core.local_auth")
    module.LocalAuthStore = _LocalAuthStore

    def create_local_auth_components(database_path, *, rate_limit_key, csrf=None):
        csrf = csrf or SessionCSRF()
        store = _LocalAuthStore(database_path, rate_limit_key=rate_limit_key)
        identity = _TestIdentity()
        services = CoreServices(
            identity=identity,
            authorization=_TestAuthorization(),
            audit=_TestAudit(),
            sessions=_TestSessions(),
        )
        blueprint = Blueprint("standalone_local_auth", __name__)

        @blueprint.get("/dashboard/login")
        def login_page():
            return "synthetic login form", 200

        @blueprint.post("/dashboard/login")
        def login_post():
            if not csrf.validate_current_request():
                abort(400)
            session["test_admin"] = True
            return "ok", 200

        @blueprint.post("/dashboard/logout")
        def logout_post():
            if not csrf.validate_current_request():
                abort(400)
            services.sessions.invalidate()
            return "", 204

        return types.SimpleNamespace(
            services=services, login_blueprint=blueprint, csrf=csrf, store=store)

    module.create_local_auth_components = create_local_auth_components
    return module


class StandaloneCompositionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="standalone-core-", dir=tempfile.gettempdir())
        self.root = Path(self.temp.name) / "instance"
        self.local_auth_patch = patch.dict(
            sys.modules, {"core.local_auth": _fake_local_auth_module()})
        self.local_auth_patch.start()
        self.addCleanup(self.local_auth_patch.stop)
        self.addCleanup(self.temp.cleanup)

    def _initialized_app(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        return create_standalone_app(self.root)

    def _synthetic_mail_keyring(self, name="mail-outbox-keyring"):
        key_directory = Path(self.temp.name) / name
        key_directory.mkdir()
        key_directory.chmod(0o700)
        (key_directory / "active-key").write_text("synthetic-outbox-key\n", encoding="ascii")
        (key_directory / "synthetic-outbox-key.key").write_bytes(b"o" * 32)
        (key_directory / "active-key").chmod(0o600)
        (key_directory / "synthetic-outbox-key.key").chmod(0o600)
        return key_directory

    def test_initialize_creates_private_instance_marker_key_and_separate_stores(self):
        root = initialize_standalone_instance(self.root)
        self.assertEqual(root, self.root.resolve())
        self.assertEqual(
            json.loads((root / "standalone.json").read_text()),
            {"format": "47flare-standalone-v1", "database": "standalone.sqlite3",
             "plugin_state_database": "plugin-state.sqlite", "session_key": "session.key"},
        )
        self.assertEqual(len((root / "session.key").read_text().strip()), 64)
        self.assertTrue((root / "standalone.sqlite3").is_file())
        self.assertTrue((root / "plugin-state.sqlite").is_file())

    def test_unmanaged_nonempty_root_is_rejected(self):
        self.root.mkdir()
        (self.root / "keep.txt").write_text("preserve")
        with self.assertRaisesRegex(StandaloneConfigurationError, "unmanaged"):
            initialize_standalone_instance(self.root)
        self.assertEqual((self.root / "keep.txt").read_text(), "preserve")

    def test_unbootstrapped_instance_fails_before_app_is_returned(self):
        initialize_standalone_instance(self.root)
        with self.assertRaisesRegex(StandaloneConfigurationError, "bootstrap a Superadmin"):
            create_standalone_app(self.root)

    def test_standalone_composes_core_shell_and_read_only_empty_plugin_manager(self):
        app = self._initialized_app()
        manager = app.extensions["47flare.plugin_manager"]
        self.assertFalse(app.extensions["47flare.google_oidc.enabled"])
        self.assertEqual(manager.sources, {})
        self.assertEqual(manager.trusted_plugins, frozenset())
        self.assertEqual(manager._instances, {})
        self.assertEqual(manager.states, {})
        self.assertTrue(app.extensions["47flare.plugin_admin.read_only"])
        self.assertNotIn("FLAREBO_LAB", app.config)
        rules = {(rule.rule, method) for rule in app.url_map.iter_rules()
                 for method in rule.methods if method not in {"HEAD", "OPTIONS"}}
        self.assertIn(("/dashboard/", "GET"), rules)
        self.assertIn(("/dashboard/login", "GET"), rules)
        self.assertIn(("/dashboard/login", "POST"), rules)
        self.assertIn(("/dashboard/logout", "POST"), rules)
        self.assertIn(("/dashboard/admin/plugins", "GET"), rules)
        self.assertIn(("/dashboard/admin/plugins.js", "GET"), rules)
        self.assertFalse(any(method == "POST" and path.endswith("/state") for path, method in rules))
        self.assertFalse(any("plugin-lifecycle" in path for path, _method in rules))
        self.assertNotIn(("/dashboard/admin/plugin-lifecycle/status", "GET"), rules)
        self.assertNotIn(("/dashboard/admin/settings", "GET"), rules)
        with closing(sqlite3.connect(self.root / "standalone.sqlite3")) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name='core_settings_schema'").fetchone())
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name='core_mail_outbox_schema'").fetchone())

    def test_explicit_mail_outbox_upgrade_is_repeatable_and_preserves_core_data(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        database = self.root / "standalone.sqlite3"
        with closing(sqlite3.connect(database)) as db:
            before_admins = db.execute("SELECT COUNT(*) FROM standalone_admins").fetchone()[0]
            before_integrity = db.execute("PRAGMA integrity_check").fetchone()
        key_directory = self._synthetic_mail_keyring()

        from core.standalone import main
        args = ["upgrade-mail-outbox", "--instance-root", str(self.root),
                "--key-directory", str(key_directory)]
        self.assertEqual(main(args), 0)
        self.assertEqual(main(args), 0)
        from core.mail_outbox import CoreMailOutboxStore
        store = CoreMailOutboxStore(database, FileSecretKeyProvider(key_directory))
        store.verify_schema()
        with closing(sqlite3.connect(database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM standalone_admins").fetchone()[0],
                             before_admins)
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), before_integrity)
            self.assertEqual(db.execute(
                "SELECT version FROM core_mail_outbox_schema WHERE singleton=1").fetchone(),
                (1,))

    def test_mail_outbox_upgrade_rejects_in_instance_keyring_before_schema_write(self):
        initialize_standalone_instance(self.root)
        key_directory = self.root / "keys"
        key_directory.mkdir()
        with self.assertRaisesRegex(StandaloneConfigurationError, "outside"):
            initialize_standalone_mail_outbox(self.root, key_directory)
        with closing(sqlite3.connect(self.root / "standalone.sqlite3")) as db:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='core_mail_outbox_schema'").fetchone())

    def test_standalone_settings_are_explicitly_initialized_and_composed_read_only_on_start(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        key_directory = Path(self.temp.name) / "core-key-material"
        key_directory.mkdir()
        key_directory.chmod(0o700)
        (key_directory / "active-key").write_text("lab-key-1\n", encoding="ascii")
        (key_directory / "lab-key-1.key").write_bytes(b"k" * 32)
        (key_directory / "active-key").chmod(0o600)
        (key_directory / "lab-key-1.key").chmod(0o600)
        schemas = {"core": ConfigurationSchema.from_mapping("core", 1, {"version": 1,
            "fields": [{"key": "display_name", "type": "text", "scopes": ["core"],
                        "required": True, "default": "47Flare"}]})}

        initialize_standalone_settings(self.root, key_directory, schemas)
        initialize_standalone_settings(self.root, key_directory, schemas)
        settings_store = CoreSettingsStore(self.root / "standalone.sqlite3")
        settings_store.verify_schema()
        settings_store.verify_registered_schema(schemas["core"])
        with patch.object(CoreSettingsStore, "initialize_schema",
                          side_effect=AssertionError("startup must not migrate settings")):
            app = create_standalone_app(self.root, settings_key_directory=key_directory,
                                        settings_schemas=schemas)
        self.assertTrue(app.extensions["47flare.core_settings.enabled"])
        client = app.test_client()
        self.assertEqual(client.get("/dashboard/admin/settings").status_code, 401)
        with client.session_transaction() as browser_session:
            browser_session["test_admin"] = True
            browser_session["_core_csrf_token"] = "synthetic-csrf-token-for-standalone"
        page = client.get("/dashboard/admin/settings")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"47Flare", page.data)
        update = client.post("/dashboard/admin/settings/core/core", data={
            "csrf_token": "synthetic-csrf-token-for-standalone",
            "revision": "0", "setting.display_name": "Core 2"})
        self.assertEqual(update.status_code, 303)
        self.assertEqual(settings_store.read(schemas["core"], scope="core",
            scope_id="global")["values"]["display_name"], "Core 2")

    def test_standalone_mailer_uses_opt_in_core_settings_and_secret_store(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        key_directory = Path(self.temp.name) / "core-mail-key-material"
        key_directory.mkdir()
        key_directory.chmod(0o700)
        (key_directory / "active-key").write_text("synthetic-mail-key\n", encoding="ascii")
        (key_directory / "synthetic-mail-key.key").write_bytes(b"s" * 32)
        (key_directory / "active-key").chmod(0o600)
        (key_directory / "synthetic-mail-key.key").chmod(0o600)
        schema = core_mail_settings_schema()
        schemas = {"core": schema}
        initialize_standalone_settings(self.root, key_directory, schemas)

        database = self.root / "standalone.sqlite3"
        secrets_store = SecretStore(database, FileSecretKeyProvider(key_directory))
        reference, _revision = secrets_store.put(
            plugin_id="core", scope="core", scope_id="global",
            name="mail.smtp_password", value="synthetic-secret-password",
            actor_ref="synthetic-admin")
        settings_store = CoreSettingsStore(database, secrets_store)
        settings_store.write(schema, scope="core", scope_id="global",
            values={"mail.smtp_password": reference}, actor_ref="synthetic-admin",
            expected_revision=0)

        with patch.dict("os.environ", {"FLAREBO_SMTP_PASSWORD": "must-not-fallback"}):
            app = create_standalone_app(self.root, settings_key_directory=key_directory,
                                        settings_schemas=schemas)
        mailer = app.extensions["47flare.core_transactional_mailer"]
        self.assertTrue(mailer.configured)
        self.assertEqual(mailer.config.host, "mx.47flare.com")
        self.assertEqual(mailer.config.port, 465)
        self.assertEqual(mailer._password, "")
        self.assertEqual(mailer._current_password(), "synthetic-secret-password")
        self.assertEqual(settings_store.read(schema, scope="core", scope_id="global")
                         ["values"]["mail.smtp_password"], {"configured": True})

    def test_standalone_uses_explicit_mail_template_store_without_startup_migration(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        store = CoreMailTemplateStore(self.root / "standalone.sqlite3")
        store.initialize_schema()
        store.seed_core_defaults()
        with patch.object(CoreMailTemplateStore, "initialize_schema",
                          side_effect=AssertionError("startup must not migrate templates")):
            app = create_standalone_app(self.root, mail_template_store=store)
        self.assertIs(app.extensions["47flare.core_mail_template_store"], store)
        self.assertIs(app.extensions["47flare.core_transactional_mailer"]._templates, store)

    def test_standalone_rejects_template_store_bound_to_another_database(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        other = Path(self.temp.name) / "other.sqlite3"
        sqlite3.connect(other).close()
        store = CoreMailTemplateStore(other)
        store.initialize_schema()
        with self.assertRaisesRegex(StandaloneConfigurationError, "standalone Core database"):
            create_standalone_app(self.root, mail_template_store=store)

    def test_template_admin_is_opt_in_superadmin_csrf_protected_and_no_store(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        store = CoreMailTemplateStore(self.root / "standalone.sqlite3")
        store.initialize_schema()
        store.seed_core_defaults()
        app = create_standalone_app(self.root, mail_template_store=store)
        client = app.test_client()
        self.assertEqual(client.get("/dashboard/admin/core/mail-templates").status_code, 401)
        with client.session_transaction() as browser_session:
            browser_session["test_admin"] = True
            browser_session["_core_csrf_token"] = "synthetic-csrf-token-for-standalone"
        response = client.get("/dashboard/admin/core/mail-templates")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("Pré-visualizar".encode(), response.data)
        self.assertIn(b"Hist\xc3\xb3rico de vers\xc3\xb5es", response.data)
        denied = client.post("/dashboard/admin/core/mail-templates/publish", data={})
        self.assertEqual(denied.status_code, 400)

    def test_template_preview_publish_restore_and_authorization(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        database = self.root / "standalone.sqlite3"
        store = CoreMailTemplateStore(database)
        store.initialize_schema()
        store.seed_core_defaults()
        app = create_standalone_app(self.root, mail_template_store=store)
        client = app.test_client()
        with client.session_transaction() as browser_session:
            browser_session["test_admin"] = True
            browser_session["_core_csrf_token"] = "synthetic-csrf-token-for-standalone"
        csrf = "synthetic-csrf-token-for-standalone"
        definition = {
            "csrf_token": csrf,
            "template_id": "core.account_invitation",
            "expected_active_version": "1",
            "variables": "name, activation_url",
            "subject_pt": "Olá {name}", "body_pt": "Olá {name}: {activation_url}",
            "subject_en": "Hello {name}", "body_en": "Hello {name}: {activation_url}",
            "example_values": '{"name":"<Lab>","activation_url":"https://example.invalid/x"}',
        }
        preview = client.post("/dashboard/admin/core/mail-templates/preview", data=definition)
        self.assertEqual(preview.status_code, 200)
        self.assertIn(b"Ol\xc3\xa1 &lt;Lab&gt;", preview.data)
        self.assertEqual([row["version"] for row in store.versions(
            "core.account_invitation")], [1])
        self.assertEqual([row["action"] for row in store.audit(
            "core.account_invitation")], ["created"])

        manager = app.extensions["47flare.plugin_manager"]
        original_authorization = manager.services.authorization
        manager.services = manager.services.__class__(
            identity=manager.services.identity,
            authorization=type("DenyAuthorization", (), {
                "authorize": lambda self, _request: AuthorizationDecision(False)})(),
            audit=manager.services.audit, sessions=manager.services.sessions)
        denied = client.post("/dashboard/admin/core/mail-templates/publish", data=definition)
        self.assertEqual(denied.status_code, 403)
        self.assertEqual([row["version"] for row in store.versions(
            "core.account_invitation")], [1])
        manager.services = manager.services.__class__(
            identity=manager.services.identity, authorization=original_authorization,
            audit=manager.services.audit, sessions=manager.services.sessions)

        published = client.post("/dashboard/admin/core/mail-templates/publish", data=definition)
        self.assertEqual(published.status_code, 303)
        self.assertEqual([row["version"] for row in store.versions(
            "core.account_invitation")], [1, 2])
        stale = dict(definition, expected_active_version="1")
        conflict = client.post("/dashboard/admin/core/mail-templates/publish", data=stale)
        self.assertEqual(conflict.status_code, 409)
        restored = client.post("/dashboard/admin/core/mail-templates/restore", data={
            "csrf_token": csrf, "template_id": "core.account_invitation",
            "version": "1", "expected_active_version": "2"})
        self.assertEqual(restored.status_code, 303)
        self.assertEqual([item["action"] for item in store.audit(
            "core.account_invitation")], ["created", "published", "restored"])
        self.assertEqual(store.render("core.account_invitation", locale="pt",
            variables={"display_name": "Lab", "activation_url": "https://example.invalid"}).version, 1)

    def test_settings_key_material_must_be_outside_the_instance(self):
        root = initialize_standalone_instance(self.root)
        key_directory = root / "keys"
        key_directory.mkdir()
        key_directory.chmod(0o700)
        (key_directory / "active-key").write_text("lab-key-1\n", encoding="ascii")
        (key_directory / "lab-key-1.key").write_bytes(b"k" * 32)
        (key_directory / "active-key").chmod(0o600)
        (key_directory / "lab-key-1.key").chmod(0o600)
        schemas = {"core": ConfigurationSchema.from_mapping("core", 1, {"version": 1,
            "fields": [{"key": "display_name", "type": "text", "scopes": ["core"]}]})}
        with self.assertRaisesRegex(StandaloneConfigurationError, "outside"):
            initialize_standalone_settings(root, key_directory, schemas)
        with closing(sqlite3.connect(root / "standalone.sqlite3")) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name='core_settings_schema'").fetchone())

    def test_dashboard_manager_and_logout_are_superadmin_only_and_csrf_protected(self):
        app = self._initialized_app()
        client = app.test_client()
        self.assertEqual(client.get("/dashboard/").status_code, 302)
        self.assertEqual(client.get("/dashboard/admin/plugins").status_code, 401)
        self.assertEqual(client.get("/dashboard/admin/core/mail-templates").status_code, 401)

        with client.session_transaction() as browser_session:
            browser_session["test_admin"] = True
            browser_session["_core_csrf_token"] = "synthetic-csrf-token-for-standalone"
        self.assertEqual(client.get("/dashboard/admin/core/mail-templates").status_code, 404)
        dashboard = client.get("/dashboard/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"Superadmin", dashboard.data)
        plugins = client.get("/dashboard/admin/plugins")
        self.assertEqual(plugins.status_code, 200)
        self.assertIn(b"id=\"plugins-title\"", plugins.data)
        self.assertIn(b'id="plugin-initial-data"', plugins.data)
        self.assertNotIn(b'id="plugin-lifecycle"', plugins.data)
        self.assertEqual(client.post("/dashboard/logout").status_code, 400)
        logout = client.post("/dashboard/logout", headers={
            "X-CSRF-Token": "synthetic-csrf-token-for-standalone"})
        self.assertEqual(logout.status_code, 204)
        self.assertEqual(client.get("/dashboard/").status_code, 302)


if __name__ == "__main__":
    unittest.main(verbosity=2)
