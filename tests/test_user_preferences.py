from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from flask import Flask, render_template

from core.contracts import Identity
from core.csrf import SessionCSRF
from core.user_preferences import SQLiteUserPreferences, UserPreferencesError
from core.user_preferences_routes import register_user_preferences_routes
from core.dashboard import _register_user_preferences_api


class _Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))


class UserPreferencesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.identity = SimpleNamespace(current_identity=lambda: Identity(
            "subject-a", "account-a", "client", authenticated=True))
        self.audit = _Audit()
        self.provider = SQLiteUserPreferences(
            Path(self.temp.name) / "private.sqlite3", identity=self.identity,
            audit=self.audit)
        self.app = Flask(__name__)
        self.app.secret_key = "synthetic-user-preferences-key-32-bytes"
        self.app.config["TESTING"] = True
        self.csrf = SessionCSRF()
        register_user_preferences_routes(
            self.app, provider=self.provider, identity_service=self.identity,
            csrf=self.csrf)
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def test_auto_language_resolves_browser_and_defaults_unsupported_to_pt_pt(self):
        response = self.client.get("/api/v1/core/preferences",
                                   headers={"Accept-Language": "fr-CA, en;q=0.8"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["language_preference"], "auto")
        self.assertEqual(response.json["language"], "en")
        self.assertEqual(response.json["theme"], "system")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        unsupported = self.client.get("/api/v1/core/preferences",
                                      headers={"Accept-Language": "fr-FR"})
        self.assertEqual(unsupported.json["language"], "pt-PT")

    def test_put_is_authenticated_csrf_protected_and_identity_scoped(self):
        current = self.client.get("/api/v1/core/preferences").json
        bad_csrf = self.client.put("/api/v1/core/preferences", json={"language": "en"})
        self.assertEqual(bad_csrf.status_code, 400)
        response = self.client.put("/api/v1/core/preferences",
            json={"language": "en", "theme": "dark"},
            headers={"X-CSRF-Token": current["csrf_token"]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["language"], "en")
        self.assertEqual(response.json["language_preference"], "en")
        self.assertEqual(response.json["theme"], "dark")
        self.assertEqual(len(self.audit.events), 1)
        self.assertEqual(self.audit.events[0][0], "core.user_preferences.updated")

        unknown = self.client.put("/api/v1/core/preferences",
            json={"language": "pt-PT", "subject_id": "subject-b"},
            headers={"X-CSRF-Token": response.json["csrf_token"]})
        self.assertEqual(unknown.status_code, 400)
        self.assertEqual(self.provider.current().language_preference, "en")

    def test_language_and_theme_are_global_to_subject_not_account_context(self):
        self.client.get("/api/v1/core/preferences")
        with self.client.session_transaction() as state:
            token = state["_core_csrf_token"]
        self.client.put("/api/v1/core/preferences", json={"language": "pt-PT"},
                        headers={"X-CSRF-Token": token})
        self.identity.current_identity = lambda: Identity(
            "subject-a", "different-account", "client", authenticated=True)
        self.assertEqual(self.provider.current().language, "pt-PT")

    def test_email_language_prefers_explicit_user_then_account_then_browser(self):
        self.assertEqual(self.provider.email_language_for_subject(
            "subject-a", account_language="en", accept_language="pt-PT"), "en")
        self.assertEqual(self.provider.email_language_for_subject(
            "subject-a", accept_language="en-US"), "en")
        with self.app.test_request_context(headers={"Accept-Language": "en"}):
            self.provider.update_current(language="pt-PT")
        self.assertEqual(self.provider.email_language_for_subject(
            "subject-a", account_language="en", accept_language="en"), "pt")

    def test_dashboard_shell_renders_current_core_locale_and_explicit_theme(self):
        from core import dashboard
        app = Flask(__name__, template_folder=str(Path(dashboard.__file__).resolve().parent.parent / "templates"))
        app.secret_key = "synthetic-user-preferences-key-32-bytes"
        app.config["TESTING"] = True
        _register_user_preferences_api(app, SimpleNamespace(
            user_preferences=self.provider, identity=self.identity), SessionCSRF())

        @app.get("/shell")
        def shell():
            return render_template("client_base.html")

        client = app.test_client()
        current = client.get("/shell", headers={"Accept-Language": "en-US,en;q=0.9"})
        self.assertIn(b'<html lang="en" data-core-preferences-rendered-language="en"', current.data)
        csrf = client.get("/api/v1/core/preferences").json["csrf_token"]
        updated = client.put("/api/v1/core/preferences", json={"language": "pt-PT", "theme": "light"},
                             headers={"X-CSRF-Token": csrf})
        self.assertEqual(updated.status_code, 200)
        response = client.get("/shell", headers={"Accept-Language": "en"})
        self.assertIn(b'<html lang="pt-PT" data-core-preferences-rendered-language="pt" data-theme="light"', response.data)

    def test_unauthenticated_or_unsupported_values_fail_closed(self):
        self.identity.current_identity = lambda: None
        self.assertEqual(self.client.get("/api/v1/core/preferences").status_code, 401)
        self.identity.current_identity = lambda: Identity(
            "subject-a", None, "anonymous", authenticated=False)
        self.assertEqual(self.client.get("/api/v1/core/preferences").status_code, 401)
        self.identity.current_identity = lambda: Identity(
            "subject-a", "account-a", "client", authenticated=True)
        current = self.client.get("/api/v1/core/preferences").json
        response = self.client.put("/api/v1/core/preferences", json={"theme": "sepia"},
            headers={"X-CSRF-Token": current["csrf_token"]})
        self.assertEqual(response.status_code, 400)
        with self.assertRaises(UserPreferencesError):
            self.provider.update_current(language="auto", theme="sepia")


if __name__ == "__main__":
    unittest.main()
