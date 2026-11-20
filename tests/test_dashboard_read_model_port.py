"""Synthetic contract and revocation tests for the Dashboard read port."""
import os
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class DashboardReadModelPortTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture
        cls.fixture = fixture

    def setUp(self):
        self.fixture.prepare()
        from core.legacy_modules.dashboard_read_model import LegacyDashboardReadModel
        self.model = LegacyDashboardReadModel()

    def test_admin_and_client_return_the_host_contract_shape(self):
        from core.contracts import DashboardReadData, Identity

        self.assertTrue(callable(getattr(self.model, "read", None)))
        f = self.fixture
        with f.app.test_request_context("/dashboard/"):
            from flask import session
            session["admin_sub"] = "synthetic-admin"
            admin = self.model.read(Identity("synthetic-admin", None, "superadmin"))
            self.assertIsInstance(admin, DashboardReadData)
            self.assertTrue(admin.admin)
            self.assertIsNone(admin.client_context)
            self.assertIsInstance(admin.tools, tuple)
            self.assertEqual(admin.context_count, 0)

        with f.mail_client_request(client_id=f.CA):
            client = self.model.read(Identity(f.user_for_client(f.CA), f.CA, "client"))
            self.assertIsInstance(client, DashboardReadData)
            self.assertFalse(client.admin)
            self.assertEqual(client.client_context["client"]["id"], f.CA)
            self.assertEqual(client.context_count, 1)
            self.assertIsInstance(client.client_links, tuple)

    def test_permission_revocation_is_reflected_on_the_next_read(self):
        from core.contracts import Identity
        f = self.fixture
        user_id = f.user_for_client(f.CA)
        f.set_client_permission(f.CA, "php", True, False, user_id)
        with f.mail_client_request(client_id=f.CA):
            before = self.model.read(Identity(user_id, f.CA, "client"))
        self.assertIn("/dashboard/client/php", {path for _, path in before.client_links})

        f.set_client_permission(f.CA, "php", False, False, user_id)
        with f.mail_client_request(client_id=f.CA):
            after = self.model.read(Identity(user_id, f.CA, "client"))
        self.assertNotIn("/dashboard/client/php", {path for _, path in after.client_links})

    def test_identity_and_session_context_are_both_required(self):
        from core.contracts import Identity
        from werkzeug.exceptions import Forbidden

        f = self.fixture
        with f.app.test_request_context("/dashboard/"):
            with self.assertRaises(Forbidden):
                self.model.read(Identity("subject-a", f.CA, "client", authenticated=False))
            with self.assertRaises(Forbidden):
                self.model.read(Identity("subject-a", f.CA, "delegate"))

        with f.mail_client_request(client_id=f.CA):
            # A forged identity argument does not establish or switch a session
            # account; clients.py resolves the current session authority.
            with self.assertRaises(Forbidden):
                self.model.read(Identity("not-the-session-user", f.CA, "client"))

    def test_g53_core_lab_subject_identity_matches_host_authority(self):
        from flask import jsonify
        from core.dashboard_lab import create_modular_dashboard_lab_app
        from test_g53_client_home_dashboard_lab import _SyntheticCoreOAuthFlow

        f = self.fixture
        app = create_modular_dashboard_lab_app(
            secret_key="synthetic-g54-dashboard-read-key-32-bytes",
            clients_db=f.app.config["CLIENTS_DB"],
            template_folder=str((Path(f.app.root_path) / f.app.template_folder).resolve()),
            enabled_plugins=set(), enable_synthetic_auth=True,
            synthetic_auth_fixtures={"client": "subject-a", "admin": "synthetic-admin"},
            core_only_auth=True,
            synthetic_oauth_flow_factory=lambda **services:
                _SyntheticCoreOAuthFlow(**services))
        app.config["TESTING"] = True

        @app.get("/__test/dashboard-read-model")
        def read_model_probe():
            manager = app.extensions["47flare.plugin_manager"]
            identity = manager.services.identity.current_identity()
            data = self.model.read(identity)
            return jsonify({
                "subject_id": identity.subject_id,
                "context": data.client_context["client"]["id"],
                "context_count": data.context_count,
            })

        http = app.test_client()
        start = http.get("/dashboard/login/google?as=client")
        self.assertEqual(start.status_code, 302)
        callback = http.get(start.headers["Location"])
        self.assertEqual(callback.status_code, 303)
        response = http.get("/__test/dashboard-read-model")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["subject_id"], "subject-a")
        self.assertEqual(response.json["context"], f.CA)
        self.assertEqual(response.json["context_count"], 1)

        user_id = f.user_for_client(f.CA)
        with f.app.app_context(), f.clients.connect() as db:
            db.execute(
                "UPDATE user_client_memberships SET active=0 "
                "WHERE user_id=? AND client_id=?", (user_id, f.CA))
        revoked = http.get("/__test/dashboard-read-model")
        self.assertEqual(revoked.status_code, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
