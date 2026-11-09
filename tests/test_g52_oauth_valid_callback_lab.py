"""HTTP proof for a successful synthetic OAuth callback in the modular lab."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from core.dashboard_lab import create_modular_dashboard_lab_app


class G52OAuthValidCallbackLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel

        test_panel.prepare()
        import auth

        cls.database = auth.app.config["CLIENTS_DB"]
        cls.templates = str(Path(__file__).resolve().parents[1] / "templates")

    def setUp(self):
        self.root = tempfile.TemporaryDirectory(prefix="g52-oauth-")
        self.store_path = Path(self.root.name) / "oauth.sqlite"
        from core.oauth_state_sqlite import FlaskSessionBoundOAuthStateStore, SQLiteOAuthStateStore

        self.store = FlaskSessionBoundOAuthStateStore(
            SQLiteOAuthStateStore(lambda: sqlite3.connect(self.store_path, timeout=5)))
        self.store.backend.prepare_schema()
        self.app = create_modular_dashboard_lab_app(
            secret_key="g52-synthetic-dashboard-secret-key",
            clients_db=self.database,
            template_folder=self.templates,
            enabled_plugins={"legacy-support"},
            enable_synthetic_auth=True,
            synthetic_auth_fixtures={"admin": "synthetic-admin"},
            oauth_state_store=self.store,
        )

    def tearDown(self):
        self.root.cleanup()

    def test_valid_callback_establishes_synthetic_admin_once_over_https(self):
        client = self.app.test_client()
        with client:
            started = client.get("/__lab/login/admin", base_url="https://localhost")
            self.assertEqual(started.status_code, 303)
            callback = urlsplit(started.location)
            self.assertEqual(callback.path, "/__lab/callback")
            params = parse_qs(callback.query)
            self.assertEqual(set(params), {"state", "code"})

            accepted = client.get(callback.path + "?" + callback.query,
                                  base_url="https://localhost")
            self.assertEqual(accepted.status_code, 303)
            self.assertEqual(accepted.location, "/dashboard/")
            with client.session_transaction() as state:
                self.assertEqual(state.get("admin_sub"), "synthetic-admin")
                self.assertIn("_lab_auth_expires_at", state)
            identity = self.app.extensions["47flare.plugin_manager"].services.identity.current_identity()
            self.assertEqual((identity.subject_id, identity.role), ("synthetic-admin", "superadmin"))

            replay = client.get(callback.path + "?" + callback.query,
                                base_url="https://localhost")
            self.assertEqual(replay.status_code, 400)
            self.assertEqual(replay.json, {"error": "invalid_state"})
            self.assertEqual(
                self.app.extensions["47flare.plugin_manager"].services.identity.current_identity(),
                identity,
            )

    def test_successful_login_does_not_authenticate_another_session(self):
        first = self.app.test_client()
        other = self.app.test_client()
        with first:
            started = first.get("/__lab/login/admin", base_url="https://localhost")
            callback = urlsplit(started.location)
            accepted = first.get(callback.path + "?" + callback.query,
                                 base_url="https://localhost")
            self.assertEqual(accepted.status_code, 303)
        with other:
            with other.session_transaction() as state:
                self.assertNotIn("admin_sub", state)
            response = other.get("/__lab/callback?" + callback.query,
                                 base_url="https://localhost")
            self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
