"""G50 OAuth state wiring through the explicit synthetic Core lab bootstrap."""
from pathlib import Path
import sqlite3
import tempfile
import unittest

from core.dashboard_lab import create_modular_dashboard_lab_app
from core.oauth_state_sqlite import FlaskSessionBoundOAuthStateStore, SQLiteOAuthStateStore


class G50OAuthLabStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_panel import app, prepare
        prepare()
        cls.database = app.config["CLIENTS_DB"]
        cls.template_folder = str((Path(app.root_path) / app.template_folder).resolve())

    def build(self, **kwargs):
        database = kwargs.pop("clients_db", self.database)
        return create_modular_dashboard_lab_app(
            secret_key="g50-synthetic-dashboard-secret-key",
            clients_db=database, template_folder=self.template_folder,
            enabled_plugins={"legacy-support"}, **kwargs)

    def test_default_bootstrap_does_not_install_synthetic_oauth(self):
        app = self.build()
        self.assertNotIn("47flare.lab.oauth_flow", app.extensions)
        self.assertNotIn("core_lab_oauth_callback", app.view_functions)

    def test_explicit_auth_uses_bound_persistent_store_and_disposable_schema(self):
        with tempfile.TemporaryDirectory(prefix="g50-oauth-lab-") as root:
            app = self.build(clients_db=str(Path(root) / "clients.sqlite"),
                             enable_synthetic_auth=True,
                             synthetic_auth_fixtures={"admin": "synthetic-admin"})
            flow = app.extensions["47flare.lab.oauth_flow"]
            self.assertIsInstance(flow.state_store, FlaskSessionBoundOAuthStateStore)
            self.assertTrue((Path(root) / "core-lab-oauth-state-g50.sqlite").exists())
            self.assertEqual(app.test_client().get("/__lab/login/admin").status_code, 303)

    def test_explicitly_injected_store_is_preserved(self):
        with tempfile.TemporaryDirectory(prefix="g50-injected-store-") as root:
            path = Path(root) / "state.sqlite"
            backend = SQLiteOAuthStateStore(lambda: sqlite3.connect(path))
            backend.prepare_schema()
            wrapper = FlaskSessionBoundOAuthStateStore(backend)
            app = self.build(clients_db=str(Path(root) / "clients.sqlite"),
                             enable_synthetic_auth=True,
                             synthetic_auth_fixtures={"admin": "synthetic-admin"},
                             oauth_state_store=wrapper)
            self.assertIs(app.extensions["47flare.lab.oauth_flow"].state_store, wrapper)


if __name__ == "__main__":
    unittest.main(verbosity=2)
