"""Administrative parity checks through the selected local bootstraps."""
import os
import runpy
import sqlite3
import tempfile
import unittest
from pathlib import Path


class G45AdministrativeParityHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FLAREBO_LAB") != "1":
            raise RuntimeError("Tests require FLAREBO_LAB=1")
        cls.root = Path(__file__).resolve().parents[1]
        import test_panel as fixture
        cls.fixture = fixture
        configured_root = os.environ.get("FLAREBO_LAB_ROOT")
        if configured_root:
            synthetic_root = Path(configured_root)
            if (not synthetic_root.is_absolute() or not synthetic_root.is_dir()
                    or synthetic_root.is_symlink()):
                raise RuntimeError("FLAREBO_LAB_ROOT must be an existing local directory")
            synthetic_root = synthetic_root.resolve()
        else:
            # Standalone focused runs still use a worktree-local synthetic root.
            synthetic_root = cls.root / "devdata"
            synthetic_root.mkdir(exist_ok=True)
        cls.fixture_snapshot_dir = tempfile.TemporaryDirectory(
            prefix="g45-fixture-snapshot-", dir=str(synthetic_root))
        cls.fixture_db_path = fixture.app.config["CLIENTS_DB"]
        cls.fixture_snapshot_path = str(Path(cls.fixture_snapshot_dir.name) / "before.sqlite")
        source = sqlite3.connect(cls.fixture_db_path)
        snapshot = sqlite3.connect(cls.fixture_snapshot_path)
        try:
            source.backup(snapshot)
        finally:
            snapshot.close()
            source.close()
        cls.previous_bootstrap = os.environ.get("FLAREBO_BOOTSTRAP")
        try:
            # The legacy test fixture already exposes the application's real
            # routes. Reusing it avoids registering decorators on a Flask app
            # that earlier unittest cases may already have served.
            fixture.prepare()
            cls.apps = {"legacy": fixture.app}
            os.environ["FLAREBO_BOOTSTRAP"] = "modular"
            runner = runpy.run_path(
                str(cls.root / "dev" / "run_local.py"),
                run_name="g45_modular_http_runner")
            cls.apps["modular"] = runner["app"]
            cls.apps["modular"].config["TESTING"] = True
        except Exception:
            cls._restore_fixture_database()
            raise
        finally:
            if cls.previous_bootstrap is None:
                os.environ.pop("FLAREBO_BOOTSTRAP", None)
            else:
                os.environ["FLAREBO_BOOTSTRAP"] = cls.previous_bootstrap

    @classmethod
    def _restore_fixture_database(cls):
        if not getattr(cls, "fixture_snapshot_path", None):
            return
        try:
            snapshot = sqlite3.connect(cls.fixture_snapshot_path)
            destination = sqlite3.connect(cls.fixture_db_path)
            try:
                snapshot.backup(destination)
            finally:
                destination.close()
                snapshot.close()
        finally:
            cls.fixture_snapshot_dir.cleanup()

    @classmethod
    def tearDownClass(cls):
        cls._restore_fixture_database()

    def admin(self, name):
        if name == "legacy":
            browser = self.fixture.session_admin()
            browser.environ_base["HTTP_X_FLAREBO_PROXY"] = "fixture-proxy"
            return browser
        browser = self.apps[name].test_client()
        result = browser.get("/__fixture/admin", follow_redirects=True)
        self.assertEqual(result.status_code, 200)
        return browser

    def test_representative_admin_pages_match_between_bootstraps(self):
        pages = {}
        for name in ("legacy", "modular"):
            browser = self.admin(name)
            clients = browser.get("/dashboard/clients")
            self.assertEqual(clients.status_code, 200)
            self.assertIn("Clientes", clients.get_data(as_text=True))
            pages[name] = clients.get_data(as_text=True)
        self.assertIn("Cliente Exemplo", pages["legacy"])
        self.assertIn("Conta A sintética", pages["modular"])
        self.assertIn("/dashboard/clients", pages["modular"])

    def test_admin_routes_are_contentful_or_explicitly_unavailable(self):
        browser = self.admin("modular")
        clients_page = browser.get("/dashboard/clients")
        self.assertIn("Conta A sintética", clients_page.get_data(as_text=True))
        ticket_page = browser.get("/dashboard/tickets")
        self.assertIn("Pedido sintético de teste", ticket_page.get_data(as_text=True))

        # The lab deliberately does not initialize these legacy schemas or
        # inject operational data sources. An explicit unavailable state is
        # the expected behavior, never an empty page presented as parity.
        for path in ("/dashboard/hosting", "/dashboard/servers",
                     "/dashboard/activity", "/dashboard/email",
                     "/dashboard/databases"):
            with self.subTest(path=path):
                response = browser.get(path)
                self.assertEqual(response.status_code, 503)
                self.assertIn("Interface indisponível",
                              response.get_data(as_text=True))

        for path in ("/dashboard/domain-config", "/dashboard/php",
                     "/dashboard/resources"):
            with self.subTest(path=path):
                response = browser.get(path)
                self.assertEqual(response.status_code, 503)
                self.assertIn("Inventário indisponível",
                              response.get_data(as_text=True))

    def test_absent_monitor_route_is_hidden_and_returns_404(self):
        browser = self.admin("modular")
        home = browser.get("/dashboard/").get_data(as_text=True)
        self.assertNotIn('href="/dashboard/domains"', home)
        self.assertEqual(browser.get("/dashboard/domains").status_code, 404)
        self.assertEqual(browser.get("/dashboard/not-a-route").status_code, 404)

    def test_client_cannot_open_administrative_client_list(self):
        browser = self.apps["modular"].test_client()
        browser.get("/__fixture/client", follow_redirects=True)
        self.assertEqual(browser.get("/dashboard/clients").status_code, 403)


if __name__ == "__main__":
    unittest.main()
