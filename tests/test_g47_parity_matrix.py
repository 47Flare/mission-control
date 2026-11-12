"""G47 structural matrix and HTTP evidence using synthetic local fixtures."""
import os
import runpy
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.composition_parity import compare_compositions, snapshot_composition


class G47ParityMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FLAREBO_LAB") != "1":
            raise RuntimeError("Tests require FLAREBO_LAB=1")
        cls.root = Path(__file__).resolve().parents[1]
        import test_panel as fixture
        cls.fixture = fixture
        synthetic_root = Path(os.environ.get("FLAREBO_LAB_ROOT", cls.root / "devdata"))
        if (not synthetic_root.is_absolute() or not synthetic_root.is_dir()
                or synthetic_root.is_symlink()):
            raise RuntimeError("FLAREBO_LAB_ROOT must be an existing local directory")
        cls.backup_dir = tempfile.TemporaryDirectory(
            prefix="g47-fixture-snapshot-", dir=str(synthetic_root))
        cls.fixture_db = fixture.app.config["CLIENTS_DB"]
        cls.fixture_backup = str(Path(cls.backup_dir.name) / "before.sqlite")
        source = sqlite3.connect(cls.fixture_db)
        backup = sqlite3.connect(cls.fixture_backup)
        try:
            source.backup(backup)
        finally:
            backup.close()
            source.close()

        previous = os.environ.get("FLAREBO_BOOTSTRAP")
        try:
            fixture.prepare()
            cls.apps = {"legacy": fixture.app}
            os.environ["FLAREBO_BOOTSTRAP"] = "modular"
            runner = runpy.run_path(
                str(cls.root / "dev" / "run_local.py"),
                run_name="g47_modular_http_runner")
            cls.apps["modular"] = runner["app"]
            cls.apps["modular"].config["TESTING"] = True
        finally:
            if previous is None:
                os.environ.pop("FLAREBO_BOOTSTRAP", None)
            else:
                os.environ["FLAREBO_BOOTSTRAP"] = previous

        cls.snapshots = {
            name: snapshot_composition(app)
            for name, app in cls.apps.items()
        }
        cls.diff = compare_compositions(
            cls.snapshots["legacy"], cls.snapshots["modular"])

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "fixture_backup", None):
            source = sqlite3.connect(cls.fixture_backup)
            destination = sqlite3.connect(cls.fixture_db)
            try:
                source.backup(destination)
            finally:
                destination.close()
                source.close()
            cls.backup_dir.cleanup()

    def browser(self, bootstrap, role="admin"):
        if bootstrap == "legacy":
            if role == "admin":
                browser = self.fixture.session_admin()
                browser.environ_base["HTTP_X_FLAREBO_PROXY"] = "fixture-proxy"
                return browser
            browser = self.fixture.session_client(self.fixture.CA, "subject-a")
            browser.environ_base["HTTP_X_FLAREBO_PROXY"] = "fixture-proxy"
            return browser
        browser = self.apps[bootstrap].test_client()
        response = browser.get(f"/__fixture/{role}", follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        return browser

    def csrf(self, browser):
        with browser.session_transaction() as session:
            return session.get("csrf", "")

    def test_every_observed_route_delta_has_an_explicit_g47_class(self):
        matrix = self.diff["route_matrix"]
        self.assertEqual(len(matrix), len(self.diff["routes_and_methods"]))
        self.assertTrue(matrix)
        self.assertNotIn("not_verified", {
            row["classification"] for row in matrix
        }, [row for row in matrix if row["classification"] == "not_verified"])
        self.assertEqual(
            {row["classification"] for row in matrix},
            {"intentional_endpoint_alias", "authorization_divergence",
             "lab_auth_substitution", "auth_migration_gap", "missing_feature",
             "harness_dependency", "core_additive_asset"},
        )

    def test_core_additive_assets_are_identity_gated_and_serve_expected_content(self):
        browser = self.apps["modular"].test_client()
        for path in ("/dashboard/brand.svg", "/dashboard/superadmin-autofill-guard.js"):
            with self.subTest(path=path):
                self.assertEqual(browser.get(path).status_code, 401)
        admin = self.browser("modular", "admin")
        brand = admin.get("/dashboard/brand.svg")
        guard = admin.get("/dashboard/superadmin-autofill-guard.js")
        self.assertEqual(brand.status_code, 200)
        self.assertEqual(brand.mimetype, "image/svg+xml")
        self.assertIn(b"<svg", brand.data)
        self.assertEqual(guard.status_code, 200)
        self.assertEqual(guard.mimetype, "application/javascript")
        self.assertIn(b"data-autofill-guard", guard.data)

    def test_unmapped_synthetic_example_is_reported_as_not_verified(self):
        diff = compare_compositions(
            {"routes": [{"path": "/synthetic/new", "endpoint": "left",
                         "methods": ["GET"]}]},
            {"routes": []},
        )
        self.assertEqual(diff["route_matrix"][0]["classification"], "not_verified")

    def test_admin_content_and_client_denial_on_both_bootstraps(self):
        for bootstrap in ("legacy", "modular"):
            with self.subTest(bootstrap=bootstrap):
                admin = self.browser(bootstrap, "admin")
                response = admin.get("/dashboard/clients")
                self.assertEqual(response.status_code, 200)
                self.assertIn("Cliente Exemplo" if bootstrap == "legacy"
                              else "Conta A sintética",
                              response.get_data(as_text=True))

                customer = self.browser(bootstrap, "client")
                denied = customer.get("/dashboard/clients")
                self.assertEqual(denied.status_code, 403)
                self.assertNotIn("Cliente Exemplo",
                                 denied.get_data(as_text=True))

    def test_legacy_monitoring_content_is_absent_from_modular_routes(self):
        legacy = self.browser("legacy", "admin")
        domains = legacy.get("/dashboard/domains")
        incident = legacy.get("/dashboard/incidents/" + "c" * 32)
        self.assertEqual(domains.status_code, 200)
        self.assertIn("loja.example", domains.get_data(as_text=True))
        self.assertEqual(incident.status_code, 200)
        self.assertIn("loja.example", incident.get_data(as_text=True))

        modular = self.browser("modular", "admin")
        self.assertEqual(modular.get("/dashboard/domains").status_code, 404)
        self.assertEqual(
            modular.get("/dashboard/incidents/" + "c" * 32).status_code,
            404,
        )

    def test_quick_action_authorization_and_lab_schema_dependency(self):
        legacy = self.browser("legacy", "admin")
        modular = self.browser("modular", "admin")
        path = "/dashboard/quick-actions"
        payload = {"tool": "/dashboard/clients", "action": "pin"}

        legacy_bad_csrf = legacy.post(path, data={**payload, "csrf": "wrong"})
        modular_bad_csrf = modular.post(path, data={**payload, "csrf": "wrong"})
        self.assertEqual(legacy_bad_csrf.status_code, 403)
        self.assertEqual(modular_bad_csrf.status_code, 400)

        legacy_ok = legacy.post(path, data={**payload, "csrf": self.csrf(legacy)})
        modular_ok = modular.post(path, data={**payload, "csrf": self.csrf(modular)})
        self.assertEqual(legacy_ok.status_code, 303)
        self.assertEqual(modular_ok.status_code, 303)

        for bootstrap in ("legacy", "modular"):
            with self.subTest(bootstrap=bootstrap, role="client"):
                customer = self.browser(bootstrap, "client")
                denied = customer.post(
                    path, data={"csrf": self.csrf(customer), **payload})
                self.assertEqual(denied.status_code, 403)

    def test_missing_legacy_schema_is_an_explicit_modular_lab_unavailable_state(self):
        legacy = self.browser("legacy", "admin")
        modular = self.browser("modular", "admin")
        legacy_page = legacy.get("/dashboard/hosting")
        modular_page = modular.get("/dashboard/hosting")
        self.assertEqual(legacy_page.status_code, 200)
        self.assertIn("loja.example", legacy_page.get_data(as_text=True))
        self.assertEqual(modular_page.status_code, 503)
        self.assertIn("Interface indisponível", modular_page.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
