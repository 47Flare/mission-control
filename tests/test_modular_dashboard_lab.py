"""Synthetic proof that existing Support routes can be hosted by Core."""
import os
from pathlib import Path
import unittest
from unittest.mock import patch


class ModularDashboardLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FLAREBO_LAB") != "1":
            raise RuntimeError("Tests require FLAREBO_LAB=1")
        from test_panel import app as legacy_fixture_app, prepare
        import clients
        import support

        prepare()
        cls.legacy_app = legacy_fixture_app
        cls.clients = clients
        cls.support = support
        cls.database = legacy_fixture_app.config["CLIENTS_DB"]
        cls.app = cls._create_app()
        cls.app.config["TESTING"] = True

    @classmethod
    def _create_app(cls):
        from core.dashboard_lab import create_modular_dashboard_lab_app
        return create_modular_dashboard_lab_app(
            secret_key="synthetic-modular-dashboard-key-32-bytes",
            clients_db=cls.database,
            template_folder=str((Path(cls.legacy_app.root_path) /
                                 cls.legacy_app.template_folder).resolve()),
            enabled_plugins={"legacy-support"},
        )

    def test_factory_registers_support_only_through_core_manager(self):
        app = self.app
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["legacy-support"], "enabled")
        self.assertIn("support", app.blueprints)
        self.assertEqual(app.extensions["47flare.dashboard.bootstrap"], "modular-lab")
        matching = [r for r in app.url_map.iter_rules()
                    if r.rule == "/dashboard/tickets"]
        self.assertEqual(sum("GET" in r.methods for r in matching), 1)
        self.assertEqual(sum("POST" in r.methods for r in matching), 1)

    def test_modular_factory_does_not_import_auth_bootstrap(self):
        from core.dashboard_lab import create_modular_dashboard_lab_app
        import builtins

        original_import = builtins.__import__
        def guarded_import(name, *args, **kwargs):
            if name == "auth":
                raise AssertionError("modular composition imported auth.py")
            return original_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=guarded_import):
            app = create_modular_dashboard_lab_app(
                secret_key="synthetic-modular-dashboard-key-32-bytes",
                clients_db=self.database,
                template_folder=str((Path(self.legacy_app.root_path) /
                                     self.legacy_app.template_folder).resolve()),
                enabled_plugins={"legacy-support"},
            )
        self.assertEqual(app.extensions["47flare.dashboard.bootstrap"], "modular-lab")

    def test_existing_admin_session_and_support_route_are_preserved(self):
        client = self.app.test_client()
        with client.session_transaction() as session:
            session.update(admin_sub="synthetic-admin", csrf="x" * 40)
        response = client.get("/dashboard/tickets")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Tickets", response.get_data(as_text=True))

    def test_core_csrf_guard_blocks_mutation_before_legacy_handler(self):
        client = self.app.test_client()
        with client.session_transaction() as session:
            session.update(admin_sub="synthetic-admin", csrf="x" * 40)
        denied = client.post("/dashboard/tickets/notifications/read")
        self.assertEqual(denied.status_code, 400)
        accepted = client.post("/dashboard/tickets/notifications/read",
                               data={"csrf": "x" * 40})
        self.assertEqual(accepted.status_code, 303)

    def test_unauthenticated_request_is_rejected_by_core(self):
        response = self.app.test_client().get("/dashboard/tickets")
        self.assertIn(response.status_code, (401, 403))

