"""Synthetic contract tests for independently selected legacy components."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class LegacyDashboardCompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture  # creates only the guarded synthetic host
        cls.fixture = fixture

    def make_app(self, modules):
        from flask import Flask
        from legacy_dashboard_composition import mount_legacy_dashboard

        self.temp = tempfile.TemporaryDirectory(prefix="legacy-modules-lab-")
        app = Flask("synthetic-legacy-module-selection")
        app.secret_key = "synthetic-legacy-module-key-at-least-32-bytes"
        app.config.update(
            CLIENTS_DB=str(Path(self.temp.name) / "clients.sqlite"),
            LEGACY_DASHBOARD_MODULES=modules,
            TESTING=True,
        )
        self.addCleanup(self.temp.cleanup)
        return app, mount_legacy_dashboard(app)

    def test_one_independent_module_loads_without_sibling_blueprints(self):
        app, manager = self.make_app([
            "legacy-activity", "legacy-hosting", "legacy-servers"]
        )

        self.assertEqual(manager.states["legacy-activity"], "enabled")
        self.assertEqual(manager.states["legacy-hosting"], "enabled")
        self.assertEqual(manager.states["legacy-servers"], "enabled")
        self.assertEqual(manager.states["legacy-email"], "disabled")
        self.assertEqual(manager.states["legacy-support"], "disabled")
        self.assertIn("activity", app.blueprints)
        self.assertIn("clients", app.blueprints)
        self.assertNotIn("client_admin", app.blueprints)
        self.assertIn("hosting", app.blueprints)
        self.assertIn("servers", app.blueprints)
        self.assertNotIn("email_manager", app.blueprints)
        self.assertNotIn("support", app.blueprints)

    def test_each_admin_module_loads_with_only_its_declared_dependencies(self):
        cases = {
            "legacy-clients": {"legacy-clients"},
            "legacy-activity": {"legacy-activity", "legacy-hosting", "legacy-servers"},
            "legacy-hosting": {"legacy-hosting"},
            "legacy-servers": {"legacy-hosting", "legacy-servers"},
            "legacy-databases": {"legacy-hosting", "legacy-servers", "legacy-databases"},
            "legacy-email": {"legacy-email"},
            "legacy-settings": {"legacy-email", "legacy-settings"},
            "legacy-php": {"legacy-hosting", "legacy-php"},
            "legacy-resources": {"legacy-hosting", "legacy-resources"},
            "legacy-domains": {"legacy-hosting", "legacy-domains"},
            "legacy-files": {"legacy-hosting", "legacy-files"},
            "legacy-support": {"legacy-support"},
        }
        from legacy_dashboard_composition import _MODULES

        for selected_id, expected in cases.items():
            with self.subTest(module=selected_id):
                app, manager = self.make_app(sorted(expected))
                active = {item[0] for item in _MODULES
                          if manager.states[item[0]] == "enabled"}
                self.assertEqual(active, expected | {"legacy-client-portal"})
                self.assertIn("legacy-core-foundation", manager.states)
                self.assertEqual(manager.states["legacy-core-foundation"], "enabled")
                self.assertIn("clients", app.blueprints)  # mandatory portal
                self.assertFalse({"filer", "maily", "sql-eler", "ticker"}
                                 & manager.sources.keys())

    def test_empty_selection_keeps_core_identity_and_client_login_routes(self):
        app, manager = self.make_app("")

        self.assertEqual(manager.states["legacy-core-foundation"], "enabled")
        self.assertEqual(manager.states["legacy-client-portal"], "enabled")
        self.assertIn("clients", app.blueprints)
        self.assertNotIn("client_admin", app.blueprints)
        self.assertNotIn("support", app.blueprints)
        client = app.test_client()
        self.assertEqual(client.get("/dashboard/tickets").status_code, 404)
        self.assertIn("/dashboard/client/", {rule.rule for rule in app.url_map.iter_rules()})

    def test_missing_dependency_is_rejected_before_database_or_manager_side_effects(self):
        from flask import Flask
        from legacy_dashboard_composition import mount_legacy_dashboard

        with tempfile.TemporaryDirectory(prefix="legacy-invalid-config-") as root:
            app = Flask("synthetic-invalid-legacy-selection")
            app.secret_key = "synthetic-legacy-module-key-at-least-32-bytes"
            db_path = Path(root) / "clients.sqlite"
            app.config.update(CLIENTS_DB=str(db_path), LEGACY_DASHBOARD_MODULES="legacy-servers")
            with self.assertRaisesRegex(ValueError, "legacy-hosting"):
                mount_legacy_dashboard(app)
            self.assertFalse(db_path.exists())
            self.assertNotIn("47flare.plugin_manager", app.extensions)
            self.assertEqual(list(app.blueprints), [])

    def test_unknown_and_core_owned_ids_fail_closed(self):
        for selection in ("legacy-typo", "legacy-core-foundation", "legacy-client-portal"):
            with self.subTest(selection=selection):
                from flask import Flask
                from legacy_dashboard_composition import mount_legacy_dashboard

                app = Flask("synthetic-invalid-legacy-selection")
                app.secret_key = "synthetic-legacy-module-key-at-least-32-bytes"
                app.config["LEGACY_DASHBOARD_MODULES"] = selection
                with self.assertRaises(ValueError):
                    mount_legacy_dashboard(app)
                self.assertNotIn("47flare.plugin_manager", app.extensions)

    def test_declared_dependency_graph_is_complete_and_acyclic(self):
        from legacy_dashboard_composition import _MODULE_DEPENDENCIES

        graph = _MODULE_DEPENDENCIES
        self.assertTrue(all(dep in graph for deps in graph.values() for dep in deps))
        visiting, visited = set(), set()

        def visit(name):
            if name in visiting:
                return False
            if name in visited:
                return True
            visiting.add(name)
            if not all(visit(dep) for dep in graph[name]):
                return False
            visiting.remove(name)
            visited.add(name)
            return True

        self.assertTrue(all(visit(name) for name in graph))

    def test_host_selection_does_not_load_unselected_optional_modules(self):
        from flask import Flask
        import legacy_dashboard_composition as composition

        with tempfile.TemporaryDirectory(prefix="legacy-import-selection-") as root:
            app = Flask("synthetic-legacy-import-selection")
            app.secret_key = "synthetic-legacy-module-key-at-least-32-bytes"
            app.config.update(CLIENTS_DB=str(Path(root) / "clients.sqlite"),
                              LEGACY_DASHBOARD_MODULES=(
                                  "legacy-activity,legacy-hosting,legacy-servers"))
            original = composition.importlib.import_module
            calls = []

            def record_import(name, *args, **kwargs):
                calls.append(name)
                return original(name, *args, **kwargs)

            with patch.object(composition.importlib, "import_module", side_effect=record_import):
                composition.mount_legacy_dashboard(app)

        self.assertIn("activity_plugin", calls)
        self.assertNotIn("maily.core", app.extensions)
        self.assertIn("hosting", calls)
        self.assertIn("servers", calls)
        for optional in ("databases", "email_manager", "settings", "php_manager",
                         "resources", "domain_manager", "file_manager", "support"):
            self.assertNotIn(optional, calls)

    def test_client_management_can_be_disabled_without_disabling_identity_routes(self):
        app, manager = self.make_app("")
        paths = {rule.rule for rule in app.url_map.iter_rules()}

        self.assertEqual(manager.states["legacy-clients"], "disabled")
        self.assertNotIn("/dashboard/clients", paths)
        self.assertIn("/dashboard/select-account", paths)
        self.assertIn("/dashboard/client/", paths)

    def test_plugin_import_failure_is_contained_to_that_module(self):
        from flask import Flask
        import legacy_dashboard_composition as composition

        with tempfile.TemporaryDirectory(prefix="legacy-failed-plugin-") as root:
            app = Flask("synthetic-legacy-failed-plugin")
            app.secret_key = "synthetic-legacy-module-key-at-least-32-bytes"
            app.config.update(CLIENTS_DB=str(Path(root) / "clients.sqlite"),
                              LEGACY_DASHBOARD_MODULES={"legacy-activity", "legacy-support",
                                                         "legacy-hosting", "legacy-servers"})
            original = composition.importlib.import_module

            def fail_activity(name, *args, **kwargs):
                if name == "activity_plugin":
                    raise ImportError("synthetic optional module failure")
                return original(name, *args, **kwargs)

            with patch.object(composition.importlib, "import_module", side_effect=fail_activity):
                manager = composition.mount_legacy_dashboard(app)

        self.assertEqual(manager.states["legacy-activity"], "failed")
        self.assertEqual(manager.diagnostics["legacy-activity"]["error_type"], "ImportError")
        self.assertEqual(manager.states["legacy-support"], "enabled")
        self.assertNotIn("activity", app.blueprints)
        self.assertIn("support", app.blueprints)

    def test_activity_package_absent_keeps_core_and_declared_peers_running(self):
        from flask import Flask
        import legacy_dashboard_composition as composition

        with tempfile.TemporaryDirectory(prefix="legacy-activity-absent-") as root:
            app = Flask("synthetic-activity-absent")
            app.secret_key = b"synthetic-legacy-key-long-enough-for-tests"
            app.config.update(
                CLIENTS_DB=str(Path(root) / "clients.sqlite"),
                LEGACY_DASHBOARD_MODULES=(
                    "legacy-activity,legacy-hosting,legacy-servers"),
                TESTING=True,
            )
            imports = []
            original = composition.importlib.import_module

            def track(name, *args, **kwargs):
                imports.append(name)
                return original(name, *args, **kwargs)

            with patch.object(composition.importlib, "import_module", side_effect=track):
                manager = composition.mount_legacy_dashboard(app, _package_root=root)

        self.assertEqual(manager.states["legacy-activity"], "missing")
        self.assertEqual(manager.states["legacy-hosting"], "enabled")
        self.assertEqual(manager.states["legacy-servers"], "enabled")
        self.assertIn("clients", app.blueprints)
        self.assertNotIn("activity_plugin", imports)
        self.assertNotIn("activity", app.blueprints)

    def test_activity_package_owns_its_manifest_and_preserves_empty_out_of_range_page(self):
        fixture = self.fixture
        from legacy_dashboard_composition import legacy_dashboard_sources
        source = next(source for source in legacy_dashboard_sources(fixture.app)
                      if source.manifest.name == "legacy-activity")
        self.assertEqual(source.manifest.version, "1.0.0")
        client = fixture.app.test_client()
        with client.session_transaction() as sess:
            sess["admin_sub"] = "synthetic-admin"
            sess["csrf"] = "x" * 40
        response = client.get("/dashboard/activity?page=999", headers=fixture.H)
        self.assertEqual(response.status_code, 200)

    def test_client_portal_route_names_methods_and_csrf_contract_are_preserved(self):
        fixture = self.fixture
        routes = {(rule.rule, rule.endpoint, frozenset(rule.methods))
                  for rule in fixture.app.url_map.iter_rules()}
        self.assertTrue(any(path == "/dashboard/client/" and endpoint == "clients.client_dashboard"
                            and "GET" in methods for path, endpoint, methods in routes))
        self.assertTrue(any(path == "/dashboard/select-account" and endpoint == "clients.select_account"
                            and "POST" in methods for path, endpoint, methods in routes))
        client = fixture.app.test_client()
        with client.session_transaction() as session:
            session.update(admin_sub="synthetic-admin", csrf="x" * 40)
        denied_without_token = client.post("/dashboard/select-account", headers=fixture.H)
        denied_after_csrf = client.post("/dashboard/select-account", headers=fixture.H,
                                        data={"csrf": "x" * 40})
        self.assertEqual(denied_without_token.status_code, 403)
        self.assertEqual(denied_after_csrf.status_code, 403)


if __name__ == "__main__":
    unittest.main()
