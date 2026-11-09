"""G47 contracts for the extracted resource/domain catalog adapters."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class G47CatalogExtractionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel  # noqa: F401 - synthetic fixture module setup

    def make_app(self, modules, *, missing=()):
        from flask import Flask
        import legacy_dashboard_composition as composition

        temporary = tempfile.TemporaryDirectory(prefix="g47-catalogs-")
        self.addCleanup(temporary.cleanup)
        app = Flask("g47-catalog-extraction")
        app.secret_key = "synthetic-g47-catalog-test-secret-key"
        app.config.update(
            CLIENTS_DB=str(Path(temporary.name) / "clients.sqlite"),
            LEGACY_DASHBOARD_MODULES=modules,
            TESTING=True,
        )
        original = composition.importlib.import_module

        def import_optional(name, *args, **kwargs):
            if name in missing:
                raise ImportError("synthetic physically absent module")
            return original(name, *args, **kwargs)

        with patch.object(composition.importlib, "import_module",
                          side_effect=import_optional):
            manager = composition.mount_legacy_dashboard(app)
        return app, manager

    @staticmethod
    def route_contract(app):
        manager = app.extensions["47flare.plugin_manager"]
        policies = manager._route_policies
        result = set()
        for rule in app.url_map.iter_rules():
            for method in rule.methods - {"HEAD", "OPTIONS"}:
                result.add((rule.rule, rule.endpoint, method,
                            policies.get((rule.endpoint, method))))
        return result

    def test_default_routes_methods_and_policies_match_pre_extraction_adapter(self):
        from flask import Flask
        from legacy_dashboard_composition import (
            _MODULES, _BlueprintAdapter, mount_legacy_dashboard,
            legacy_dashboard_sources,
        )
        import legacy_dashboard_composition as composition
        from core.plugins import PluginSource

        # Construct the pre-extraction source set from the same trusted catalog
        # and original adapter implementation, without changing production code.
        current = Flask("g47-current-contract")
        current.secret_key = "synthetic-g47-catalog-test-secret-key"
        current.config.update(LEGACY_DASHBOARD_MODULES=None, TESTING=True)
        with tempfile.TemporaryDirectory(prefix="g47-routes-current-") as root:
            current.config["CLIENTS_DB"] = str(Path(root) / "current.sqlite")
            mount_legacy_dashboard(current)

        reference = Flask("g47-reference-contract")
        reference.secret_key = "synthetic-g47-catalog-test-secret-key"
        reference.config.update(LEGACY_DASHBOARD_MODULES=None, TESTING=True)
        with tempfile.TemporaryDirectory(prefix="g47-routes-reference-") as root:
            reference.config["CLIENTS_DB"] = str(Path(root) / "reference.sqlite")
            legacy_policies = {
                "resources": {
                    "admin_list": {"GET": "resources:view"},
                    "client_list": {"GET": "resources:view"},
                    "update": {"POST": "resources:manage"},
                },
                "domain_manager": {
                    "admin_list": {"GET": "domains:view"},
                    "client_list": {"GET": "domains:view"},
                    "update": {"POST": "domains:manage"},
                },
            }
            with patch.dict(composition._ROUTES, legacy_policies):
                sources = []
                for source in legacy_dashboard_sources(reference):
                    name = source.manifest.name
                    module_row = next((row for row in _MODULES if row[0] == name), None)
                    if module_row and name in {"legacy-resources", "legacy-domains"}:
                        _, mod, bp, policy_key, callbacks, _deps = module_row
                        source = PluginSource(
                            manifest=source.manifest,
                            loader=lambda m=mod, b=bp, p=policy_key, c=callbacks:
                                _BlueprintAdapter(reference, m, b, p, c),
                            initialize_on_startup=source.initialize_on_startup,
                        )
                    sources.append(source)
                # Compare with the original composition adapter and policy maps.
                with patch("legacy_dashboard_composition.legacy_dashboard_sources",
                           return_value=tuple(sources)):
                    mount_legacy_dashboard(reference)

        self.assertEqual(self.route_contract(current), self.route_contract(reference))
        extracted_ids = {source.manifest.name for source in
                         __import__("core.legacy_modules", fromlist=["catalog_sources"])
                         .catalog_sources(current)}
        self.assertTrue({"legacy-resources", "legacy-domains"}.issubset(extracted_ids))

    def test_each_extracted_interface_can_be_disabled_without_sibling_loss(self):
        for module_id, blueprint, sibling_id, sibling in (
                ("legacy-resources", "resources", "legacy-domains", "domain_manager"),
                ("legacy-domains", "domain_manager", "legacy-resources", "resources")):
            with self.subTest(module=module_id):
                app, manager = self.make_app(
                    {"legacy-hosting", "legacy-resources", "legacy-domains"} - {module_id})
                self.assertEqual(manager.states[module_id], "disabled")
                self.assertEqual(manager.states[sibling_id], "enabled")
                self.assertNotIn(blueprint, app.blueprints)
                self.assertIn(sibling, app.blueprints)
                self.assertIn("hosting", app.blueprints)

    def test_physical_absence_isolated_and_other_admin_modules_start(self):
        for missing, absent_blueprint, active_blueprint in (
                ("resources", "resources", "domain_manager"),
                ("domain_manager", "domain_manager", "resources")):
            with self.subTest(missing=missing):
                app, manager = self.make_app(
                    {"legacy-hosting", "legacy-servers", "legacy-resources",
                     "legacy-domains"}, missing={missing})
                module_id = "legacy-resources" if missing == "resources" else "legacy-domains"
                sibling_id = "legacy-domains" if missing == "resources" else "legacy-resources"
                self.assertEqual(manager.states[module_id], "failed")
                self.assertEqual(manager.states[sibling_id], "enabled")
                self.assertEqual(manager.states["legacy-hosting"], "enabled")
                self.assertEqual(manager.states["legacy-servers"], "enabled")
                self.assertNotIn(absent_blueprint, app.blueprints)
                self.assertIn(active_blueprint, app.blueprints)


if __name__ == "__main__":
    unittest.main(verbosity=2)
