"""G49 equivalence and composition contracts for the legacy module catalogue."""
import hashlib
import json
import os
import unittest

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


def _normalized(value):
    if isinstance(value, dict):
        return {key: _normalized(value[key]) for key in sorted(value)}
    if isinstance(value, (set, frozenset)):
        return sorted(_normalized(item) for item in value)
    if isinstance(value, (tuple, list)):
        return [_normalized(item) for item in value]
    return value


def _digest(value):
    encoded = json.dumps(
        _normalized(value), ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


class G49LegacyCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel  # noqa: F401 - synthetic guarded host dependencies

    def test_catalog_metadata_matches_the_pre_extraction_g49_snapshot(self):
        import legacy_dashboard_composition as facade
        from core.legacy_modules import legacy_catalog as catalog

        # Canonical JSON digests captured from the G49 base commit before moving
        # declarations out of the composition module. They pin the exact route,
        # method, permission, module, dependency, and replacement metadata.
        expected = {
            "ROUTES": "0d5dc27ac417c2a757da76d525037a3cdfc5bf63999ea54cbdc259e4f15b01a5",
            "MODULES": "1e1be78477643db3dc24abe88e264de2d6d4ae6fc5e3e35532daee8cbd1d2bee",
            "CORE_SOURCES": "45c4693aa1ab3ba0addc37cb109c877a4e717438779281127516ced2ccf55ae9",
            "MANDATORY_SOURCES": "8b0a22aa669da3e0f3fbdc33521c13138731a0cba75be3dca0416bc4d299293c",
            "ROUTE_MODULE_IDS": "92f6e0f9857991fdf1ec7d0178cb6d83ed0976d5253535a998c3423dfc393093",
            "PLUGIN_REPLACEMENTS": "f6b93ce0b87d351735e92e5fb81dadf1d9c87138b968a27c3cc44bb880a02935",
            "MODULE_DEPENDENCIES": "8ace80c5d6d1264405dca882df71427e5db82c57d8424e6ede641d971e355ba6",
        }
        for name, digest in expected.items():
            with self.subTest(catalogue=name):
                value = getattr(catalog, name)
                self.assertEqual(_digest(value), digest)
                self.assertIs(getattr(facade, f"_{name}"), value)

        self.assertIs(facade._configured_modules, catalog._configured_modules)
        self.assertIs(facade._validate_selection, catalog._validate_selection)
        self.assertIs(facade.modular_default_legacy_modules,
                      catalog.modular_default_legacy_modules)

    def test_selection_defaults_empty_lists_and_invalid_ids_are_unchanged(self):
        from core.legacy_modules import legacy_catalog as catalog

        self.assertEqual(catalog._configured_modules(None), catalog.ROUTE_MODULE_IDS)
        self.assertEqual(catalog._configured_modules("  "), frozenset())
        self.assertEqual(catalog._configured_modules(
            "legacy-hosting, legacy-servers"),
            frozenset({"legacy-hosting", "legacy-servers"}))
        with self.assertRaisesRegex(
                ValueError, "LEGACY_DASHBOARD_MODULES contains duplicate module ids"):
            catalog._configured_modules("legacy-hosting,legacy-hosting")
        with self.assertRaisesRegex(
                ValueError, "LEGACY_DASHBOARD_MODULES contains duplicate module ids"):
            catalog._configured_modules(["legacy-hosting", "legacy-hosting"])
        with self.assertRaisesRegex(
                ValueError, "LEGACY_DASHBOARD_MODULES contains unknown or Core-owned ids"):
            catalog._configured_modules("legacy-core-foundation")
        with self.assertRaisesRegex(
                ValueError, "LEGACY_DASHBOARD_MODULES contains an invalid module id"):
            catalog._configured_modules(["legacy-hosting", None])

    def test_declared_dependencies_mandatory_sources_and_replacements_are_unchanged(self):
        from core.legacy_modules import legacy_catalog as catalog

        with self.assertRaisesRegex(
                ValueError,
                r"legacy module legacy-servers requires explicit module\(s\): legacy-hosting"):
            catalog._validate_selection({"legacy-servers"})
        with self.assertRaisesRegex(
                ValueError,
                r"legacy module legacy-databases requires explicit module\(s\): legacy-hosting, legacy-servers"):
            catalog._validate_selection({"legacy-databases"})

        selected = catalog._validate_selection(catalog.ROUTE_MODULE_IDS)
        self.assertTrue(catalog.MANDATORY_SOURCES.issubset(selected))
        self.assertIn("legacy-account-backfills", selected)
        self.assertEqual(
            catalog.modular_default_legacy_modules({"filer", "maily"}),
            catalog.ROUTE_MODULE_IDS - {
                "legacy-files", "legacy-email", "legacy-settings"})
        self.assertEqual(catalog.modular_default_legacy_modules(set()),
                         catalog.ROUTE_MODULE_IDS)

    def test_mounted_composition_applies_the_extracted_policy_catalog(self):
        from flask import Flask
        import importlib
        from pathlib import Path
        import tempfile
        import legacy_dashboard_composition as facade
        from core.legacy_modules.catalogs import _CATALOGS

        with tempfile.TemporaryDirectory(prefix="g49-catalog-compose-") as root:
            app = Flask("g49-catalog-composition")
            app.secret_key = "synthetic-g49-catalog-composition-key"
            app.config.update(
                CLIENTS_DB=str(Path(root) / "clients.sqlite"),
                LEGACY_DASHBOARD_MODULES=None,
                TESTING=True,
            )
            manager = facade.mount_legacy_dashboard(app)

        # Resolve every catalogue route through its original blueprint and
        # verify the manager installed the exact permission at each method.
        for module_id, module_name, blueprint_name, policy_key, _callbacks, _deps in facade._MODULES:
            if module_id == "legacy-activity":
                blueprint_prefix = "activity"
            else:
                module = importlib.import_module(module_name)
                blueprint_prefix = getattr(module, blueprint_name).name
            policies = facade._ROUTES.get(policy_key)
            if policies is None:
                # Resources and domains already use the specialized catalogue
                # adapter, whose policies intentionally live beside that adapter.
                specification = next(item for item in _CATALOGS
                                     if item["id"] == module_id)
                policies = specification["policies"]
            for endpoint, methods in policies.items():
                for method, permission in methods.items():
                    with self.subTest(endpoint=endpoint, method=method):
                        self.assertEqual(
                            manager._route_policies[(f"{blueprint_prefix}.{endpoint}", method)],
                            permission)

        self.assertEqual(manager.states["legacy-hosting"], "enabled")
        self.assertEqual(manager.states["legacy-support"], "enabled")
        self.assertIn("clients", app.blueprints)
        self.assertIn("client_admin", app.blueprints)


if __name__ == "__main__":
    unittest.main(verbosity=2)
