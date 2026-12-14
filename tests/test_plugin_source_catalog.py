"""Package-owned manifests are read before the trusted lazy loader runs."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from core.contracts import AuthorizationDecision, CoreServices
from core.plugin_sources import TRUSTED_CORE_PLUGINS, core_plugin_sources
from core.plugin_distributions import PluginDistributionError
from core.app import create_core_app


class _Identity:
    def current_identity(self):
        return None


class _Authorization:
    def authorize(self, _request):
        return AuthorizationDecision(False, "anonymous")


class _Audit:
    def emit(self, *_args):
        return None


class PluginSourceCatalogTests(unittest.TestCase):
    def test_source_tree_is_not_an_implicit_installed_distribution_fallback(self):
        with patch("core.plugin_distributions.distributions", return_value=[]):
            self.assertEqual(core_plugin_sources(), ())
            self.assertEqual(len(core_plugin_sources(allow_source_tree=True)), 5)

    def test_invalid_installed_distribution_never_falls_back_to_source_tree(self):
        with patch("core.plugin_sources.resolve_installed_plugin",
                   side_effect=PluginDistributionError("entry point is invalid")):
            self.assertEqual(core_plugin_sources(allow_source_tree=True), ())

    def test_current_package_manifests_supply_all_specialized_versions(self):
        with patch("core.plugins.importlib.import_module",
                   side_effect=AssertionError("discovery imported plugin code")):
            sources = core_plugin_sources(
                package_root=str(Path(__file__).resolve().parents[1]))
        by_name = {source.manifest.name: source.manifest for source in sources}
        self.assertTrue({"filer", "maily", "sql-eler", "ticker"} <= set(by_name))
        self.assertLessEqual(set(by_name), set(TRUSTED_CORE_PLUGINS))
        self.assertIn("hosting", TRUSTED_CORE_PLUGINS)
        self.assertEqual(by_name["ticker"].version, "1.0.1")
        self.assertEqual(by_name["maily"].version, "1.8.2")

    def test_hosting_source_is_allowlisted_scoped_and_lazy(self):
        with tempfile.TemporaryDirectory(prefix="hosting-plugin-source-") as root:
            package = Path(root) / "hosting_plugin"
            package.mkdir()
            (package / "__init__.py").write_text(
                "raise RuntimeError('disabled hosting package was imported')\n",
                encoding="utf-8")
            (package / "manifest.json").write_text(json.dumps({
                "name": "hosting",
                "version": "1.0.0",
                "entrypoint": "hosting_plugin:create_plugin",
                "api_min": "1.1.0",
                "api_max": "1.1.0",
                "dependencies": [],
            }), encoding="utf-8")

            sources = core_plugin_sources(package_root=root)
            self.assertEqual([source.manifest.name for source in sources], ["hosting"])
            source = sources[0]
            self.assertEqual(source.manifest.entrypoint, "hosting_plugin:create_plugin")
            self.assertEqual(source.manifest.api_min, "1.1.0")
            self.assertEqual(source.port_keys, ("hosting",))
            self.assertTrue(source.initialize_on_startup)

            with patch("core.plugins.importlib.import_module",
                       side_effect=AssertionError("disabled Hosting code was imported")) as load:
                app = create_core_app(
                    secret_key=b"synthetic-core-key-long-enough-for-tests",
                    services=CoreServices(
                        identity=_Identity(), authorization=_Authorization(), audit=_Audit()),
                    sources=sources,
                    enabled_plugins=(),
                    trusted_plugins=TRUSTED_CORE_PLUGINS,
                )
            manager = app.extensions["47flare.plugin_manager"]
            self.assertEqual(manager.states["hosting"], "disabled")
            self.assertNotIn("hosting", manager._instances)
            load.assert_not_called()
            self.assertEqual(app.test_client().get("/hosting").status_code, 404)
            self.assertEqual(app.test_client().get("/core/health").status_code, 200)

    def test_absent_hosting_source_is_missing_without_blocking_core(self):
        with tempfile.TemporaryDirectory(prefix="core-without-hosting-") as root:
            sources = core_plugin_sources(package_root=root)
            app = create_core_app(
                secret_key=b"synthetic-core-key-long-enough-for-tests",
                services=CoreServices(
                    identity=_Identity(), authorization=_Authorization(), audit=_Audit()),
                sources=sources,
                enabled_plugins={"hosting"},
                trusted_plugins=TRUSTED_CORE_PLUGINS,
            )
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["hosting"], "missing")
        self.assertEqual(manager.diagnostics["hosting"]["code"], "plugin_not_found")
        self.assertEqual(app.test_client().get("/hosting").status_code, 404)
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)

    def test_compatible_component_version_is_read_from_its_package(self):
        with tempfile.TemporaryDirectory(prefix="ticker-package-update-") as root:
            path = Path(root) / "ticker_gateway" / "manifest.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({
                "name": "ticker",
                "version": "1.0.1",
                "entrypoint": "ticker_gateway:create_plugin",
                "api_min": "1.1.0",
                "api_max": "1.1.0",
                "dependencies": [],
            }), encoding="utf-8")
            sources = core_plugin_sources(package_root=root)
        self.assertEqual([source.manifest.name for source in sources], ["ticker"])
        self.assertEqual(sources[0].manifest.version, "1.0.1")

    def test_package_identity_cannot_redirect_trusted_entrypoint(self):
        with tempfile.TemporaryDirectory(prefix="ticker-package-invalid-") as root:
            path = Path(root) / "ticker_gateway" / "manifest.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({
                "name": "ticker", "version": "1.0.1",
                "entrypoint": "arbitrary:execute", "api_min": "1.1.0",
                "api_max": "1.1.0", "dependencies": [],
            }), encoding="utf-8")
            self.assertEqual(core_plugin_sources(package_root=root), ())

    def test_sql_manifest_uses_the_actual_installed_import_name(self):
        sources = {source.manifest.name: source.manifest
                   for source in core_plugin_sources(allow_source_tree=True)}
        self.assertEqual(sources["sql-eler"].entrypoint, "sql_eler:create_plugin")

    def test_absent_specialized_packages_do_not_prevent_core_start(self):
        with tempfile.TemporaryDirectory(prefix="core-without-plugins-") as root:
            sources = core_plugin_sources(package_root=root)
            self.assertEqual(sources, ())
            app = create_core_app(
                secret_key=b"synthetic-core-key-long-enough-for-tests",
                services=CoreServices(
                    identity=_Identity(), authorization=_Authorization(), audit=_Audit()),
                sources=sources,
                enabled_plugins=(),
                trusted_plugins=TRUSTED_CORE_PLUGINS,
            )
            response = app.test_client().get("/core/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ok"})


if __name__ == "__main__":
    unittest.main()
