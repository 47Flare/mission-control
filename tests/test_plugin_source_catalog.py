"""Package-owned manifests are read before the trusted lazy loader runs."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from core.contracts import AuthorizationDecision, CoreServices
from core.plugin_sources import TRUSTED_CORE_PLUGINS, core_plugin_sources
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
    def test_current_package_manifests_supply_all_specialized_versions(self):
        with patch("core.plugins.importlib.import_module",
                   side_effect=AssertionError("discovery imported plugin code")):
            sources = core_plugin_sources()
        by_name = {source.manifest.name: source.manifest for source in sources}
        self.assertEqual(set(by_name), set(TRUSTED_CORE_PLUGINS))
        self.assertEqual(by_name["ticker"].version, "1.0.1")
        self.assertEqual(by_name["maily"].version, "1.1.0")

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

    def test_sql_installed_manifest_uses_distribution_package_path(self):
        class SyntheticDistribution:
            def __init__(self):
                self.paths = []

            def read_text(self, path):
                self.paths.append(path)
                if path == "sql_eler/manifest.json":
                    return (Path(__file__).parents[1]
                            .joinpath("plugins/sql_eler/manifest.json")
                            .read_text(encoding="utf-8"))
                return None

        installed = SyntheticDistribution()
        with patch("core.plugin_sources.distribution", return_value=installed):
            sources = core_plugin_sources()
        self.assertEqual([source.manifest.name for source in sources], ["sql-eler"])
        self.assertIn("sql_eler/manifest.json", installed.paths)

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
