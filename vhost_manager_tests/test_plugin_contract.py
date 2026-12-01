import json
import unittest
from importlib.resources import files

from vhost_manager import create_plugin


class PluginContractTests(unittest.TestCase):
    def test_manifest_matches_package_and_does_not_claim_site_resource(self):
        manifest = json.loads(files("vhost_manager").joinpath("manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "vhost-manager")
        self.assertEqual(manifest["api_min"], "1.1.0")
        self.assertEqual(manifest["api_max"], "1.1.0")
        self.assertEqual(manifest["resource_registry"], {"version": 1, "types": [], "relations": []})

    def test_plugin_lifecycle_has_no_operational_effects(self):
        plugin = create_plugin()
        marker = object()
        self.assertIsNone(plugin.register(marker))
        self.assertIsNone(plugin.initialize(marker))
        self.assertIsNone(plugin.shutdown(marker))


if __name__ == "__main__":
    unittest.main()
