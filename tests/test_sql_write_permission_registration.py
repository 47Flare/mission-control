import json
from pathlib import Path
from types import SimpleNamespace
import unittest

from core.contracts import CoreConfig
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginContext
from flare_sql_manager import create_plugin


class SqlWritePermissionRegistrationTests(unittest.TestCase):
    def test_write_capability_is_staged_for_host_authorization_catalog(self):
        manifest = manifest_from_mapping(json.loads(
            (Path(__file__).resolve().parents[1] / "flare_sql_manager" /
             "manifest.json").read_text(encoding="utf-8")))
        stage = SimpleNamespace(permissions=[], blueprints=[], menus=[],
                                assistant_actions={}, periodic_tasks={})
        services = SimpleNamespace(plugin_ports={}, secrets=None,
                                   plugin_configuration=None)
        context = PluginContext(
            "sql-manager", services, CoreConfig(), stage,
            manifest=manifest)

        create_plugin().register(context)

        self.assertIn("sql-manager:sql-write", stage.permissions)
        self.assertTrue(set(stage.permissions).issubset(set(manifest.permissions)))
        self.assertEqual(len(stage.blueprints), 1)


if __name__ == "__main__":
    unittest.main()

