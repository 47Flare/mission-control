from __future__ import annotations

import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

from core.gateway_preflight import run_preflight
from core.plugin_state import SQLitePluginStateStore


class GatewayPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manifest = types.SimpleNamespace(
            name="sql-manager", version="0.7.1", api_min="1.1.0", api_max="1.1.0",
            services=("sql-manager.sql",), permissions=("sql-manager:view",),
            resource_types=({"id": "database"},))
        self.source = types.SimpleNamespace(manifest=self.manifest)
        self.catalog_path = self.root / "plugins.json"
        self.catalog_path.write_text(json.dumps({
            "format": 1,
            "plugins": [{
                "name": "sql-manager",
                "distribution_name": "47flare-sql-manager-plugin",
                "entry_point_name": "sql-manager",
                "entry_point_value": "flare_sql_manager:create_plugin",
                "module_name": "flare_sql_manager",
                "manifest_path": "flare_sql_manager/manifest.json",
                "port_keys": ["sql-manager.sql", "sql-manager.signon"],
                "initialize_on_startup": True,
                "resource_read_types": ["database"],
                "resource_read_relations": [],
            }],
        }), encoding="utf-8")
        self.gateway_path = self.root / "application-gateway.candidate.json"
        self._write_policy("sql-manager:view")
        state = SQLitePluginStateStore(self.root / "plugin-state.sqlite")
        state.initialize_schema()
        state.request_state(
            plugin_id="sql-manager", enabled=True, expected_revision=0,
            idempotency_key="preflight-enable-sql", actor_id="admin-test",
            request_id="preflight-test", dependencies={"sql-manager": ()},
            plugin_version="0.7.1")
        snapshot = state.snapshot(("sql-manager",))
        state.record_applied_snapshot(
            snapshot, {"sql-manager": "enabled"}, "composition-test")

    def _write_policy(self, permission):
        self.gateway_path.write_text(json.dumps({
            "format": 1,
            "gateways": [{
                "gateway_id": "gateway-test", "certificate_sha256": "a" * 64,
                "target_id": "sql-manager.database", "plugin_id": "sql-manager",
                "service_key": "sql-manager.sql", "permission": permission,
                "resource_type": "database",
                "allowed_origins": ["https://db.example.test"],
                "launch_origins": ["https://core.example.test"],
            }],
        }), encoding="utf-8")

    def test_preflight_reports_exact_candidate_and_applied_composition(self):
        with patch("core.plugin_sources.core_plugin_sources", return_value=(self.source,)):
            result = run_preflight(
                instance_root=self.root, candidate_config=self.gateway_path,
                candidate_catalog=self.catalog_path)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["targets"][0]["plugin_version"], "0.7.1")
        self.assertEqual(result["targets"][0]["target_id"], "sql-manager.database")
        self.assertEqual(result["targets"][0]["composition_id"], "composition-test")
        self.assertEqual(result["targets"][0]["permission"], "sql-manager:view")
        self.assertIsNone(result["targets"][0]["admin_operation"])
        self.assertRegex(result["gateway_config_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(result["plugin_catalog_sha256"], r"^[0-9a-f]{64}$")

    def test_preflight_rejects_policy_permission_outside_manifest(self):
        self._write_policy("sql-manager:admin")
        with patch("core.plugin_sources.core_plugin_sources", return_value=(self.source,)):
            with self.assertRaises(Exception) as captured:
                run_preflight(
                    instance_root=self.root, candidate_config=self.gateway_path,
                    candidate_catalog=self.catalog_path)
        self.assertEqual(str(captured.exception.__cause__),
                         "gateway_policy_permission_not_declared")

    def test_preflight_accepts_only_host_approved_admin_operation(self):
        config = json.loads(self.gateway_path.read_text(encoding="utf-8"))
        entry = config["gateways"][0]
        entry.update({
            "permission": "sql-manager:view",
            "required_permissions": ["sql-manager:view"],
            "admin_operation": "view",
            "methods": ["GET", "HEAD"],
        })
        self.gateway_path.write_text(json.dumps(config), encoding="utf-8")
        with patch("core.plugin_sources.core_plugin_sources", return_value=(self.source,)):
            result = run_preflight(
                instance_root=self.root, candidate_config=self.gateway_path,
                candidate_catalog=self.catalog_path)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["targets"][0]["admin_operation"], "view")
        self.assertEqual(result["targets"][0]["methods"], ["GET", "HEAD"])

        entry["methods"] = ["GET", "HEAD", "POST"]
        self.gateway_path.write_text(json.dumps(config), encoding="utf-8")
        with patch("core.plugin_sources.core_plugin_sources", return_value=(self.source,)):
            with self.assertRaises(Exception) as captured:
                run_preflight(
                    instance_root=self.root, candidate_config=self.gateway_path,
                    candidate_catalog=self.catalog_path)
        self.assertEqual(str(captured.exception.__cause__),
                         "gateway_admin_operation_not_approved")


if __name__ == "__main__":
    unittest.main()
