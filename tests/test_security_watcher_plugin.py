from __future__ import annotations

import json
from pathlib import Path
import re
import tempfile
import unittest

from core import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity, PluginManifest
from core.csrf import SessionCSRF
from core.plugin_storage import SQLitePluginStorageProvider
from core.plugins import PluginSource
from security_watcher.models import Advisory
from security_watcher.plugin import SecurityWatcherPlugin


class Host:
    def __init__(self):
        self.role = "superadmin"

    def current_identity(self):
        return Identity("synthetic-principal", None, self.role)

    def authorize(self, _request):
        return AuthorizationDecision(True)

    def emit(self, *_args, **_kwargs):
        return None


class SecurityWatcherPluginTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.host = Host()
        root = Path(self.temp.name)
        provider = SQLitePluginStorageProvider(root / "plugin-data")
        services = CoreServices(
            identity=self.host, authorization=self.host, audit=self.host,
            plugin_ports={"core.plugin_storage": provider},
        )
        data = json.loads((Path(__file__).parents[1] / "security_watcher" / "manifest.json")
                          .read_text(encoding="utf-8"))
        manifest = PluginManifest(
            name=data["name"], version=data["version"], entrypoint=data["entrypoint"],
            api_min=data["api_min"], api_max=data["api_max"],
            dependencies=tuple(data["dependencies"]), features=tuple(data["features"]),
            permissions=tuple(data["permissions"]), navigation=tuple(data["navigation"]),
            configuration=tuple(data["configuration"]),
            configuration_schema=tuple(data["configuration_schema"]),
            periodic_tasks=tuple(data["periodic_tasks"]),
        )
        source = PluginSource(manifest, SecurityWatcherPlugin,
                              port_keys=("core.plugin_storage",))
        self.app = create_core_app(
            secret_key="synthetic-test-secret-key-at-least-32-bytes",
            services=services, sources=(source,),
            enabled_plugins=("security-watcher",), trusted_plugins=("security-watcher",),
            csrf_protector=SessionCSRF(),
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def test_core_composition_registers_plugin_blueprint_and_worker_task(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["security-watcher"], "enabled")
        self.assertIn("security-watcher:sync", manager.periodic_tasks)
        self.assertEqual(self.client.get("/dashboard/security-watcher/").status_code, 200)
        page = self.client.get("/dashboard/security-watcher/")
        match = re.search(rb'name="core-csrf-token" content="([^"]+)"', page.data)
        self.assertIsNotNone(match)
        self.assertGreaterEqual(len(match.group(1)), 32)
        self.assertEqual(self.client.get("/dashboard/security-watcher/api/products").json["products"].__len__(), 14)

    def test_api_responses_are_not_cached(self):
        response = self.client.get("/dashboard/security-watcher/api/advisories")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")

    def test_api_includes_severity_epss_kev_and_fixed_versions(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        plugin = manager._instances["security-watcher"][0]
        advisory_id = plugin._repository.upsert_advisory(Advisory(
            "debian", "DSA-1", "Notice", cve_ids=("CVE-2025-12345",)))
        plugin._repository.save_score("CVE-2025-12345", source_id="nvd", kind="CVSS",
                                      score_date="2025-02-01", score=8.1,
                                      severity="HIGH", version="NVD:3.1")
        plugin._repository.save_score("CVE-2025-12345", source_id="first-epss", kind="EPSS",
                                      score_date="2025-02-02", score=0.4, percentile=0.9)
        plugin._repository.save_kev({"cve_id": "CVE-2025-12345", "date_added": "2025-02-03"})
        plugin._repository.save_affected_assertion(
            cve_id="CVE-2025-12345", source_id="debian", source_key="openssl",
            package_ecosystem="debian", package_name="openssl", release_name="bookworm",
            status="resolved", fixed="3.0.17-1")
        response = self.client.get("/dashboard/security-watcher/api/advisories")
        self.assertEqual(response.status_code, 200)
        item = response.json["items"][0]
        self.assertEqual(item["advisory_id"], advisory_id)
        self.assertIn("HIGH", [score["severity"] for score in item["scores"]])
        self.assertIn("EPSS", [score["score_kind"] for score in item["scores"]])
        self.assertEqual(len(item["exploited"]), 1)
        self.assertEqual(item["fixed_versions"][0]["version_fixed"], "3.0.17-1")

    def test_backend_role_guard_rejects_non_superadmin_and_core_enforces_csrf(self):
        self.host.role = "client"
        denied = self.client.get("/dashboard/security-watcher/api/advisories")
        self.assertEqual(denied.status_code, 403)
        self.host.role = "superadmin"
        self.assertEqual(self.client.post("/dashboard/security-watcher/sync").status_code, 400)
        with self.client.session_transaction() as session:
            session["_core_csrf_token"] = "t" * 48
        accepted = self.client.post("/dashboard/security-watcher/sync",
                                    headers={"X-CSRF-Token": "t" * 48})
        self.assertEqual(accepted.status_code, 202)

    def test_rendered_core_token_allows_ui_mutation(self):
        page = self.client.get("/dashboard/security-watcher/")
        token = re.search(rb'name="core-csrf-token" content="([^"]+)"', page.data).group(1).decode()
        response = self.client.post("/dashboard/security-watcher/sync",
                                    headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 202)

    def test_personal_state_request_body_is_bounded(self):
        page = self.client.get("/dashboard/security-watcher/")
        token = re.search(rb'name="core-csrf-token" content="([^"]+)"', page.data).group(1).decode()
        response = self.client.post("/dashboard/security-watcher/api/advisories/unknown/state",
                                    data=b"{" + b" " * 50_001 + b"}",
                                    content_type="application/json",
                                    headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 413)


if __name__ == "__main__":
    unittest.main()
