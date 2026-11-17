from __future__ import annotations

import unittest
from types import SimpleNamespace
from flask import Blueprint

from core import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity, PluginManifest
from core.plugin_registry import PluginManifestError, PluginRegistry, manifest_from_mapping
from core.plugins import PluginSource


class PluginRegistryContractTests(unittest.TestCase):
    def test_manifest_periodic_tasks_are_bounded_and_additive(self):
        base = {"name": "sample", "version": "1.0.0",
                "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
                "api_max": "1.1.0", "permissions": []}
        parsed = manifest_from_mapping({**base, "periodic_tasks": [
            {"id": "refresh", "interval_seconds": 60, "timeout_seconds": 20}]})
        self.assertEqual(parsed.periodic_tasks[0]["id"], "refresh")
        self.assertEqual(manifest_from_mapping(base).periodic_tasks, ())
        with self.assertRaises(PluginManifestError):
            manifest_from_mapping({**base, "periodic_tasks": [
                {"id": "refresh", "interval_seconds": 60, "timeout_seconds": 61}]})

    def test_manifest_supports_permissions_as_optional_and_describes_integrations(self):
        data = {
            "name": "sample", "version": "1.2.3",
            "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
            "api_max": "1.1.0", "dependencies": [],
            "features": ["sample.read"], "services": ["sample.records"],
            "navigation": [{"key": "sample.home", "path": "/sample",
                "label": {"pt": "Amostra", "en": "Sample"}, "permission": None,
                "roles": ["superadmin"]}],
            "configuration": ["sample.region"], "email_integrations": ["sample.notice"],
            "ai_actions": ["sample.lookup"],
        }
        parsed = manifest_from_mapping(data)
        self.assertEqual(parsed.permissions, ())
        source = PluginSource(parsed, object())
        registry = PluginRegistry([source])
        manager = SimpleNamespace(states={"sample": "enabled"})
        item = registry.active(manager)[0]
        self.assertEqual(item["id"], "sample")
        self.assertEqual(item["ai_actions"], ("sample.lookup",))
        self.assertIsNone(item["navigation"][0]["permission"])
        self.assertEqual(item["navigation"][0]["roles"], ["superadmin"])
        self.assertEqual(registry.active(SimpleNamespace(states={"sample": "missing"})), ())

    def test_invalid_or_unowned_manifest_routes_are_rejected(self):
        base = {"name": "sample", "version": "1.0.0",
                "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
                "api_max": "1.1.0", "permissions": []}
        with self.assertRaises(PluginManifestError):
            manifest_from_mapping({**base, "ai_actions": ["../invoke"]})
        with self.assertRaises(PluginManifestError):
            manifest_from_mapping({**base, "permissions": ["admin:core"]})
        with self.assertRaisesRegex(PluginManifestError, "host-approved"):
            PluginRegistry([SimpleNamespace(manifest=PluginManifest(
                "sample", "1.0.0", "sample_plugin:create_plugin"), loader=object())])

    def test_permissionless_plugin_is_authenticated_and_disappears_on_recomposition(self):
        class Host:
            def current_identity(self):
                return Identity("synthetic-user", "synthetic-account", "client")

            def authorize(self, request):
                return AuthorizationDecision(request.permission == "core:authenticated")

            def emit(self, *_args):
                return None

        class Reference:
            def register(self, context):
                bp = Blueprint("registry_reference", __name__)
                bp.add_url_rule("/registry-reference", "index", lambda: "reference-ok")
                context.add_blueprint(bp, permission="core:authenticated")
                context.add_menu_item({
                    "key": "reference.home", "label": {"pt": "Referência", "en": "Reference"},
                    "endpoint": "registry_reference.index"})

            def initialize(self, _context):
                return None

            def shutdown(self, _context):
                return None

        host = Host()
        source = PluginSource(PluginManifest(
            "reference", "1.0.0", "reference:create_plugin", permissions=()), Reference)
        services = CoreServices(identity=host, authorization=host, audit=host)
        active = create_core_app(secret_key="synthetic-registry-contract-secret-32bytes",
            services=services, sources=[source], trusted_plugins={"reference"},
            enabled_plugins={"reference"})
        response = active.test_client().get("/registry-reference")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_data(as_text=True), "reference-ok")
        self.assertEqual(PluginRegistry([source]).describe("reference", state="missing")["state"],
                         "missing")
        inactive = create_core_app(secret_key="synthetic-registry-contract-secret-32bytes",
            services=services, sources=[source], trusted_plugins={"reference"},
            enabled_plugins=set())
        self.assertEqual(inactive.test_client().get("/registry-reference").status_code, 404)


if __name__ == "__main__":
    unittest.main()
