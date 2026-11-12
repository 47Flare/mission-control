from __future__ import annotations

import unittest
from types import SimpleNamespace
from flask import Blueprint

from core import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity, PluginManifest
from core.plugin_registry import PluginManifestError, PluginRegistry, manifest_from_mapping
from core.plugins import PluginSource


class PluginRegistryContractTests(unittest.TestCase):
    def test_manifest_supports_permissions_as_optional_and_describes_integrations(self):
        data = {
            "name": "sample", "version": "1.2.3",
            "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
            "api_max": "1.1.0", "dependencies": [],
            "features": ["sample.read"], "services": ["sample.records"],
            "navigation": [{"key": "sample.home", "path": "/sample",
                "label": {"pt": "Amostra", "en": "Sample"}, "permission": None}],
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

    def test_typed_configuration_schema_is_validated_and_preserved(self):
        base = {"name": "sample", "version": "1.0.0",
                "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
                "api_max": "1.1.0", "permissions": []}
        schema = {"version": 2, "fields": [
            {"key": "region", "type": "select", "scopes": ["plugin"],
             "required": True, "options": ["eu", "us"],
             "label": {"pt": "Região", "en": "Region"}},
            {"key": "credential", "type": "secret", "scopes": ["plugin"]},
        ]}
        parsed = manifest_from_mapping({**base,
            "configuration_schema_version": 2, "configuration_schema": schema})
        self.assertEqual(parsed.configuration, ("region", "credential"))
        self.assertEqual(parsed.configuration_schema_version, 2)
        with self.assertRaises(TypeError):
            parsed.configuration_schema["version"] = 3
        source = PluginSource(parsed, object())
        described = PluginRegistry([source]).describe("sample", state="disabled")
        self.assertEqual(described["configuration_schema"]["version"], 2)
        self.assertEqual(described["configuration_schema"]["fields"][0]["key"], "region")

    def test_typed_configuration_rejects_mismatch_and_secret_defaults(self):
        base = {"name": "sample", "version": "1.0.0",
                "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
                "api_max": "1.1.0", "permissions": []}
        schema = {"version": 1, "fields": [
            {"key": "region", "type": "text", "scopes": ["plugin"]}]}
        with self.assertRaisesRegex(PluginManifestError, "match"):
            manifest_from_mapping({**base, "configuration": ["other"],
                "configuration_schema_version": 1, "configuration_schema": schema})
        secret_schema = {"version": 1, "fields": [
            {"key": "credential_ref", "type": "secret", "scopes": ["plugin"],
             "default": "sec_reference"}]}
        with self.assertRaisesRegex(PluginManifestError, "invalid"):
            manifest_from_mapping({**base, "configuration_schema_version": 1,
                "configuration_schema": secret_schema})
        with self.assertRaisesRegex(PluginManifestError, "incomplete"):
            manifest_from_mapping({**base, "configuration_schema_version": 1})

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
