from __future__ import annotations

import unittest
from types import SimpleNamespace
from flask import Blueprint

from core import create_core_app
from core.contracts import (AuthorizationDecision, ClientContext, CoreServices, Identity,
                            PluginManifest, ResourceContext)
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
            "event_subscriptions": ["core.account.updated", "sample.records.changed"],
            "event_types": ["sample.record.created"],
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
        self.assertEqual(item["event_subscriptions"],
                         ("core.account.updated", "sample.records.changed"))
        self.assertEqual(item["event_types"], ("sample.record.created",))
        self.assertEqual(registry.event_subscriptions_for_enabled(manager), {
            "sample": ("core.account.updated", "sample.records.changed")})
        self.assertEqual(registry.active(SimpleNamespace(states={"sample": "missing"})), ())

    def test_invalid_or_unowned_manifest_routes_are_rejected(self):
        base = {"name": "sample", "version": "1.0.0",
                "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
                "api_max": "1.1.0", "permissions": []}
        with self.assertRaises(PluginManifestError):
            manifest_from_mapping({**base, "ai_actions": ["../invoke"]})
        with self.assertRaises(PluginManifestError):
            manifest_from_mapping({**base, "permissions": ["admin:core"]})
        with self.assertRaisesRegex(PluginManifestError, "event subscriptions"):
            manifest_from_mapping({**base, "event_subscriptions": ["*"]})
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

    def test_enabled_plugin_settings_projection_is_read_only_and_never_loads_plugins(self):
        base = {"name": "sample", "version": "1.0.0",
                "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
                "api_max": "1.1.0", "permissions": []}
        schema = {"version": 2, "fields": [
            {"key": "region", "type": "select", "scopes": ["plugin"],
             "options": ["eu", "us"]}]}
        calls = []
        approved = PluginSource(manifest_from_mapping({**base,
            "configuration_schema_version": 2, "configuration_schema": schema}),
            lambda: calls.append("loaded"))
        dormant = PluginSource(manifest_from_mapping({**base, "name": "dormant",
            "entrypoint": "dormant_plugin:create_plugin",
            "configuration_schema_version": 2, "configuration_schema": schema}),
            lambda: calls.append("dormant-loaded"))
        registry = PluginRegistry([approved, dormant])

        projected = registry.settings_schemas_for_enabled(SimpleNamespace(states={
            "sample": "enabled", "dormant": "disabled"}))

        self.assertEqual(tuple(projected), ("sample",))
        self.assertEqual(projected["sample"].plugin_id, "sample")
        self.assertEqual(projected["sample"].version, 2)
        self.assertEqual(calls, [])
        with self.assertRaises(TypeError):
            projected["other"] = projected["sample"]

    def test_enabled_plugin_settings_projection_rejects_unapproved_manager_state(self):
        source = PluginSource(PluginManifest(
            "approved", "1.0.0", "approved:create_plugin"), object())
        registry = PluginRegistry([source])
        with self.assertRaisesRegex(PluginManifestError, "host-approved"):
            registry.settings_schemas_for_enabled(SimpleNamespace(states={
                "unapproved": "enabled"}))

    def test_service_entitlements_are_explicit_plugin_declarations(self):
        base = {"name": "sample", "version": "1.0.0",
                "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
                "api_max": "1.1.0", "permissions": ["sample:view"],
                "services": ["domains"]}
        data = {**base, "service_entitlements": {"domains": [
            {"capability": "sample:view", "resource_type": "domains"}]}}
        parsed = manifest_from_mapping(data)
        self.assertEqual(parsed.service_entitlements["domains"],
                         (("sample:view", "domains"),))
        described = PluginRegistry([PluginSource(parsed, object())]).describe(
            "sample", state="enabled")
        self.assertEqual(described["service_entitlements"]["domains"],
                         [["sample:view", "domains"]])
        registry = PluginRegistry([PluginSource(parsed, object())])
        manager = SimpleNamespace(states={"sample": "enabled"})
        self.assertEqual(registry.service_entitlements("sample", "domains", manager),
                         (("sample:view", "domains"),))
        manager.states["sample"] = "disabled"
        self.assertEqual(registry.service_entitlements("sample", "domains", manager), ())
        mutable_manifest = PluginManifest(name="mutable", version="1.0.0",
            entrypoint="mutable_plugin:create_plugin", permissions=("mutable:view",),
            services=("domains",), service_entitlements={
                "domains": (("mutable:view", "*"),)})
        immutable_registry = PluginRegistry([PluginSource(mutable_manifest, object())])
        mutable_manifest.service_entitlements["domains"] = (("admin:core", "*"),)
        self.assertEqual(immutable_registry.service_entitlements(
            "mutable", "domains", SimpleNamespace(states={"mutable": "enabled"})),
            (("mutable:view", "*"),))
        with self.assertRaisesRegex(PluginManifestError, "declared permission"):
            manifest_from_mapping({**data, "service_entitlements": {"domains": [
                {"capability": "other:manage", "resource_type": "domains"}]}})
        with self.assertRaisesRegex(PluginManifestError, "invalid service entitlements"):
            manifest_from_mapping({**data, "service_entitlements": {"mailbox": [
                {"capability": "sample:view", "resource_type": "domains"}]}})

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

    def test_client_resource_routes_require_host_resolved_current_ownership(self):
        class Host:
            def __init__(self):
                self.request = None

            def current_identity(self):
                return Identity("synthetic-client", "account-a", "client")

            def authorize(self, request):
                self.request = request
                return AuthorizationDecision(True)

            def emit(self, *_args):
                return None

        class Reference:
            def register(self, context):
                bp = Blueprint("resource_reference", __name__)
                bp.add_url_rule("/resource-reference/<resource_type>/<resource_id>", "read",
                                lambda resource_type, resource_id: "resource-ok")
                context.add_blueprint(bp, policies={"resource_reference.read": "sample:view"})

            def initialize(self, _context):
                return None

            def shutdown(self, _context):
                return None

        source = PluginSource(PluginManifest(
            "reference", "1.0.0", "reference:create_plugin",
            permissions=("sample:view",)), Reference)

        def app_for(host, resolver=None):
            services = CoreServices(identity=host, authorization=host, audit=host,
                client_context=lambda: ClientContext("account-a", "account-a"),
                resource_context=resolver)
            return create_core_app(secret_key="synthetic-resource-resolver-secret-32bytes",
                services=services, sources=[source], trusted_plugins={"reference"},
                enabled_plugins={"reference"})

        missing = Host()
        response = app_for(missing).test_client().get(
            "/resource-reference/sample-record/res-1")
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(missing.request)

        foreign = Host()
        response = app_for(foreign, lambda _ident, _kind: ResourceContext(
            "sample-record", "res-1", "account-b")).test_client().get(
                "/resource-reference/sample-record/res-1")
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(foreign.request)

        mismatched = Host()
        response = app_for(mismatched, lambda _ident, _kind: ResourceContext(
            "sample-record", "res-other", "account-a")).test_client().get(
                "/resource-reference/sample-record/res-1")
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(mismatched.request)

        type_mismatch = Host()
        response = app_for(type_mismatch, lambda _ident, _kind: ResourceContext(
            "different-type", "res-1", "account-a")).test_client().get(
                "/resource-reference/sample-record/res-1")
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(type_mismatch.request)

        owned = Host()
        resolved = ResourceContext("sample-record", "res-1", "account-a")
        response = app_for(owned, lambda _ident, kind: resolved if kind == "sample-record" else None
            ).test_client().get("/resource-reference/sample-record/res-1")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(owned.request.resource_context, resolved)


if __name__ == "__main__":
    unittest.main()
