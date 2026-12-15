from __future__ import annotations

import unittest
from types import SimpleNamespace
from flask import Blueprint

from core import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity, PluginManifest
from core.plugin_registry import PluginManifestError, PluginRegistry, manifest_from_mapping
from core.plugins import PluginContext, PluginSource, _Staged
from core.plugin_sources import PluginDistributionSpec, _additional_spec_source
from core.plugin_distributions import PluginDistributionError
from unittest.mock import patch


class PluginRegistryContractTests(unittest.TestCase):
    def test_notification_guard_requires_exact_host_approval(self):
        event = "sample.invoice.reminder"
        policy = {"event": event, "permission": "sample:read", "service_key": "sample.books",
                  "severity": "warning", "title": {"pt": "Aviso", "en": "Notice"},
                  "body_fields": ["due_date"], "channels": ["in_app", "email"],
                  "suppression_field": "suppressed", "resource_field": "resource_id",
                  "delivery_guard": "sample.notice.eligibility",
                  "admin_recipients": "active_superadmins",
                  "resource_type": "financial-ledger"}
        data = {"name": "sample", "version": "1.0.0",
                "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
                "api_max": "1.1.0", "permissions": ["sample:read"],
                "services": ["sample.books"], "events": [event],
                "resource_registry": {"version": 1,
                    "types": [{"id": "financial-ledger", "version": "1.0.0", "metadata": {}}],
                    "relations": []},
                "notification_events": [policy]}
        parsed = manifest_from_mapping(data)
        approval = {event: {"delivery_guard": policy["delivery_guard"],
                            "admin_recipients": policy["admin_recipients"],
                            "resource_type": policy["resource_type"]}}
        ctx = PluginContext("sample", SimpleNamespace(plugin_ports={}),
                            SimpleNamespace(for_plugin=lambda _name: {}), _Staged(),
                            manifest=parsed, notification_event_approvals=approval)
        guard = lambda _context: None
        ctx.register_notification_delivery_guard(event, guard)
        self.assertIs(ctx._stage.notification_delivery_guards[event], guard)
        denied = PluginContext("sample", SimpleNamespace(plugin_ports={}),
                               SimpleNamespace(for_plugin=lambda _name: {}), _Staged(),
                               manifest=parsed, notification_event_approvals={})
        with self.assertRaisesRegex(ValueError, "not_approved"):
            denied.register_notification_delivery_guard(event, guard)

    def test_additional_plugin_host_approval_must_match_manifest(self):
        event = "sample.invoice.reminder"
        policy = {"event": event, "permission": "sample:read", "service_key": "sample.books",
                  "severity": "warning", "title": {"pt": "Aviso", "en": "Notice"},
                  "body_fields": ["due_date"], "channels": ["in_app"],
                  "suppression_field": "suppressed", "resource_field": "resource_id",
                  "delivery_guard": "sample.notice.eligibility",
                  "admin_recipients": "none", "resource_type": "financial-ledger"}
        manifest = {"name": "sample", "version": "1.0.0",
                    "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
                    "api_max": "1.1.0", "permissions": ["sample:read"],
                    "services": ["sample.books"], "events": [event],
                    "resource_registry": {"version": 1,
                        "types": [{"id": "financial-ledger", "version": "1.0.0", "metadata": {}}],
                        "relations": []},
                    "notification_events": [policy]}
        approval = {event: {"delivery_guard": policy["delivery_guard"],
                            "admin_recipients": "none", "resource_type": "financial-ledger"}}
        spec = PluginDistributionSpec("sample", "sample-dist", "sample",
            "sample_plugin:create_plugin", "sample_plugin", "sample_plugin/manifest.json",
            port_keys=("core.events",), notification_event_approvals=approval)
        with patch("core.plugin_sources.resolve_installed_plugin", return_value=object()), \
             patch("core.plugin_sources.read_verified_manifest", return_value=manifest):
            source = _additional_spec_source(spec)
        self.assertEqual(source.notification_event_approvals[event]["admin_recipients"], "none")
        self.assertEqual(source.notification_event_approvals[event]["resource_type"], "financial-ledger")
        bad = PluginDistributionSpec("sample", "sample-dist", "sample",
            "sample_plugin:create_plugin", "sample_plugin", "sample_plugin/manifest.json",
            port_keys=("core.events",), notification_event_approvals={event: {"delivery_guard": "sample.other.guard",
                                                   "admin_recipients": "none",
                                                   "resource_type": "financial-ledger"}})
        with patch("core.plugin_sources.resolve_installed_plugin", return_value=object()), \
             patch("core.plugin_sources.read_verified_manifest", return_value=manifest):
            with self.assertRaises(PluginDistributionError):
                _additional_spec_source(bad)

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

    def test_domain_key_is_an_additive_string_metadata_declaration(self):
        base = {"name": "sample", "version": "1.0.0",
                "entrypoint": "sample_plugin:create_plugin", "api_min": "1.1.0",
                "api_max": "1.1.0", "permissions": [],
                "resource_registry": {"version": 1, "relations": [], "types": [
                    {"id": "sample.domain", "version": "1.0.0",
                     "metadata": {"domain": "string"}, "domain_key": "domain"}]}}
        parsed = manifest_from_mapping(base)
        self.assertEqual(parsed.resource_types[0]["domain_key"], "domain")
        self.assertEqual(parsed.resource_types[0]["metadata"]["domain"], "string")
        described = PluginRegistry([PluginSource(parsed, object())]).describe(
            "sample", state="enabled")
        self.assertEqual(described["resource_types"][0]["domain_key"], "domain")
        old = manifest_from_mapping({**base, "resource_registry": {
            "version": 1, "relations": [], "types": [
                {"id": "sample.domain", "version": "1.0.0",
                 "metadata": {"fqdn": "string"}}]}})
        self.assertNotIn("domain_key", old.resource_types[0])
        with self.assertRaisesRegex(PluginManifestError, "resource domain key"):
            manifest_from_mapping({**base, "resource_registry": {
                "version": 1, "relations": [], "types": [
                    {"id": "sample.domain", "version": "1.0.0",
                     "metadata": {"domain": "integer"}, "domain_key": "domain"}]}})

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
