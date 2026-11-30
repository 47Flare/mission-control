"""Host-owned extensibility over the existing verified plugin loader."""
import unittest
from unittest.mock import patch

from flask import Blueprint

from core.contracts import AuthorizationDecision, CoreServices, Identity
from core.dashboard import create_modular_dashboard_app
from core.plugin_distributions import PluginDistributionError
from core.plugin_sources import _additional_spec_source
from core.resource_authorization import (PluginResourceAuthorizationPolicy,
                                         ResourceOperationPolicy)
from core import PluginDistributionSpec


SPEC = PluginDistributionSpec(
    name="example",
    distribution_name="47flare-example-plugin",
    entry_point_name="example",
    entry_point_value="example_plugin:create_plugin",
    module_name="example_plugin",
    manifest_path="example_plugin/manifest.json",
    port_keys=("example",),
)

MANIFEST = {
    "name": "example",
    "version": "1.0.0",
    "entrypoint": "example_plugin:create_plugin",
    "api_min": "1.1.0",
    "api_max": "1.1.0",
    "dependencies": [],
}


class _Host:
    def current_identity(self):
        return Identity("synthetic-user", "synthetic-account", "superadmin")

    def authorize(self, request):
        return AuthorizationDecision(request.permission == "example:view")

    def emit(self, *_args, **_kwargs):
        return None


class _ExamplePlugin:
    def register(self, context):
        self.port_keys = set(context.services.plugin_ports)
        blueprint = Blueprint("example_plugin", __name__)
        blueprint.add_url_rule("/example/health", "health",
                               lambda: "example-ok", methods=["GET"])
        context.add_blueprint(blueprint, permission="example:view")
        context.add_menu_item({
            "key": "example.home",
            "label": {"pt": "Exemplo", "en": "Example"},
            "endpoint": "example_plugin.health",
            "permission": "example:view",
        })

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


class G60PluginDistributionSpecTests(unittest.TestCase):
    def setUp(self):
        self.verified = object()

        def resolve(*, distribution_name, **_kwargs):
            if distribution_name == SPEC.distribution_name:
                return self.verified
            raise PluginDistributionError(
                f"plugin distribution is missing: {distribution_name}")

        self.resolve_patch = patch(
            "core.plugin_sources.resolve_installed_plugin", side_effect=resolve)
        self.manifest_patch = patch(
            "core.plugin_sources.read_verified_manifest", return_value=MANIFEST)
        self.loader_patch = patch(
            "core.plugin_sources.load_verified_plugin", return_value=_ExamplePlugin())
        self.resolve_patch.start()
        self.manifest_patch.start()
        self.loader_patch.start()
        self.addCleanup(self.resolve_patch.stop)
        self.addCleanup(self.manifest_patch.stop)
        self.addCleanup(self.loader_patch.stop)
        self.host = _Host()
        self.services = CoreServices(
            identity=self.host,
            authorization=self.host,
            audit=self.host,
            plugin_ports={"example": {"marker": "approved"},
                          "other": {"marker": "not-granted"}},
        )

    def test_host_approved_external_distribution_activates_through_existing_manager(self):
        app = create_modular_dashboard_app(
            secret_key="synthetic-g60-example-secret-key",
            services=self.services,
            additional_plugin_specs=(SPEC,),
            enabled_plugins={"example"},
        )
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["example"], "enabled")
        self.assertEqual(manager._instances["example"][0].port_keys, {"example"})
        self.assertIn("example.home", {item["key"] for item in manager.menus})
        self.assertEqual(app.test_client().get("/example/health").status_code, 200)

    def test_installed_but_disabled_distribution_is_not_loaded_or_registered(self):
        with patch("core.plugin_sources.load_verified_plugin",
                   side_effect=AssertionError("disabled code was loaded")) as load:
            app = create_modular_dashboard_app(
                secret_key="synthetic-g60-example-secret-key",
                services=self.services,
                additional_plugin_specs=(SPEC,),
                enabled_plugins=(),
            )
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["example"], "disabled")
        self.assertNotIn("example", manager._instances)
        self.assertEqual(app.test_client().get("/example/health").status_code, 404)
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        load.assert_not_called()

    def test_absent_optional_distribution_does_not_block_core(self):
        with patch("core.plugin_sources.resolve_installed_plugin",
                   side_effect=PluginDistributionError("plugin distribution is missing: 47flare-example-plugin")):
            app = create_modular_dashboard_app(
                secret_key="synthetic-g60-example-secret-key",
                services=self.services,
                additional_plugin_specs=(SPEC,),
                enabled_plugins={"example"},
            )
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["example"], "missing")
        self.assertEqual(app.test_client().get("/example/health").status_code, 404)
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)

    def test_duplicate_and_builtin_plugin_specs_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate or reserved"):
            create_modular_dashboard_app(
                secret_key="synthetic-g60-example-secret-key",
                services=self.services,
                additional_plugin_specs=(SPEC, SPEC),
            )
        hosting_spec = PluginDistributionSpec(
            name="hosting", distribution_name="third-party-hosting",
            entry_point_name="hosting", entry_point_value="third_party:create_plugin",
            module_name="third_party", manifest_path="third_party/manifest.json",
        )
        with self.assertRaisesRegex(ValueError, "duplicate or reserved"):
            create_modular_dashboard_app(
                secret_key="synthetic-g60-example-secret-key",
                services=self.services,
                additional_plugin_specs=(hosting_spec,),
            )
        other_id_same_module = PluginDistributionSpec(
            name="sample", distribution_name="47flare-sample-plugin",
            entry_point_name="sample", entry_point_value="example_plugin:create_plugin",
            module_name="example_plugin", manifest_path="example_plugin/manifest.json",
        )
        with self.assertRaisesRegex(ValueError, "duplicate or reserved"):
            create_modular_dashboard_app(
                secret_key="synthetic-g60-example-secret-key",
                services=self.services,
                additional_plugin_specs=(SPEC, other_id_same_module),
            )

    def test_host_resource_policy_must_be_subset_of_verified_manifest(self):
        manifest = {
            **MANIFEST,
            "services": ["example.books"],
            "resource_registry": {"version": 1, "types": [
                {"id": "ledger", "version": "1.0.0", "metadata": {}}],
                "relations": []},
            "permissions": ["example:read"],
        }
        operation = ResourceOperationPolicy(
            permission="example:read", required_permissions=("example:read",),
            methods=("GET",))
        policy = PluginResourceAuthorizationPolicy(
            plugin_id="example", service_key="example.books",
            resource_type="ledger", operations={"ledger.read": operation})
        spec = PluginDistributionSpec(**{
            **SPEC.__dict__,
            "resource_authorization_policies": (policy,),
        })
        verified = object()
        with patch("core.plugin_sources.resolve_installed_plugin", return_value=verified), \
             patch("core.plugin_sources.read_verified_manifest", return_value=manifest):
            source = _additional_spec_source(spec)
        self.assertEqual(source.manifest.services, ("example.books",))

        invalid_policy = PluginResourceAuthorizationPolicy(
            plugin_id="example", service_key="example.platform",
            resource_type="ledger", operations={"ledger.read": operation})
        invalid_spec = PluginDistributionSpec(**{
            **SPEC.__dict__,
            "resource_authorization_policies": (invalid_policy,),
        })
        with patch("core.plugin_sources.resolve_installed_plugin", return_value=verified), \
             patch("core.plugin_sources.read_verified_manifest", return_value=manifest):
            with self.assertRaisesRegex(PluginDistributionError, "exceeds the approved plugin manifest"):
                _additional_spec_source(invalid_spec)

    def test_spec_rejects_unsafe_or_mismatched_metadata(self):
        with self.assertRaisesRegex(ValueError, "entry point/module mismatch"):
            PluginDistributionSpec(
                name="example", distribution_name="47flare-example-plugin",
                entry_point_name="example", entry_point_value="other:create_plugin",
                module_name="example_plugin", manifest_path="example_plugin/manifest.json",
            )
        with self.assertRaisesRegex(ValueError, "unsafe manifest"):
            PluginDistributionSpec(
                name="example", distribution_name="47flare-example-plugin",
                entry_point_name="example", entry_point_value="example_plugin:create_plugin",
                module_name="example_plugin", manifest_path="../manifest.json",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
