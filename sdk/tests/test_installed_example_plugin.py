"""Run inside a disposable venv after installing the example wheel.

The Core imports come from the repository checkout via PYTHONPATH; the plugin
must come from the installed distribution verified by the real G41 loader.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.app import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity
from core.plugin_sources import PluginDistributionSpec, core_plugin_sources


class _Host:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.permissions = []

    def current_identity(self):
        return Identity("sdk-user", "synthetic-account", "client")

    def authorize(self, request):
        self.permissions.append(request.permission)
        return AuthorizationDecision(self.allowed)

    def emit(self, *_args, **_kwargs):
        return None


def plugin_spec():
    return PluginDistributionSpec(
        name="example",
        distribution_name="47flare-example-plugin",
        entry_point_name="example",
        entry_point_value="flare_example_plugin:create_plugin",
        module_name="flare_example_plugin",
        manifest_path="flare_example_plugin/manifest.json",
    )


def installed_source():
    spec = plugin_spec()
    sources = core_plugin_sources(additional_plugin_specs=(spec,))
    return next(source for source in sources if source.manifest.name == "example")


def clear_example_importer():
    # The real loader retains verified importers for process lifetime. These
    # tests remove only this fixture distribution between app compositions.
    from core.plugin_distributions import _VERIFIED_IMPORTERS, _VERIFIED_IMPORTERS_LOCK
    with _VERIFIED_IMPORTERS_LOCK:
        importer = _VERIFIED_IMPORTERS.pop("flare_example_plugin", None)
        if importer in sys.meta_path:
            sys.meta_path.remove(importer)
        for name, module in tuple(sys.modules.items()):
            if ((name == "flare_example_plugin" or name.startswith("flare_example_plugin."))
                    and getattr(getattr(module, "__spec__", None), "loader", None) is importer):
                sys.modules.pop(name, None)


def make_app(*, source=None, enabled=(), allowed=True):
    host = _Host(allowed)
    services = CoreServices(identity=host, authorization=host, audit=host)
    sources = () if source is None else (source,)
    return create_core_app(
        secret_key="synthetic-g60-example-key-at-least-32-bytes",
        services=services, sources=sources, enabled_plugins=enabled,
        trusted_plugins={"example"},
    )


class InstalledExamplePluginTests(unittest.TestCase):
    def setUp(self):
        clear_example_importer()

    def tearDown(self):
        clear_example_importer()

    def test_core_without_distribution_remains_healthy(self):
        app = make_app()
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        self.assertNotIn("example", app.extensions["47flare.plugin_manager"].states)

    def test_installed_but_disabled_has_no_import_or_route(self):
        import sys
        source = installed_source()
        self.assertNotIn("flare_example_plugin", sys.modules)
        app = make_app(source=source)
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["example"], "disabled")
        self.assertNotIn("example", manager._instances)
        self.assertNotIn("flare_example_plugin", sys.modules)
        self.assertEqual(app.test_client().get("/example").status_code, 404)
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)

    def test_verified_wheel_activates_with_core_authorization_and_csrf(self):
        app = make_app(source=installed_source(), enabled={"example"})
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["example"], "enabled")
        self.assertEqual(manager.menus[0]["permission"], "example:view")
        client = app.test_client()
        response = client.get("/example")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"plugin": "example", "status": "ok"})
        self.assertIn("example:view", app.extensions["47flare.plugin_manager"].services.identity.permissions)
        self.assertEqual(client.post("/example/action").status_code, 400)
        token = "synthetic-example-csrf-token-0123456789"
        with client.session_transaction() as session:
            session["_core_csrf_token"] = token
        self.assertEqual(client.post("/example/action", headers={"X-CSRF-Token": token}).status_code, 200)

    def test_core_denial_is_enforced_for_installed_plugin(self):
        app = make_app(source=installed_source(), enabled={"example"}, allowed=False)
        self.assertEqual(app.test_client().get("/example").status_code, 403)

    def test_dashboard_factory_activates_explicitly_approved_installed_plugin(self):
        from core.dashboard import create_modular_dashboard_app
        app = create_modular_dashboard_app(
            secret_key="synthetic-g60-example-key-at-least-32-bytes",
            services=CoreServices(
                identity=_Host(), authorization=_Host(), audit=_Host()),
            additional_plugin_specs=(plugin_spec(),),
            enabled_plugins={"example"},
        )
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["example"], "enabled")
        self.assertEqual(app.test_client().get("/example").get_json(),
                         {"plugin": "example", "status": "ok"})

    def test_incompatible_manifest_is_rejected_before_loading(self):
        from dataclasses import replace
        source = installed_source()
        incompatible_manifest = replace(
            source.manifest, api_min="9.0.0", api_max="9.0.0")
        incompatible = replace(
            source, manifest=incompatible_manifest,
            loader=lambda: (_ for _ in ()).throw(AssertionError("incompatible source loaded")),
        )
        app = make_app(source=incompatible, enabled={"example"})
        self.assertEqual(app.extensions["47flare.plugin_manager"].states["example"], "incompatible")
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
