import unittest

from flask import Blueprint

from core import CORE_API_VERSION, PluginManager, create_core_app
from core.contracts import (AuthorizationDecision, CoreConfig, Identity,
                            PluginManifest)
from core.plugins import PluginError, PluginSource


class Services:
    def __init__(self):
        self.events = []
        self.identity = self
        self.authorization = self
        self.delegation = self
        self.client_context = None
        self.hosting_context = None
        self.allowed = True

    def current_identity(self):
        return Identity("synthetic-user", "synthetic-account", "user")

    def authorize(self, request):
        return AuthorizationDecision(self.allowed)

    def emit(self, event, fields):
        self.events.append((event, fields))


class FakePlugin:
    def __init__(self, path="/sample"):
        self.path = path
        self.initialized = False

    def register(self, context):
        bp = Blueprint(context.name, __name__)
        bp.add_url_rule(self.path, "index", lambda: context.name)
        context.add_blueprint(bp, permission=context.name + ".view")
        context.add_menu_item({"name": context.name})
        context.add_permission(context.name + ".view")

    def initialize(self, context):
        self.initialized = True

    def shutdown(self, context):
        pass


def services():
    value = Services()
    value.audit = value
    return value


class PluginManagerTests(unittest.TestCase):
    def test_no_optional_plugin_core_starts(self):
        app = create_core_app(services=services())
        self.assertEqual(app.test_client().get("/core/health").json, {"status": "ok"})
        self.assertEqual(app.extensions["47flare.plugin_manager"].states, {})

    def test_discover_and_disabled_never_load(self):
        calls = []
        app = create_core_app(services=services(), sources=[PluginSource(
            PluginManifest("x", "1.0.0", CORE_API_VERSION, CORE_API_VERSION),
            lambda: calls.append("loaded"))], trusted_plugins=["x"])
        self.assertEqual(calls, [])
        self.assertEqual(app.extensions["47flare.plugin_manager"].states["x"], "disabled")

    def test_untrusted_source_is_not_retained_or_loaded(self):
        calls = []
        app = create_core_app(services=services(), sources=[PluginSource(
            PluginManifest("third-party", "1.0.0"), lambda: calls.append("loaded"))],
            enabled_plugins=["third-party"])
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["third-party"], "untrusted")
        self.assertEqual(manager.diagnostics["third-party"]["code"], "plugin_not_allowlisted")
        self.assertEqual(calls, [])

    def test_disable_before_activation_is_safe(self):
        calls = []
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["x"])
        manager.discover([PluginSource(PluginManifest("x", "1.0.0"), lambda: calls.append("loaded"))])
        manager.disable("x")
        self.assertEqual(manager.activate(["x"])["x"], "disabled")
        self.assertEqual(calls, [])

    def test_explicitly_loaded_plugin_registers_route_menu_and_permission(self):
        plugin = FakePlugin()
        source = PluginSource(PluginManifest("sample", "1.0.0"), lambda: plugin)
        app = create_core_app(services=services(), sources=[source], enabled_plugins=["sample"],
                              trusted_plugins=["sample"],
                              config=CoreConfig({"sample": {"mode": "synthetic"}}))
        self.assertEqual(app.test_client().get("/sample").data, b"sample")
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["sample"], "enabled")
        self.assertEqual(manager.menus, [{"name": "sample"}])
        self.assertIn("sample.view", manager.permissions)

    def test_plugin_route_uses_core_authorization(self):
        service = services()
        app = create_core_app(services=service, sources=[PluginSource(
            PluginManifest("sample", "1.0.0"), lambda: FakePlugin())], enabled_plugins=["sample"],
            trusted_plugins=["sample"])
        service.allowed = False
        self.assertEqual(app.test_client().get("/sample").status_code, 403)

    def test_missing_enabled_plugin_fails_before_import(self):
        manager = PluginManager(__import__("flask").Flask("test"), services())
        self.assertEqual(manager.activate(["missing"])["missing"], "missing")

    def test_incompatible_api_rejected_during_discovery(self):
        calls = []
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["future"])
        manager.discover([PluginSource(PluginManifest("future", "1.0.0", "9.0.0", "10.0.0"),
                                       lambda: calls.append("loaded"))])
        self.assertEqual(manager.activate(["future"])["future"], "incompatible")
        self.assertEqual(calls, [])

    def test_missing_dependency_fails_before_loader(self):
        calls = []
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["x"])
        manager.discover([PluginSource(PluginManifest("x", "1.0.0", dependencies=("absent",)),
                                       lambda: calls.append(1))])
        self.assertEqual(manager.activate(["x"])["x"], "dependency_failed")
        self.assertEqual(calls, [])

    def test_independent_plugins_load_even_when_another_initialization_fails(self):
        class Broken(FakePlugin):
            def initialize(self, context):
                raise RuntimeError("synthetic")
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["bad", "good"])
        manager.discover([
            PluginSource(PluginManifest("bad", "1.0.0"), lambda: Broken("/bad")),
            PluginSource(PluginManifest("good", "1.0.0"), lambda: FakePlugin("/good")),
        ])
        states = manager.activate(["bad", "good"])
        self.assertEqual(states["bad"], "failed")
        self.assertEqual(states["good"], "enabled")
        self.assertEqual(manager.app.test_client().get("/good").status_code, 200)
        self.assertEqual(manager.app.test_client().get("/bad").status_code, 404)

    def test_failed_plugin_registration_is_discarded(self):
        class FailsAfterRegister(FakePlugin):
            def initialize(self, context):
                raise RuntimeError("synthetic")
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["bad"])
        manager.discover([PluginSource(PluginManifest("bad", "1.0.0"), FailsAfterRegister)])
        manager.activate(["bad"])
        self.assertEqual(manager.menus, [])
        self.assertEqual(manager.permissions, set())

    def test_plugin_can_only_be_disabled_by_restart(self):
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["x"])
        manager.discover([PluginSource(PluginManifest("x", "1.0.0"), FakePlugin)])
        manager.activate(["x"])
        with self.assertRaises(PluginError):
            manager.disable("x")


if __name__ == "__main__":
    unittest.main()
