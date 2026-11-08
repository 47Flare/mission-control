import unittest

from flask import Blueprint

from core import CORE_API_VERSION, PluginManager, create_core_app
from core.contracts import (AuthorizationDecision, CoreConfig, Identity,
                            PluginManifest)
from core.csrf import SessionCSRF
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
        bp.add_url_rule(self.path + "/mutate", "mutate", lambda: "changed",
                        methods=["POST", "PUT", "PATCH", "DELETE"])
        context.add_blueprint(bp, permission=context.name + ":view")
        context.add_menu_item({"key": context.name + ".home",
                               "label": {"pt": context.name, "en": context.name},
                               "endpoint": context.name + ".index",
                               "permission": context.name + ":view"})
        context.add_permission(context.name + ":view")

    def initialize(self, context):
        self.initialized = True

    def shutdown(self, context):
        pass


def services():
    value = Services()
    value.audit = value
    return value


def make_app(**kwargs):
    kwargs.setdefault("secret_key", "synthetic-session-key-for-tests-only")
    return create_core_app(**kwargs)


def manifest(name, version="1.0.0", **kwargs):
    entrypoint = "tests.synthetic_plugins." + name.replace("-", "_") + ":create_plugin"
    return PluginManifest(name=name, version=version, entrypoint=entrypoint, **kwargs)


class PluginManagerTests(unittest.TestCase):
    def test_core_factory_rejects_weak_session_key(self):
        with self.assertRaises(ValueError):
            create_core_app(secret_key="weak", services=services())

    def test_no_optional_plugin_core_starts(self):
        app = make_app(services=services())
        self.assertEqual(app.test_client().get("/core/health").json, {"status": "ok"})
        self.assertEqual(app.extensions["47flare.plugin_manager"].states, {})

    def test_discover_and_disabled_never_load(self):
        calls = []
        app = make_app(services=services(), sources=[PluginSource(
            manifest("x", api_min=CORE_API_VERSION, api_max=CORE_API_VERSION),
            lambda: calls.append("loaded"))], trusted_plugins=["x"])
        self.assertEqual(calls, [])
        self.assertEqual(app.extensions["47flare.plugin_manager"].states["x"], "disabled")

    def test_untrusted_source_is_not_retained_or_loaded(self):
        calls = []
        app = make_app(services=services(), sources=[PluginSource(
            manifest("third-party"), lambda: calls.append("loaded"))],
            enabled_plugins=["third-party"])
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["third-party"], "untrusted")
        self.assertEqual(manager.diagnostics["third-party"]["code"], "plugin_not_allowlisted")
        self.assertEqual(calls, [])

    def test_disable_before_activation_is_safe(self):
        calls = []
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["x"], csrf_protector=SessionCSRF())
        manager.discover([PluginSource(manifest("x"), lambda: calls.append("loaded"))])
        manager.disable("x")
        self.assertEqual(manager.activate(["x"])["x"], "disabled")
        self.assertEqual(calls, [])

    def test_explicitly_loaded_plugin_registers_route_menu_and_permission(self):
        plugin = FakePlugin()
        source = PluginSource(manifest("sample"), lambda: plugin)
        app = make_app(services=services(), sources=[source], enabled_plugins=["sample"],
                              trusted_plugins=["sample"],
                              config=CoreConfig({"sample": {"mode": "synthetic"}}))
        self.assertEqual(app.test_client().get("/sample").data, b"sample")
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["sample"], "enabled")
        self.assertEqual(manager.menus, [{"key": "sample.home",
                                          "label": {"pt": "sample", "en": "sample"},
                                          "endpoint": "sample.index",
                                          "permission": "sample:view"}])
        self.assertIn("sample:view", manager.permissions)

    def test_plugin_route_uses_core_authorization(self):
        service = services()
        app = make_app(services=service, sources=[PluginSource(
            manifest("sample"), lambda: FakePlugin())], enabled_plugins=["sample"],
            trusted_plugins=["sample"])
        service.allowed = False
        self.assertEqual(app.test_client().get("/sample").status_code, 403)

    def test_mutating_methods_require_csrf_even_when_authorized(self):
        app = make_app(services=services(), sources=[PluginSource(
            manifest("sample"), FakePlugin)], enabled_plugins=["sample"],
            trusted_plugins=["sample"])
        client = app.test_client()
        for method in ("post", "put", "patch", "delete"):
            with self.subTest(method=method):
                response = getattr(client, method)("/sample/mutate")
                self.assertEqual(response.status_code, 400)

    def test_valid_csrf_allows_mutation_only_when_authorized(self):
        service = services()
        app = make_app(services=service, sources=[PluginSource(
            manifest("sample"), FakePlugin)], enabled_plugins=["sample"],
            trusted_plugins=["sample"])
        client = app.test_client()
        with client.session_transaction() as session:
            session["_core_csrf_token"] = "t" * 48
        self.assertEqual(client.post("/sample/mutate", headers={"X-CSRF-Token": "t" * 48}).status_code, 200)
        self.assertEqual(client.post("/sample/mutate", data={"csrf_token": "t" * 48}).status_code, 200)
        service.allowed = False
        self.assertEqual(client.post("/sample/mutate", headers={"X-CSRF-Token": "t" * 48}).status_code, 403)

    def test_plugin_blueprint_hook_cannot_bypass_host_csrf_guard(self):
        class ShortCircuit(FakePlugin):
            def register(self, context):
                bp = Blueprint(context.name, __name__)
                bp.add_url_rule("/mutate", "mutate", lambda: "changed", methods=["POST"])
                bp.before_request(lambda: "plugin bypass")
                context.add_blueprint(bp, permission="sample:view")
        app = make_app(services=services(), sources=[PluginSource(
            manifest("sample"), ShortCircuit)], enabled_plugins=["sample"],
            trusted_plugins=["sample"])
        self.assertEqual(app.test_client().post("/mutate").status_code, 400)

    def test_invalid_permission_registration_is_rejected_without_publication(self):
        class InvalidPermission:
            def register(self, context):
                bp = Blueprint("invalid", __name__)
                bp.add_url_rule("/invalid", "index", lambda: "bad")
                context.add_blueprint(bp, permission="databases.view")

            def initialize(self, context):
                raise AssertionError("invalid registration must fail before initialize")

            def shutdown(self, context):
                pass

        app = make_app(services=services(), sources=[PluginSource(
                manifest("invalid-plugin"), InvalidPermission)],
            enabled_plugins=["invalid-plugin"], trusted_plugins=["invalid-plugin"])
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["invalid-plugin"], "failed")
        self.assertEqual(manager.permissions, set())
        self.assertEqual(app.test_client().get("/invalid").status_code, 404)

    def test_blueprint_collision_fails_before_initialization(self):
        from core.plugins import PluginFatalError

        class Colliding:
            def __init__(self):
                self.initialized = False

            def register(self, context):
                for path in ("/one", "/two"):
                    bp = Blueprint("same", __name__)
                    bp.add_url_rule(path, path.strip("/"), lambda: "value")
                    context.add_blueprint(bp, permission="sample:view")

            def initialize(self, context):
                self.initialized = True

            def shutdown(self, context):
                pass

        plugin = Colliding()
        with self.assertRaises(PluginFatalError):
            make_app(services=services(), sources=[PluginSource(
                manifest("sample"), lambda: plugin)],
                enabled_plugins=["sample"], trusted_plugins=["sample"])
        self.assertFalse(plugin.initialized)

    def test_missing_enabled_plugin_fails_before_import(self):
        manager = PluginManager(__import__("flask").Flask("test"), services(), csrf_protector=SessionCSRF())
        self.assertEqual(manager.activate(["missing"])["missing"], "missing")

    def test_incompatible_api_rejected_during_discovery(self):
        calls = []
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["future"], csrf_protector=SessionCSRF())
        manager.discover([PluginSource(manifest("future", api_min="9.0.0", api_max="10.0.0"),
                                       lambda: calls.append("loaded"))])
        self.assertEqual(manager.activate(["future"])["future"], "incompatible")
        self.assertEqual(calls, [])

    def test_missing_dependency_fails_before_loader(self):
        calls = []
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["x"], csrf_protector=SessionCSRF())
        manager.discover([PluginSource(manifest("x", dependencies=("absent",)),
                                       lambda: calls.append(1))])
        self.assertEqual(manager.activate(["x"])["x"], "dependency_failed")
        self.assertEqual(calls, [])

    def test_independent_plugins_load_even_when_another_initialization_fails(self):
        class Broken(FakePlugin):
            def initialize(self, context):
                raise RuntimeError("synthetic")
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["bad", "good"], csrf_protector=SessionCSRF())
        manager.discover([
            PluginSource(manifest("bad"), lambda: Broken("/bad")),
            PluginSource(manifest("good"), lambda: FakePlugin("/good")),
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
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["bad"], csrf_protector=SessionCSRF())
        manager.discover([PluginSource(manifest("bad"), FailsAfterRegister)])
        manager.activate(["bad"])
        self.assertEqual(manager.menus, [])
        self.assertEqual(manager.permissions, set())

    def test_plugin_can_only_be_disabled_by_restart(self):
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["x"], csrf_protector=SessionCSRF())
        manager.discover([PluginSource(manifest("x"), FakePlugin)])
        manager.activate(["x"])
        with self.assertRaises(PluginError):
            manager.disable("x")


if __name__ == "__main__":
    unittest.main()
