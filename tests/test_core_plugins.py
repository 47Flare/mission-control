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
    def test_domain_hooks_require_live_plugin_and_independent_host_port_approval(self):
        class DomainHooks(FakePlugin):
            def migration_import_plan(self, digest):
                return {"digest": digest}

            def verify_import(self, version):
                return {"plugin_version": version}

            def domain_ownership_provider(self):
                return "provider"

        migration_app = make_app(services=services(), sources=[PluginSource(
            manifest("domain-watcher"), DomainHooks,
            port_keys=("core.domain_migration",))],
            enabled_plugins=["domain-watcher"], trusted_plugins=["domain-watcher"])
        migration_manager = migration_app.extensions["47flare.plugin_manager"]
        self.assertEqual(migration_manager.invoke_domain_plugin_hook(
            "domain-watcher", "migration_import_plan", "synthetic-digest"),
            {"digest": "synthetic-digest"})
        with self.assertRaises(PluginError):
            migration_manager.invoke_domain_plugin_hook(
                "domain-watcher", "domain_ownership_provider")
        with self.assertRaises(PluginError):
            migration_manager.invoke_domain_plugin_hook(
                "sample", "migration_import_plan", "synthetic-digest")
        self.assertEqual(migration_manager.invoke_domain_plugin_hook(
            "domain-watcher", "verify_import", "1.0.0"),
            {"plugin_version": "1.0.0"})
        with self.assertRaises(PluginError):
            migration_manager.invoke_domain_plugin_hook(
                "domain-watcher", "verify_import", "9.9.9")

        ownership_app = make_app(services=services(), sources=[PluginSource(
            manifest("domain-watcher"), DomainHooks,
            port_keys=("core.domain_ownership_provider",))],
            enabled_plugins=["domain-watcher"], trusted_plugins=["domain-watcher"])
        ownership_manager = ownership_app.extensions["47flare.plugin_manager"]
        self.assertEqual(ownership_manager.invoke_domain_plugin_hook(
            "domain-watcher", "domain_ownership_provider"), "provider")
        with self.assertRaises(PluginError):
            ownership_manager.invoke_domain_plugin_hook(
                "domain-watcher", "verify_import")

    def test_manifest_declared_periodic_callback_is_registered_for_worker_only(self):
        handler = lambda: None
        class Periodic(FakePlugin):
            def register(self, context):
                super().register(context)
                context.register_periodic_task("refresh", handler)
        source = PluginSource(manifest("sample", periodic_tasks=(
            {"id": "refresh", "interval_seconds": 60, "timeout_seconds": 20},)),
            Periodic)
        app = make_app(services=services(), sources=[source], trusted_plugins=["sample"],
                       enabled_plugins=["sample"])
        manager = app.extensions["47flare.plugin_manager"]
        self.assertIs(manager.periodic_tasks["sample:refresh"], handler)

    def test_undeclared_periodic_callback_is_rejected(self):
        class Periodic(FakePlugin):
            def register(self, context):
                super().register(context)
                context.register_periodic_task("refresh", lambda: None)
        source = PluginSource(manifest("sample"), Periodic)
        app = make_app(services=services(), sources=[source], trusted_plugins=["sample"],
                       enabled_plugins=["sample"])
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["sample"], "failed")
        self.assertNotIn("sample:refresh", manager.periodic_tasks)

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
        self.assertIn("sample:view", manager.permissions)
        self.assertEqual(manager.menus, [{"key": "sample.home",
                                          "label": {"pt": "sample", "en": "sample"},
                                          "endpoint": "sample.index",
                                          "permission": "sample:view"}])

    def test_superadmin_navigation_role_is_hidden_and_enforced_on_route(self):
        host = services()
        host.role = "superadmin"
        host.current_identity = lambda: Identity("synthetic-admin", None, host.role)

        class AdminPage:
            def register(self, context):
                bp = Blueprint("admin_page", __name__)
                bp.add_url_rule("/admin-page", "index", lambda: "admin-only")
                context.add_blueprint(bp, permission="core:authenticated")
                context.add_menu_item({"key": "admin.page", "label": {
                    "pt": "Admin", "en": "Admin"}, "endpoint": "admin_page.index",
                    "roles": ["superadmin"]})

            def initialize(self, _context): pass
            def shutdown(self, _context): pass

        declaration = {"key": "admin.page", "path": "/admin-page",
                       "label": {"pt": "Admin", "en": "Admin"},
                       "permission": None, "roles": ["superadmin"]}
        app = make_app(services=host, sources=[PluginSource(
            manifest("admin-page", navigation=(declaration,)), AdminPage)],
            trusted_plugins=["admin-page"], enabled_plugins=["admin-page"])
        client = app.test_client()
        self.assertEqual(client.get("/admin-page").status_code, 200)
        host.role = "client"
        self.assertEqual(client.get("/admin-page").status_code, 403)

    def test_plugin_route_uses_core_authorization(self):
        service = services()
        app = make_app(services=service, sources=[PluginSource(
            manifest("sample"), lambda: FakePlugin())], enabled_plugins=["sample"],
            trusted_plugins=["sample"])
        service.allowed = False
        self.assertEqual(app.test_client().get("/sample").status_code, 403)

    def test_plugin_receives_only_immutable_allowlisted_capabilities(self):
        from core.plugins import PluginSource

        host_ports = {"sample": {"nested": {"value": "owned"}},
                      "peer": {"secret_capability": object()}}
        service = services()
        service.plugin_ports = host_ports
        observed = {}

        class PortProbe(FakePlugin):
            def register(self, context):
                ports = context.services.plugin_ports
                observed["keys"] = tuple(ports)
                observed["sample"] = ports["sample"]["nested"]["value"]
                with unittest.TestCase().assertRaises(KeyError):
                    ports["peer"]
                with unittest.TestCase().assertRaises(TypeError):
                    ports["sample"]["nested"]["value"] = "replaced"
                with unittest.TestCase().assertRaises(TypeError):
                    ports["peer"] = {}
                super().register(context)

        app = make_app(services=service, sources=[PluginSource(
            manifest("sample"), PortProbe, port_keys=("sample",))],
            enabled_plugins=["sample"], trusted_plugins=["sample"])
        self.assertEqual(observed, {"keys": ("sample",), "sample": "owned"})
        self.assertEqual(host_ports["sample"]["nested"]["value"], "owned")
        self.assertIn("peer", service.plugin_ports)

    def test_invalid_capability_allowlist_fails_before_any_plugin_loader(self):
        from core.plugins import PluginFatalError, PluginSource

        calls = []
        app = __import__("flask").Flask("test")
        manager = PluginManager(app, services(), trusted_plugins=["first", "second"],
                                csrf_protector=SessionCSRF())
        manager.discover([
            PluginSource(manifest("first"), lambda: calls.append("first")),
            PluginSource(manifest("second"), lambda: calls.append("second"),
                         port_keys=["mutable-not-a-tuple"]),
        ])
        with self.assertRaises(PluginFatalError):
            manager.activate(["first", "second"])
        self.assertEqual(calls, [])

    def test_method_specific_authorization_and_core_csrf_guard(self):
        from core.plugins import PluginSource
        from flask import Blueprint

        class Granular:
            def register(self, context):
                bp = Blueprint("granular", __name__)
                bp.add_url_rule("/granular", "view", lambda: "view", methods=["GET"])
                bp.add_url_rule("/granular", "mutate", lambda: "changed", methods=["POST"])
                context.add_blueprint(bp, policies={
                    "view": {"GET": "sample:view"},
                    "mutate": {"POST": "sample:manage"},
                })

            def initialize(self, _context): pass
            def shutdown(self, _context): pass

        service = services()
        app = make_app(services=service, sources=[PluginSource(
            manifest("sample"), Granular)], enabled_plugins=["sample"],
            trusted_plugins=["sample"])
        client = app.test_client()
        self.assertEqual(client.get("/granular").status_code, 200)
        self.assertEqual(client.post("/granular").status_code, 400)
        with client.session_transaction() as session:
            session["_core_csrf_token"] = "g" * 48
        self.assertEqual(client.post("/granular", headers={"X-CSRF-Token": "g" * 48}).status_code, 200)
        service.allowed = False
        self.assertEqual(client.post("/granular", headers={"X-CSRF-Token": "g" * 48}).status_code, 403)

    def test_missing_method_policy_fails_before_initialize(self):
        from core.plugins import PluginFatalError, PluginSource
        from flask import Blueprint

        called = []
        class Incomplete:
            def register(self, context):
                bp = Blueprint("incomplete", __name__)
                bp.add_url_rule("/incomplete", "view", lambda: "view", methods=["GET"])
                bp.add_url_rule("/incomplete", "mutate", lambda: "changed", methods=["POST"])
                context.add_blueprint(bp, policies={"view": {"GET": "sample:view"}})
            def initialize(self, _context): called.append("initialize")
            def shutdown(self, _context): called.append("shutdown")

        with self.assertRaises(PluginFatalError):
            make_app(services=services(), sources=[PluginSource(
                manifest("sample"), Incomplete)], enabled_plugins=["sample"],
                trusted_plugins=["sample"])
        self.assertNotIn("initialize", called)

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
        from core.plugins import PluginFatalError

        class Broken(FakePlugin):
            def initialize(self, context):
                raise RuntimeError("synthetic")
        app = __import__("flask").Flask("test")
        manager = PluginManager(app, services(), trusted_plugins=["bad", "good"], csrf_protector=SessionCSRF())
        manager.discover([
            PluginSource(manifest("bad"), lambda: Broken("/bad")),
            PluginSource(manifest("good"), lambda: FakePlugin("/good")),
        ])
        with self.assertRaises(PluginFatalError):
            manager.activate(["bad", "good"])
        # Flask cannot roll back routes; the factory must raise and callers
        # must discard this app rather than serve a partial composition.
        self.assertIn("bad.index", app.view_functions)
        self.assertIn("good.index", app.view_functions)
        self.assertEqual(manager._instances, {})

    def test_failed_plugin_registration_is_discarded(self):
        from core.plugins import PluginFatalError

        class FailsAfterRegister(FakePlugin):
            def initialize(self, context):
                raise RuntimeError("synthetic")
        app = __import__("flask").Flask("test")
        manager = PluginManager(app, services(), trusted_plugins=["bad"], csrf_protector=SessionCSRF())
        manager.discover([PluginSource(manifest("bad"), FailsAfterRegister)])
        with self.assertRaises(PluginFatalError):
            manager.activate(["bad"])
        self.assertEqual(manager.menus, [])
        self.assertEqual(manager.permissions, set())
        self.assertIn("bad.index", app.view_functions)

    def test_plugin_can_only_be_disabled_by_restart(self):
        manager = PluginManager(__import__("flask").Flask("test"), services(), trusted_plugins=["x"], csrf_protector=SessionCSRF())
        manager.discover([PluginSource(manifest("x"), FakePlugin)])
        manager.activate(["x"])
        with self.assertRaises(PluginError):
            manager.disable("x")


if __name__ == "__main__":
    unittest.main()
