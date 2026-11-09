"""Run in a disposable venv after offline installation of the independent wheel."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.app import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity
from core.plugin_sources import core_plugin_sources
from sdk.independent_demo.host_config import independent_demo_spec


class _Host:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.permissions = []

    def current_identity(self):
        return Identity("synthetic-sdk-user", "synthetic-sdk-account", "client")

    def authorize(self, request):
        self.permissions.append(request.permission)
        return AuthorizationDecision(self.allowed)

    def emit(self, *_args, **_kwargs):
        return None


def make_app(*, enabled=False, allowed=True):
    host = _Host(allowed)
    services = CoreServices(identity=host, authorization=host, audit=host)
    sources = core_plugin_sources(additional_plugin_specs=(independent_demo_spec(),))
    source = next(item for item in sources if item.manifest.name == "independent-demo")
    return create_core_app(
        secret_key="synthetic-independent-sdk-key-at-least-32-bytes",
        services=services, sources=(source,),
        enabled_plugins={"independent-demo"} if enabled else (),
        trusted_plugins={"independent-demo"},
    ), host


class InstalledIndependentPluginTests(unittest.TestCase):
    def test_a_installed_but_disabled_has_no_route_or_import(self):
        import sys
        self.assertNotIn("flare_independent_plugin", sys.modules)
        app, _host = make_app()
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["independent-demo"], "disabled")
        self.assertNotIn("independent-demo", manager._instances)
        self.assertNotIn("flare_independent_plugin", sys.modules)
        self.assertEqual(app.test_client().get("/independent-demo").status_code, 404)
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)

    def test_enabled_plugin_has_catalog_authorization_and_csrf(self):
        app, host = make_app(enabled=True)
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["independent-demo"], "enabled")
        self.assertEqual(manager.menus[0]["permission"], "independent-demo:view")
        client = app.test_client()
        response = client.get("/independent-demo")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {
            "plugin": "independent-demo", "version": "1.0.0", "status": "ok"})
        self.assertIn("independent-demo:view", host.permissions)
        self.assertEqual(client.post("/independent-demo/action").status_code, 400)
        token = "synthetic-independent-csrf-token-012345"
        with client.session_transaction() as session:
            session["_core_csrf_token"] = token
        response = client.post("/independent-demo/action", headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {
            "plugin": "independent-demo", "result": "accepted"})

    def test_backend_authorization_denial_is_enforced(self):
        app, _host = make_app(enabled=True, allowed=False)
        self.assertEqual(app.test_client().get("/independent-demo").status_code, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
