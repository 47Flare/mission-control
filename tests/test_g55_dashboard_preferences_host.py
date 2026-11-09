"""Core shell consumes preferences through an injected host port only."""
import ast
from pathlib import Path
from types import SimpleNamespace
import unittest

from flask import Flask
from werkzeug.exceptions import Forbidden, ServiceUnavailable

from core.dashboard_shell import (_authorized_dashboard_tools,
                                  _dashboard_preferences)


class _Preferences:
    def __init__(self, snapshot=None, error=None):
        self.snapshot = snapshot or SimpleNamespace(
            enabled=True, pinned_paths=("/dashboard/allowed", "/dashboard/hidden"))
        self.error = error
        self.read_calls = []
        self.update_calls = []

    def read(self, identity, visible_tools):
        self.read_calls.append((identity, visible_tools))
        if self.error:
            raise self.error
        return self.snapshot

    def update(self, identity, path, action, visible_tools):
        self.update_calls.append((identity, path, action, visible_tools))
        if path not in {tool["path"] for tool in visible_tools}:
            raise PermissionError("tool_not_authorized")
        if action == "pin":
            self.snapshot = SimpleNamespace(enabled=True, pinned_paths=(path,))
        elif action == "unpin":
            self.snapshot = SimpleNamespace(enabled=True, pinned_paths=())


class G55DashboardPreferencesHostTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.identity = SimpleNamespace(role="superadmin", subject_id="synthetic")
        self.tools = ({"path": "/dashboard/allowed"},)

    def test_missing_optional_port_disables_pins(self):
        with self.app.app_context():
            self.assertEqual(_dashboard_preferences(self.identity, self.tools),
                             {"enabled": False, "pinned_paths": []})

    def test_host_composition_injects_the_supplied_port_before_route_installation(self):
        from core.dashboard import _install_dashboard_shell

        read_model = SimpleNamespace(read=lambda _identity: None)
        port = _Preferences()
        _install_dashboard_shell(
            self.app, dashboard_read_model=read_model,
            dashboard_preferences_port=port)
        self.assertIs(self.app.extensions["47flare.dashboard.read_model"], read_model)
        self.assertIs(self.app.extensions["47flare.dashboard.preferences"], port)

    def test_host_rejects_an_incomplete_preferences_port(self):
        from core.dashboard import _install_dashboard_shell

        read_model = SimpleNamespace(read=lambda _identity: None)
        with self.assertRaisesRegex(ValueError, "preferences port"):
            _install_dashboard_shell(
                self.app, dashboard_read_model=read_model,
                dashboard_preferences_port=SimpleNamespace(read=lambda *_: None))
        self.assertNotIn("47flare.dashboard.read_model", self.app.extensions)
        self.assertNotIn("47flare.dashboard.preferences", self.app.extensions)

    def test_reads_on_every_request_and_filters_paths_to_visible_catalogue(self):
        port = _Preferences()
        self.app.extensions["47flare.dashboard.preferences"] = port
        with self.app.app_context():
            first = _dashboard_preferences(self.identity, self.tools)
            second = _dashboard_preferences(self.identity, self.tools)
        self.assertEqual(len(port.read_calls), 2)
        self.assertEqual(first, {"enabled": True,
                                 "pinned_paths": ["/dashboard/allowed"]})
        self.assertEqual(second, first)

    def test_unavailable_or_malformed_port_fails_closed(self):
        self.app.extensions["47flare.dashboard.preferences"] = _Preferences(
            error=RuntimeError("synthetic unavailable"))
        with self.app.app_context(), self.assertRaises(ServiceUnavailable):
            _dashboard_preferences(self.identity, self.tools)

        self.app.extensions["47flare.dashboard.preferences"] = _Preferences(
            snapshot=SimpleNamespace(enabled="yes", pinned_paths=["/dashboard/allowed"]))
        with self.app.app_context(), self.assertRaises(ServiceUnavailable):
            _dashboard_preferences(self.identity, self.tools)

    def test_port_permission_failure_is_forbidden(self):
        self.app.extensions["47flare.dashboard.preferences"] = _Preferences(
            error=PermissionError("synthetic identity mismatch"))
        with self.app.app_context(), self.assertRaises(Forbidden):
            _dashboard_preferences(self.identity, self.tools)

    def test_route_policy_is_rechecked_before_paths_are_offered_to_the_port(self):
        self.app.add_url_rule("/dashboard/allowed", "allowed", lambda: "ok")
        self.app.add_url_rule("/dashboard/blocked", "blocked", lambda: "no")

        class Manager:
            _route_policies = {("blocked", "GET"): "blocked:view"}
            services = SimpleNamespace(authorization=SimpleNamespace(
                authorize=lambda request: SimpleNamespace(allowed=False)))

        tools = ({"path": "/dashboard/allowed"},
                 {"path": "/dashboard/blocked"})
        result = _authorized_dashboard_tools(
            self.app, Manager(), self.identity, tools)
        self.assertEqual(result, [tools[0]])

    def test_shell_has_no_direct_legacy_preferences_import(self):
        source = Path(__file__).resolve().parents[1] / "core" / "dashboard_shell.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        imports = {node.module for node in ast.walk(tree)
                   if isinstance(node, ast.ImportFrom) and node.module}
        imports.update(item.name for node in ast.walk(tree)
                       if isinstance(node, ast.Import) for item in node.names)
        self.assertNotIn("core.dashboard_preferences", imports)
        self.assertNotIn(".dashboard_preferences", imports)

    def test_real_core_shell_calls_injected_port_after_csrf_and_route_policy(self):
        from pathlib import Path
        from core.dashboard_lab import create_modular_dashboard_lab_app
        from core.contracts import DashboardReadData
        from test_g53_client_home_dashboard_lab import _SyntheticCoreOAuthFlow
        import test_panel as fixture

        fixture.prepare()
        tool = {
            "category": ["Sintético", "Synthetic"],
            "name": ["Ferramenta G55", "G55 tool"],
            "description": ["Teste local", "Local test"],
            "path": "/dashboard/g55-synthetic", "state": "operational",
            "icon": "◇",
        }
        class ReadModel:
            def read(_self, identity):
                return DashboardReadData(
                    tools=(tool,), client_links=(), client_context=None,
                    ticket_access=False, ticket_manage=False, unread=0,
                    context_count=0, admin=identity.role == "superadmin")

        app = create_modular_dashboard_lab_app(
            secret_key="synthetic-g55-host-integration-key-32",
            clients_db=fixture.app.config["CLIENTS_DB"],
            template_folder=str((Path(fixture.app.root_path) /
                                 fixture.app.template_folder).resolve()),
            enabled_plugins=set(), enable_synthetic_auth=True,
            synthetic_auth_fixtures={"client": "subject-a",
                                     "admin": "synthetic-admin"},
            core_only_auth=True,
            synthetic_oauth_flow_factory=lambda **services:
                _SyntheticCoreOAuthFlow(**services))
        app.config["TESTING"] = True
        app.add_url_rule(tool["path"], "g55_synthetic_tool",
                         lambda: "synthetic", methods=["GET"])
        app.extensions["47flare.dashboard.read_model"] = ReadModel()
        port = _Preferences(snapshot=SimpleNamespace(
            enabled=True, pinned_paths=(tool["path"],)))
        app.extensions["47flare.dashboard.preferences"] = port

        client = app.test_client()
        started = client.get("/dashboard/login/google")
        self.assertEqual(started.status_code, 302)
        self.assertEqual(client.get(started.headers["Location"]).status_code, 303)
        home = client.get("/dashboard/")
        self.assertEqual(home.status_code, 200)
        self.assertIn(b"/dashboard/g55-synthetic", home.data)
        self.assertEqual(len(port.read_calls), 1)

        missing_csrf = client.post("/dashboard/quick-actions", data={
            "tool": tool["path"], "action": "unpin"})
        self.assertEqual(missing_csrf.status_code, 400)
        self.assertEqual(port.update_calls, [])

        with client.session_transaction() as session:
            csrf = session["csrf"]
        updated = client.post("/dashboard/quick-actions", data={
            "csrf": csrf, "tool": tool["path"], "action": "unpin"})
        self.assertEqual(updated.status_code, 303)
        self.assertEqual(len(port.update_calls), 1)
        identity, path, action, visible_tools = port.update_calls[0]
        self.assertEqual(identity.role, "superadmin")
        self.assertEqual((path, action), (tool["path"], "unpin"))
        self.assertEqual(tuple(item["path"] for item in visible_tools),
                         (tool["path"],))


if __name__ == "__main__":
    unittest.main(verbosity=2)
