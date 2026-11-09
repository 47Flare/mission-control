import unittest
from types import SimpleNamespace
from unittest.mock import patch

from flask import Flask

from core.dashboard_shell import install_modular_dashboard_shell


class DashboardAnonymousLoginTests(unittest.TestCase):
    def make_app(self, identity=None, include_login=False):
        app = Flask(__name__, template_folder="../templates")
        app.config.update(TESTING=True, SECRET_KEY="synthetic-test-key")
        app.extensions["47flare.csrf"] = SimpleNamespace(token=lambda: "synthetic-csrf")
        app.extensions["47flare.plugin_manager"] = SimpleNamespace(
            services=SimpleNamespace(identity=SimpleNamespace(
                current_identity=lambda: identity)),
            _route_policies={}, menus=[])
        if include_login:
            app.add_url_rule("/dashboard/login", "synthetic_core_login",
                             lambda: "synthetic login")
        install_modular_dashboard_shell(app)
        return app

    def test_anonymous_redirects_only_when_core_login_route_is_mounted(self):
        mounted = self.make_app(include_login=True).test_client().get("/dashboard/")
        self.assertEqual(mounted.status_code, 302)
        self.assertEqual(mounted.headers["Location"], "/dashboard/login")

        absent = self.make_app().test_client().get("/dashboard/")
        self.assertEqual(absent.status_code, 401)
        self.assertEqual(absent.get_data(as_text=True),
                         "Authentication routes must be supplied by the host.")

    def test_authenticated_admin_and_client_keep_modular_shell(self):
        for role in ("superadmin", "client"):
            with self.subTest(role=role):
                identity = SimpleNamespace(role=role)
                app = self.make_app(identity=identity, include_login=True)
                data = {"admin": role == "superadmin", "tools": [],
                        "client_links": [], "client_context": None,
                        "ticket_access": False, "ticket_manage": False,
                        "unread": 0, "context_count": 0}
                with patch("core.dashboard_shell._dashboard_data", return_value=data), \
                     patch("core.dashboard_shell._tool_route_authorized", return_value=True), \
                     patch("core.dashboard_shell.render_template", return_value="modular shell"):
                    response = app.test_client().get("/dashboard/")
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_data(as_text=True), "modular shell")


if __name__ == "__main__":
    unittest.main()
