"""G53 proof for the opt-in Core-only client home in the synthetic lab."""
import os
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class _SyntheticCoreOAuthFlow:
    def __init__(self, identity_service, sessions, fixtures):
        self.identity_service = identity_service
        self.sessions = sessions
        self.fixtures = {**fixtures, "superadmin": fixtures["admin"]}
        self.pending = None

    def start(self):
        from flask import session
        self.pending = session.get("login_mode")
        return "/auth/google/callback?state=g53&code=valid"

    def callback(self, *, state, code):
        from core.contracts import Identity
        if self.pending is None or state != "g53" or code != "valid":
            from core.oauth import OAuthFlowError
            raise OAuthFlowError("invalid_state")
        role = "client" if self.pending == "client" else "superadmin"
        self.pending = None
        identity = Identity(self.fixtures[role], None, role)
        self.sessions.establish(identity)
        return identity

    def logout(self):
        self.sessions.invalidate()

    def renew(self):
        return self.sessions.renew()

    def expire(self):
        self.sessions.invalidate()


class G53ClientHomeDashboardLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture
        cls.fixture = fixture

    def setUp(self):
        from core.dashboard import create_modular_dashboard_app
        from core.dashboard_lab import create_modular_dashboard_lab_app
        self.f = self.fixture
        self.f.prepare()
        self.db = self.f.app.config["CLIENTS_DB"]
        self.template_folder = str((Path(self.f.app.root_path) /
                                    self.f.app.template_folder).resolve())
        self.client_user = self.f.user_for_client(self.f.CA)
        self.app = create_modular_dashboard_lab_app(
            secret_key="synthetic-g53-client-home-key-32-bytes",
            clients_db=self.db, template_folder=self.template_folder,
            enabled_plugins=set(), enable_synthetic_auth=True,
            synthetic_auth_fixtures={"client": "subject-a", "admin": "synthetic-admin"},
            core_only_auth=True,
            synthetic_oauth_flow_factory=lambda **services:
                _SyntheticCoreOAuthFlow(**services))
        self.app.config["TESTING"] = True
        self.http = self.app.test_client()
        self.dashboard_root = create_modular_dashboard_app(
            secret_key="synthetic-g53-client-home-key-32-bytes",
            services=self.app.extensions["47flare.plugin_manager"].services,
            enabled_plugins=set(), include_legacy_support=True)
        routes = {(rule.rule, rule.endpoint) for rule in self.app.url_map.iter_rules()}
        self.assertIn(("/dashboard/client/", "core_dashboard_client_home"), routes)

    def _login(self, mode):
        path = "/dashboard/login/google?as=client" if mode == "client" else "/dashboard/login/google"
        start = self.http.get(path)
        self.assertEqual(start.status_code, 302)
        callback = self.http.get(start.headers["Location"])
        self.assertEqual(callback.status_code, 303)

    def test_explicit_shell_opt_in_preserves_factory_default(self):
        from core.dashboard import create_modular_dashboard_app
        self.assertNotIn("/dashboard/", {r.rule for r in self.dashboard_root.url_map.iter_rules()})
        no_shell = create_modular_dashboard_app(
            secret_key="synthetic-g53-client-home-key-32-bytes",
            services=self.app.extensions["47flare.plugin_manager"].services,
            enabled_plugins=set(), include_legacy_support=True)
        self.assertNotIn("/dashboard/", {r.rule for r in no_shell.url_map.iter_rules()})
        services = self.app.extensions["47flare.plugin_manager"].services
        with self.assertRaisesRegex(ValueError, "restricted to the laboratory"):
            create_modular_dashboard_app(
                secret_key="synthetic-g53-client-home-key-32-bytes",
                services=services, include_core_dashboard_shell=True,
                account_selection=object(), oauth_flow=object(),
                host_config={"FLAREBO_LAB": "0"})
        with self.assertRaisesRegex(ValueError, "Core-only composition"):
            create_modular_dashboard_app(
                secret_key="synthetic-g53-client-home-key-32-bytes",
                services=services, include_core_dashboard_shell=True,
                include_legacy_dashboard=True, account_selection=object(),
                oauth_flow=object(), host_config={"FLAREBO_LAB": "1"})
        with self.assertRaisesRegex(ValueError, "authentication and account-selection"):
            create_modular_dashboard_app(
                secret_key="synthetic-g53-client-home-key-32-bytes",
                services=services, include_core_dashboard_shell=True,
                host_config={"FLAREBO_LAB": "1"})

    def test_client_landing_anonymous_admin_and_content(self):
        anonymous = self.http.get("/dashboard/client/")
        self.assertEqual(anonymous.status_code, 302)
        self.assertEqual(anonymous.headers["Location"], "/dashboard/login?as=client")

        self._login("admin")
        admin = self.http.get("/dashboard/client/")
        self.assertEqual(admin.status_code, 302)
        self.assertEqual(admin.headers["Location"], "/dashboard/")
        self.http.post("/dashboard/logout", data={"csrf": self._csrf()})

        self._login("client")
        page = self.http.get("/dashboard/client/")
        self.assertEqual(page.status_code, 200)
        body = page.get_data(as_text=True)
        self.assertIn("A tua conta 47Flare", body)
        self.assertIn("Cliente Exemplo", body)
        self.assertIn("Recursos disponíveis", body)

    def test_client_local_auth_shows_the_existing_csrf_logout_form(self):
        self._login("client")
        # Model the published DEV auth provider: the session is authenticated
        # by Core local_auth, not by the synthetic OAuth runner.
        self.app.extensions.pop("47flare.lab.oauth_flow", None)
        self.app.extensions["47flare.identity.local_auth"] = object()

        response = self.http.get("/dashboard/client/")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn('action="/dashboard/logout"', body)
        self.assertIn('name="csrf"', body)
        self.assertIn("Terminar sessão", body)

        logout = self.http.post(
            "/dashboard/logout", data={"csrf": self._csrf()})
        self.assertEqual(logout.status_code, 303)
        self.assertEqual(self.http.get("/dashboard/client/").status_code, 302)

    def _csrf(self):
        with self.http.session_transaction() as session:
            return session["csrf"]


if __name__ == "__main__":
    unittest.main(verbosity=2)
