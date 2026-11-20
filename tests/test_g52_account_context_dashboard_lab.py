"""G52 HTTP proof for Core-only synthetic Dashboard account selection."""
import os
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class _SyntheticCoreOAuthFlow:
    """Finite test flow bound to the Core route factory's session service."""
    def __init__(self, identity_service, sessions, fixtures):
        self.identity_service = identity_service
        self.sessions = sessions
        self.fixtures = fixtures
        self.pending = False

    def start(self):
        self.pending = True
        return "/auth/google/callback?state=synthetic-state&code=client-fixture"

    def callback(self, *, state, code):
        from core.contracts import Identity
        if not self.pending or state != "synthetic-state" or code != "client-fixture":
            from core.oauth import OAuthFlowError
            raise OAuthFlowError("invalid_state")
        self.pending = False
        identity = Identity(self.fixtures["client"], None, "client")
        self.sessions.establish(identity)
        return identity

    def logout(self):
        self.sessions.invalidate()

    def renew(self):
        return self.sessions.renew()

    def expire(self):
        self.sessions.invalidate()


class G52DashboardLabAccountContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture
        cls.fixture = fixture

    def setUp(self):
        from core.dashboard_lab import create_modular_dashboard_lab_app
        self.f = self.fixture
        self.f.prepare()
        import clients
        self.clients = clients
        self.user_id = self.f.user_for_client(self.f.CA)
        self.app = create_modular_dashboard_lab_app(
            secret_key="synthetic-g52-dashboard-account-key-32-bytes",
            clients_db=self.f.app.config["CLIENTS_DB"],
            template_folder=str((Path(self.f.app.root_path) /
                                 self.f.app.template_folder).resolve()),
            enabled_plugins=set(), enable_synthetic_auth=True,
            synthetic_auth_fixtures={"client": "subject-a"},
            core_only_auth=True,
            synthetic_oauth_flow_factory=lambda **services:
                _SyntheticCoreOAuthFlow(**services),
        )
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        endpoints = {rule.endpoint for rule in self.app.url_map.iter_rules()}
        self.assertIn("core_auth.select_account_page", endpoints)
        self.assertIn("core_auth.select_account", endpoints)

    def _grant_delegate(self):
        self.f.set_client_permission(self.f.CA, "php", True, False, self.user_id)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO client_delegations "
                "(owner_client_id,delegate_client_id,module,can_view,can_manage,"
                "granted_at,granted_by,updated_at,updated_by) "
                "VALUES(?,?, 'php',1,0,?,?,?,?)",
                (self.f.CB, self.f.CA, self.f.NOW, "fixture", self.f.NOW, "fixture"))

    def _login(self):
        response = self.client.get("/dashboard/login/google?as=client")
        self.assertEqual(response.status_code, 302)
        callback = self.client.get(response.headers["Location"])
        self.assertEqual(callback.status_code, 303)

    def _csrf(self):
        with self.client.session_transaction() as session:
            return session["csrf"]

    def test_closed_by_default_and_requires_synthetic_auth_opt_in(self):
        from core.dashboard_lab import create_modular_dashboard_lab_app
        with self.assertRaisesRegex(ValueError, "synthetic auth"):
            create_modular_dashboard_lab_app(
                secret_key="synthetic-g52-dashboard-account-key-32-bytes",
                clients_db=self.f.app.config["CLIENTS_DB"],
                template_folder=str((Path(self.f.app.root_path) /
                                     self.f.app.template_folder).resolve()),
                core_only_auth=True,
            )
        with self.assertRaisesRegex(ValueError, "synthetic OAuth flow factory"):
            create_modular_dashboard_lab_app(
                secret_key="synthetic-g52-dashboard-account-key-32-bytes",
                clients_db=self.f.app.config["CLIENTS_DB"],
                template_folder=str((Path(self.f.app.root_path) /
                                     self.f.app.template_folder).resolve()),
                enable_synthetic_auth=True, core_only_auth=True,
            )
        legacy = create_modular_dashboard_lab_app(
            secret_key="synthetic-g52-dashboard-account-key-32-bytes",
            clients_db=self.f.app.config["CLIENTS_DB"],
            template_folder=str((Path(self.f.app.root_path) /
                                 self.f.app.template_folder).resolve()),
        )
        self.assertEqual(legacy.extensions["47flare.dashboard.bootstrap"], "modular-lab")
        self.assertNotIn("/dashboard/select-account",
                         {rule.rule for rule in legacy.url_map.iter_rules()
                          if rule.endpoint.startswith("core_lab_")})

    def test_synthetic_login_selection_csrf_and_live_membership_revocation(self):
        self._grant_delegate()
        self._login()
        page = self.client.get("/dashboard/select-account")
        self.assertEqual(page.status_code, 200)
        self.assertIn(self.f.CB, page.get_data(as_text=True))
        before = self._csrf()
        denied = self.client.post("/dashboard/select-account", data={
            "csrf": "invalid", "context_client_id": self.f.CB,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(denied.status_code, 403)
        changed = self.client.post("/dashboard/select-account", data={
            "csrf": before, "context_client_id": self.f.CB,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(changed.status_code, 303)
        with self.client.session_transaction() as session:
            self.assertEqual(session["user_id"], self.user_id)
            self.assertEqual(session["context_client_id"], self.f.CB)
            self.assertEqual(session["access_client_id"], self.f.CA)
            self.assertNotEqual(session["csrf"], before)

        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute("UPDATE user_client_memberships SET active=0 WHERE user_id=? AND client_id=?",
                       (self.user_id, self.f.CA))
        revoked = self.client.get("/dashboard/select-account")
        self.assertEqual(revoked.status_code, 403)
        with self.client.session_transaction() as session:
            self.assertNotIn("context_client_id", session)
            self.assertNotIn("access_client_id", session)


if __name__ == "__main__":
    unittest.main(verbosity=2)
