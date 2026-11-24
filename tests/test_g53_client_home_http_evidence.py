"""G53 HTTP evidence for the Core-only synthetic client landing journey."""
import os
import unittest
from pathlib import Path
from time import time

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class _SyntheticClientFlow:
    """Finite OAuth substitute; no provider or network calls are made."""
    def __init__(self, identity_service, sessions, fixtures):
        self.identity_service = identity_service
        self.sessions = sessions
        self.fixtures = fixtures
        self.pending = False

    def start(self):
        self.pending = True
        return "/auth/google/callback?state=g53-state&code=synthetic-client"

    def callback(self, *, state, code):
        from core.contracts import Identity
        from core.oauth import OAuthFlowError
        if not self.pending or state != "g53-state" or code != "synthetic-client":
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


class G53ClientHomeHTTPTests(unittest.TestCase):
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
            secret_key="synthetic-g53-client-home-key-32-bytes",
            clients_db=self.f.app.config["CLIENTS_DB"],
            template_folder=str((Path(self.f.app.root_path) /
                                 self.f.app.template_folder).resolve()),
            enabled_plugins=set(), enable_synthetic_auth=True,
            synthetic_auth_fixtures={"client": "subject-a"},
            core_only_auth=True,
            synthetic_oauth_flow_factory=lambda **services:
                _SyntheticClientFlow(**services),
        )
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def _grant_second_context(self):
        # Synthetic one-hop delegation: subject-a belongs to CA and may view
        # CB through the local fixture's PHP permission/delegation records.
        self.f.set_client_permission(self.f.CA, "php", True, False, self.user_id)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO client_delegations "
                "(owner_client_id,delegate_client_id,module,can_view,can_manage,"
                "granted_at,granted_by,updated_at,updated_by) "
                "VALUES(?,?, 'php',1,0,?,?,?,?)",
                (self.f.CB, self.f.CA, self.f.NOW, "g53-fixture",
                 self.f.NOW, "g53-fixture"),
            )

    def _login(self):
        started = self.client.get("/dashboard/login/google?as=client")
        self.assertEqual(started.status_code, 302)
        callback = self.client.get(started.headers["Location"])
        self.assertEqual(callback.status_code, 303)
        return callback

    def _csrf(self):
        with self.client.session_transaction() as state:
            return state["csrf"]

    def test_client_selection_reaches_authorized_client_home_over_http(self):
        self._grant_second_context()
        callback = self._login()
        self.assertEqual(callback.headers["Location"], "/dashboard/select-account")

        selection = self.client.get("/dashboard/select-account")
        self.assertEqual(selection.status_code, 200)
        self.assertIn(self.f.CB, selection.get_data(as_text=True))

        rejected = self.client.post("/dashboard/select-account", data={
            "csrf": "invalid-g53-token",
            "context_client_id": self.f.CB,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(rejected.status_code, 403)

        selected = self.client.post("/dashboard/select-account", data={
            "csrf": self._csrf(),
            "context_client_id": self.f.CB,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(selected.status_code, 303)
        self.assertEqual(selected.headers["Location"], "/dashboard/client/")

        home = self.client.get(selected.headers["Location"])
        self.assertEqual(home.status_code, 200)
        html = home.get_data(as_text=True)
        self.assertIn("A tua conta 47Flare", html)
        self.assertIn("Outro Exemplo", html)
        self.assertIn("acesso delegado", html)
        self.assertIn('href="/dashboard/select-account"', html)
        self.assertNotIn("Cliente Exemplo</p>", html)

        with self.client.session_transaction() as state:
            self.assertEqual(state["context_client_id"], self.f.CB)
            self.assertEqual(state["access_client_id"], self.f.CA)

    def test_client_home_is_not_an_anonymous_or_admin_landing(self):
        anonymous = self.client.get("/dashboard/client/", follow_redirects=False)
        self.assertIn(anonymous.status_code, {302, 401, 403})
        self.assertNotEqual(anonymous.status_code, 200)

        # Set only the finite synthetic admin marker in this signed test
        # client. No OAuth provider or external service is involved.
        admin_client = self.app.test_client()
        with admin_client.session_transaction() as state:
            state.update({"admin_sub": "synthetic-admin",
                          "_lab_auth_expires_at": time() + 300,
                          "csrf": "g53-admin-csrf"})
        admin = admin_client.get("/dashboard/client/", follow_redirects=False)
        self.assertNotEqual(admin.status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
