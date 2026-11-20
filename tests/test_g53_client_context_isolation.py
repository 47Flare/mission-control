"""G53 synthetic isolation checks for the Core-only client landing route."""
import os
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class _SyntheticClientFlow:
    """Finite local flow; no OAuth provider or network is used."""

    def __init__(self, identity_service, sessions, fixtures):
        self.identity_service = identity_service
        self.sessions = sessions
        self.fixtures = fixtures
        self.pending = False

    def start(self):
        self.pending = True
        return "/auth/google/callback?state=g53-client&code=synthetic"

    def callback(self, *, state, code):
        from core.contracts import Identity
        from core.oauth import OAuthFlowError

        if not self.pending or state != "g53-client" or code != "synthetic":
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


class G53ClientContextIsolationTests(unittest.TestCase):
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
        # Give the same synthetic identity two direct accounts. The other
        # fixture identity remains separate, so the assertions can detect
        # cross-account rendering without using customer data.
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO user_client_memberships "
                "(user_id,client_id,active,created_at,created_by) "
                "VALUES(?,?,1,?,'g53-fixture')",
                (self.user_id, self.f.CB, self.f.NOW),
            )
        self.app = create_modular_dashboard_lab_app(
            secret_key="synthetic-g53-client-context-key-32-bytes",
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
        self.assertEqual(
            self.app.extensions["47flare.dashboard.bootstrap"],
            "modular-lab-core-only",
        )
        self.clients_a = self.app.test_client()
        self.clients_b = self.app.test_client()

    def _login_and_select(self, browser, account_id):
        start = browser.get("/dashboard/login/google?as=client")
        self.assertEqual(start.status_code, 302)
        callback = browser.get(start.headers["Location"])
        self.assertEqual(callback.status_code, 303)
        self.assertEqual(callback.headers["Location"], "/dashboard/select-account")
        page = browser.get("/dashboard/select-account")
        self.assertEqual(page.status_code, 200)
        with browser.session_transaction() as state:
            token = state["csrf"]
        selected = browser.post("/dashboard/select-account", data={
            "csrf": token,
            "context_client_id": account_id,
            "access_client_id": account_id,
        })
        self.assertEqual(selected.status_code, 303)
        self.assertEqual(selected.headers["Location"], "/dashboard/client/")

    def _revoke_membership(self, account_id):
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "UPDATE user_client_memberships SET active=0 "
                "WHERE user_id=? AND client_id=?",
                (self.user_id, account_id),
            )

    def test_two_sessions_keep_independent_selected_account_contexts(self):
        self._login_and_select(self.clients_a, self.f.CA)
        self._login_and_select(self.clients_b, self.f.CB)

        for browser, expected, hidden in (
                (self.clients_a, "Cliente Exemplo", "Outro Exemplo"),
                (self.clients_b, "Outro Exemplo", "Cliente Exemplo")):
            with browser.session_transaction() as state:
                self.assertEqual(state["user_id"], self.user_id)
                self.assertEqual(state["context_client_id"],
                                 self.f.CA if expected == "Cliente Exemplo" else self.f.CB)
                self.assertEqual(state["access_client_id"], state["context_client_id"])
            response = browser.get("/dashboard/client/")
            self.assertEqual(response.status_code, 200)
            body = response.get_data(as_text=True)
            self.assertIn(expected, body)
            self.assertNotIn(hidden, body)

    def test_membership_revoked_after_selection_is_denied_before_landing(self):
        self._login_and_select(self.clients_a, self.f.CA)
        self._revoke_membership(self.f.CA)

        response = self.clients_a.get("/dashboard/client/")
        self.assertIn(response.status_code, (200, 302, 403))
        self.assertNotIn("Cliente Exemplo", response.get_data(as_text=True))
        with self.clients_a.session_transaction() as state:
            self.assertNotIn("context_client_id", state)
            self.assertNotIn("access_client_id", state)
            self.assertNotIn("client_id", state)

    def test_revoked_delegation_cannot_render_previous_owner_context(self):
        # The user is directly a member of CA and is delegated access to CB.
        self.f.set_client_permission(self.f.CA, "php", True, False,
                                     self.user_id)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO client_delegations "
                "(owner_client_id,delegate_client_id,module,can_view,can_manage,"
                "granted_at,granted_by,updated_at,updated_by) "
                "VALUES(?,?, 'php',1,0,?,?,?,?)",
                (self.f.CB, self.f.CA, self.f.NOW, "fixture", self.f.NOW,
                 "fixture"),
            )
        self._login_and_select(self.clients_a, self.f.CB)
        # Select the delegated tuple (owner CB, access identity CA) explicitly.
        with self.clients_a.session_transaction() as state:
            token = state["csrf"]
        selected = self.clients_a.post("/dashboard/select-account", data={
            "csrf": token,
            "context_client_id": self.f.CB,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(selected.status_code, 303)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "DELETE FROM client_delegations WHERE owner_client_id=? "
                "AND delegate_client_id=? AND module='php'",
                (self.f.CB, self.f.CA),
            )

        response = self.clients_a.get("/dashboard/client/")
        self.assertIn(response.status_code, (200, 302, 403))
        self.assertNotIn("Outro Exemplo", response.get_data(as_text=True))
        with self.clients_a.session_transaction() as state:
            self.assertNotIn("context_client_id", state)
            self.assertNotIn("access_client_id", state)
            self.assertNotIn("client_id", state)


if __name__ == "__main__":
    unittest.main(verbosity=2)
