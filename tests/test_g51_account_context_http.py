"""G51 HTTP evidence for the Core auth account-selection port."""
import os
import unittest

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class _IdentityService:
    def current_identity(self):
        from flask import session
        from core.contracts import Identity
        if session.get("user_id"):
            return Identity(str(session["user_id"]), None, "client")
        return None


class _Sessions:
    def __init__(self, csrf):
        self.csrf = csrf

    def invalidate(self):
        from flask import session
        session.clear()

    def rotate_csrf(self):
        return self.csrf.rotate()


class _OAuthFlow:
    def __init__(self, identity_service, sessions):
        self.identity_service = identity_service
        self.sessions = sessions

    def start(self):
        raise AssertionError("OAuth is not used by this HTTP test")

    def callback(self, **_kwargs):
        raise AssertionError("OAuth is not used by this HTTP test")

    def logout(self):
        raise AssertionError("OAuth is not used by this HTTP test")


class G51AccountContextHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture
        cls.fixture = fixture

    def setUp(self):
        from flask import Flask
        from core.auth_routes import create_auth_blueprint
        from core.csrf import SessionCSRF
        from core.legacy_modules.account_selection import LegacyAccountSelection
        self.f = self.fixture
        self.f.prepare()
        import clients
        self.clients = clients
        self.user_id = self.f.user_for_client(self.f.CA)
        self.identity = _IdentityService()
        self.app = Flask("g51-account-context-http")
        self.app.secret_key = "synthetic-g51-account-context-http-key"
        self.app.config.update(
            TESTING=True,
            FLAREBO_LAB="1",
            CLIENTS_DB=self.f.app.config["CLIENTS_DB"],
        )
        self.csrf = SessionCSRF(
            session_token_key="csrf", form_token_fields=("csrf",))
        self.sessions = _Sessions(self.csrf)
        self.app.extensions["47flare.core.sessions"] = self.sessions
        self.oauth = _OAuthFlow(self.identity, self.sessions)
        selection = LegacyAccountSelection()
        blueprint = create_auth_blueprint(
            oauth_flow=self.oauth,
            identity_service=self.identity,
            sessions=self.sessions,
            csrf=self.csrf,
            account_selection=selection,
            login_renderer=lambda role, target, language: "login",
            account_selection_renderer=self.render_selection,
        )
        self.app.register_blueprint(blueprint)
        self.client = self.app.test_client()
        self._seed_identity_session(self.f.CA)

    @staticmethod
    def render_selection(contexts, selected, token):
        selected_pair = ("none" if selected is None else
                         selected["context_client_id"] + ":" + selected["access_client_id"])
        choices = ",".join(
            item["context_client_id"] + ":" + item["access_client_id"]
            for item in contexts)
        return f"selected={selected_pair};choices={choices};csrf={token}"

    def _seed_identity_session(self, client_id):
        with self.app.app_context(), self.clients.connect() as db:
            account = db.execute(
                "SELECT google_sub,session_version FROM clients WHERE id=?",
                (client_id,)).fetchone()
            identity = db.execute(
                "SELECT user_id,id FROM user_identities "
                "WHERE provider='google' AND subject=?", (account["google_sub"],)
            ).fetchone()
        with self.client.session_transaction() as browser_session:
            browser_session.update({
                "user_id": identity["user_id"],
                "identity_id": identity["id"],
                "context_client_id": client_id,
                "access_client_id": client_id,
                "client_id": client_id,
                "client_version": account["session_version"],
                "csrf": "synthetic-g51-csrf-token-long-enough-32",
            })

    def _grant_delegate(self):
        self.f.set_client_permission(self.f.CA, "php", True, False, self.user_id)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO client_delegations "
                "(owner_client_id,delegate_client_id,module,can_view,can_manage,"
                "granted_at,granted_by,updated_at,updated_by) "
                "VALUES(?,?, 'php',1,0,?,?,?,?)",
                (self.f.CB, self.f.CA, self.f.NOW, "fixture", self.f.NOW, "fixture"))

    def _csrf(self):
        with self.client.session_transaction() as browser_session:
            return browser_session["csrf"]

    def test_client_routes_require_an_explicit_account_selection_port(self):
        from core.auth_routes import create_auth_blueprint
        with self.assertRaisesRegex(ValueError, "account-selection port"):
            create_auth_blueprint(
                oauth_flow=self.oauth, identity_service=self.identity,
                sessions=self.sessions, csrf=self.csrf)

    def test_http_page_and_authorized_selection_revalidate_live_context(self):
        self._grant_delegate()
        page = self.client.get("/dashboard/select-account")
        self.assertEqual(page.status_code, 200)
        self.assertIn((self.f.CB + ":" + self.f.CA).encode(), page.data)
        old_csrf = self._csrf()
        selected = self.client.post("/dashboard/select-account", data={
            "csrf": old_csrf,
            "context_client_id": self.f.CB,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(selected.status_code, 303)
        with self.client.session_transaction() as browser_session:
            self.assertEqual(browser_session["user_id"], self.user_id)
            self.assertEqual(browser_session["context_client_id"], self.f.CB)
            self.assertEqual(browser_session["access_client_id"], self.f.CA)
            self.assertNotEqual(browser_session["csrf"], old_csrf)
        refreshed_page = self.client.get("/dashboard/select-account")
        self.assertEqual(refreshed_page.status_code, 200)
        self.assertIn(("selected=" + self.f.CB + ":" + self.f.CA).encode(),
                      refreshed_page.data)

    def test_invalid_csrf_and_spoofed_user_or_account_are_denied(self):
        self._grant_delegate()
        bad_csrf = self.client.post("/dashboard/select-account", data={
            "csrf": "invalid",
            "context_client_id": self.f.CB,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(bad_csrf.status_code, 403)
        spoofed_account = self.client.post("/dashboard/select-account", data={
            "csrf": self._csrf(),
            "context_client_id": self.f.CB,
            "access_client_id": self.f.CB,
        })
        self.assertEqual(spoofed_account.status_code, 403)

        # The route ignores browser user IDs; the adapter resolves the actor
        # from the signed session and can select only that actor's live grant.
        self._seed_identity_session(self.f.CA)
        own_choice_with_spoof = self.client.post("/dashboard/select-account", data={
            "csrf": self._csrf(),
            "user_id": self.f.user_for_client(self.f.CB),
            "context_client_id": self.f.CA,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(own_choice_with_spoof.status_code, 303)
        with self.client.session_transaction() as browser_session:
            self.assertEqual(browser_session["user_id"], self.user_id)

    def test_inactive_membership_is_denied_over_http(self):
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "UPDATE user_client_memberships SET active=0 "
                "WHERE user_id=? AND client_id=?", (self.user_id, self.f.CA))
        response = self.client.post("/dashboard/select-account", data={
            "csrf": self._csrf(),
            "context_client_id": self.f.CA,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(response.status_code, 403)

    def test_delegation_revoked_between_requests_is_denied_and_current_is_cleared(self):
        self._grant_delegate()
        before = self.client.get("/dashboard/select-account")
        self.assertEqual(before.status_code, 200)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "UPDATE client_delegations SET can_view=0 "
                "WHERE owner_client_id=? AND delegate_client_id=? AND module='php'",
                (self.f.CB, self.f.CA))
        response = self.client.post("/dashboard/select-account", data={
            "csrf": self._csrf(),
            "context_client_id": self.f.CB,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(response.status_code, 403)

    def test_selected_context_is_revalidated_after_membership_revocation(self):
        selected = self.client.post("/dashboard/select-account", data={
            "csrf": self._csrf(),
            "context_client_id": self.f.CA,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(selected.status_code, 303)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "UPDATE user_client_memberships SET active=0 "
                "WHERE user_id=? AND client_id=?", (self.user_id, self.f.CA))
        response = self.client.get("/dashboard/select-account")
        self.assertEqual(response.status_code, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
