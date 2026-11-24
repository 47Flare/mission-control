"""G54 synthetic revalidation across Core-only landing and Support resource routes."""
import os
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class _SyntheticClientFlow:
    """Finite Core auth flow bound to the injected local session lifecycle."""

    def __init__(self, identity_service, sessions, fixtures):
        self.identity_service = identity_service
        self.sessions = sessions
        self.fixtures = fixtures
        self.pending = None

    def start(self):
        # This test provider is configured with a client fixture. The unified
        # login intentionally has no browser-selected role parameter.
        self.pending = "client"
        return "/auth/google/callback?state=g54&code=synthetic"

    def callback(self, *, state, code):
        from core.contracts import Identity
        from core.oauth import OAuthFlowError

        if self.pending is None or state != "g54" or code != "synthetic":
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


class G54ClientContextRevocationTests(unittest.TestCase):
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
            secret_key="synthetic-g54-context-revocation-key-32",
            clients_db=self.f.app.config["CLIENTS_DB"],
            template_folder=str((Path(self.f.app.root_path) /
                                 self.f.app.template_folder).resolve()),
            # The default synthetic composition mounts the existing Support
            # blueprint; no client portal/legacy Dashboard is mounted.
            enable_synthetic_auth=True,
            synthetic_auth_fixtures={"client": "subject-a",
                                     "admin": "synthetic-admin"},
            core_only_auth=True,
            synthetic_oauth_flow_factory=lambda **services:
                _SyntheticClientFlow(**services),
        )
        self.app.config["TESTING"] = True
        self.assertEqual(
            self.app.extensions["47flare.dashboard.bootstrap"],
            "modular-lab-core-only",
        )
        routes = {(rule.rule, rule.endpoint) for rule in self.app.url_map.iter_rules()}
        self.assertIn(("/dashboard/client/", "core_dashboard_client_home"), routes)
        self.assertIn(("/dashboard/tickets", "support.ticket_list"), routes)
        self.browser_a = self.app.test_client()
        self.browser_b = self.app.test_client()

    def _grant_ticket_view(self, access_client_id):
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO user_client_ticket_permissions "
                "(user_id,client_id,can_view,can_manage,updated_at,updated_by) "
                "VALUES(?,?,1,0,?,'g54-fixture') "
                "ON CONFLICT(user_id,client_id) DO UPDATE SET can_view=1,"
                "can_manage=0,updated_at=excluded.updated_at,updated_by='g54-fixture'",
                (self.user_id, access_client_id, self.f.NOW),
            )

    def _grant_ticket_delegation(self, owner_client_id, delegate_client_id):
        self._grant_ticket_view(delegate_client_id)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO client_ticket_delegations "
                "(owner_client_id,delegate_client_id,can_view,can_manage,updated_at,updated_by) "
                "VALUES(?,?,1,0,?,'g54-fixture')",
                (owner_client_id, delegate_client_id, self.f.NOW),
            )

    def _create_ticket(self, owner_client_id, ticket_id, subject):
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO tickets "
                "(id,owner_client_id,subject,service,priority,status,created_by_admin,created_at,updated_at) "
                "VALUES(?,?,?,'hosting','normal','open',1,?,?)",
                (ticket_id, owner_client_id, subject, self.f.NOW, self.f.NOW),
            )

    def _login_and_select(self, browser, context_client_id, access_client_id):
        started = browser.get("/dashboard/login/google?as=client")
        self.assertEqual(started.status_code, 302)
        callback = browser.get(started.headers["Location"])
        self.assertEqual(callback.status_code, 303)
        self.assertEqual(callback.headers["Location"], "/dashboard/select-account")

        page = browser.get("/dashboard/select-account")
        self.assertEqual(page.status_code, 200)
        with browser.session_transaction() as state:
            csrf = state["csrf"]
        with browser.session_transaction() as state:
            before = dict(state)
        rejected = browser.post("/dashboard/select-account", data={
            "csrf": "invalid-g54-csrf",
            "context_client_id": context_client_id,
            "access_client_id": access_client_id,
        })
        self.assertEqual(rejected.status_code, 403)
        with browser.session_transaction() as state:
            self.assertEqual(dict(state), before)

        selected = browser.post("/dashboard/select-account", data={
            "csrf": csrf,
            "context_client_id": context_client_id,
            "access_client_id": access_client_id,
        })
        self.assertEqual(selected.status_code, 303)
        self.assertEqual(selected.headers["Location"], "/dashboard/client/")

    def _assert_authenticated_without_selected_scope(self, browser):
        with browser.session_transaction() as state:
            self.assertEqual(state.get("user_id"), self.user_id)
            self.assertTrue(state.get("identity_id"))
            self.assertNotIn("context_client_id", state)
            self.assertNotIn("access_client_id", state)
            self.assertNotIn("client_id", state)

    def _assert_reselection_after_revocation(self, browser, response,
                                             available_context_id,
                                             revoked_context_id):
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers.get("Location"),
                         "/dashboard/select-account")
        self._assert_authenticated_without_selected_scope(browser)

        page = browser.get(response.headers["Location"])
        self.assertEqual(page.status_code, 200)
        body = page.get_data(as_text=True)
        self.assertIn(available_context_id, body)
        self.assertNotIn(revoked_context_id, body)
        self._assert_authenticated_without_selected_scope(browser)

    def test_membership_revocation_is_rechecked_for_landing_and_ticket_resource(self):
        # One identity receives two independent direct contexts, and each
        # browser session selects a different account.
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO user_client_memberships "
                "(user_id,client_id,active,created_at,created_by) "
                "VALUES(?,?,1,?,'g54-fixture')",
                (self.user_id, self.f.CB, self.f.NOW),
            )
        self._grant_ticket_view(self.f.CA)
        self._grant_ticket_view(self.f.CB)
        self._create_ticket(self.f.CA, "a" * 32, "Synthetic account A ticket")
        self._create_ticket(self.f.CB, "b" * 32, "Synthetic account B ticket")

        self._login_and_select(self.browser_a, self.f.CA, self.f.CA)
        self._login_and_select(self.browser_b, self.f.CB, self.f.CB)

        ticket_a = self.browser_a.get("/dashboard/tickets")
        ticket_b = self.browser_b.get("/dashboard/tickets")
        self.assertEqual(ticket_a.status_code, 200)
        self.assertEqual(ticket_b.status_code, 200)
        self.assertIn("Synthetic account A ticket", ticket_a.get_data(as_text=True))
        self.assertNotIn("Synthetic account B ticket", ticket_a.get_data(as_text=True))
        self.assertIn("Synthetic account B ticket", ticket_b.get_data(as_text=True))
        self.assertNotIn("Synthetic account A ticket", ticket_b.get_data(as_text=True))

        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "UPDATE user_client_memberships SET active=0 "
                "WHERE user_id=? AND client_id=?",
                (self.user_id, self.f.CA),
            )

        landing_a = self.browser_a.get("/dashboard/client/")
        self._assert_reselection_after_revocation(
            self.browser_a, landing_a, self.f.CB, self.f.CA)
        denied_ticket = self.browser_a.get("/dashboard/tickets")
        self.assertEqual(denied_ticket.status_code, 403)

        # The other session's active membership/context remains independent.
        landing_b = self.browser_b.get("/dashboard/client/")
        ticket_b_after = self.browser_b.get("/dashboard/tickets")
        self.assertEqual(landing_b.status_code, 200)
        self.assertIn("Outro Exemplo", landing_b.get_data(as_text=True))
        self.assertEqual(ticket_b_after.status_code, 200)
        self.assertIn("Synthetic account B ticket", ticket_b_after.get_data(as_text=True))
        self.assertNotIn("Synthetic account A ticket", ticket_b_after.get_data(as_text=True))

    def test_delegation_revocation_is_rechecked_before_landing_and_ticket_response(self):
        self._grant_ticket_delegation(self.f.CB, self.f.CA)
        self._create_ticket(self.f.CB, "c" * 32, "Synthetic delegated account ticket")
        self._login_and_select(self.browser_a, self.f.CB, self.f.CA)

        landing = self.browser_a.get("/dashboard/client/")
        tickets = self.browser_a.get("/dashboard/tickets")
        self.assertEqual(landing.status_code, 200)
        self.assertIn("Outro Exemplo", landing.get_data(as_text=True))
        self.assertEqual(tickets.status_code, 200)
        self.assertIn("Synthetic delegated account ticket", tickets.get_data(as_text=True))

        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "DELETE FROM client_ticket_delegations "
                "WHERE owner_client_id=? AND delegate_client_id=?",
                (self.f.CB, self.f.CA),
            )

        landing_after = self.browser_a.get("/dashboard/client/")
        self._assert_reselection_after_revocation(
            self.browser_a, landing_after, self.f.CA, self.f.CB)
        denied_tickets = self.browser_a.get("/dashboard/tickets")
        self.assertEqual(denied_tickets.status_code, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
