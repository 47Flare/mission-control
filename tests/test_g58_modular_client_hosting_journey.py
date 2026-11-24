"""G58 end-to-end client journey through the modular Dashboard composition."""
import os
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class _FiniteClientOAuthFlow:
    """Finite HTTP fake bound to the exact Core identity/session services."""

    def __init__(self, identity_service, sessions, subject):
        self.identity_service = identity_service
        self.sessions = sessions
        self.subject = subject
        self.pending = None

    def start(self):
        from flask import session

        self.pending = session.get("login_mode")
        if self.pending != "client":
            raise RuntimeError("unexpected synthetic login mode")
        return "/auth/google/callback?state=g58-state&code=g58-client"

    def callback(self, *, state, code):
        from core.contracts import Identity
        from core.oauth import OAuthFlowError

        if self.pending != "client" or state != "g58-state" or code != "g58-client":
            raise OAuthFlowError("invalid_state")
        self.pending = None
        identity = Identity(self.subject, None, "client")
        self.sessions.establish(identity)
        return identity

    def logout(self):
        self.sessions.invalidate()

    def renew(self):
        return self.sessions.renew()

    def expire(self):
        self.sessions.invalidate()


class G58ModularClientHostingJourneyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture
        cls.fixture = fixture

    def setUp(self):
        from core.contracts import CoreServices
        from core.csrf import SessionCSRF
        from core.dashboard import create_modular_dashboard_app
        from core.lab_auth import LabIdentityService, LabSessionLifecycle
        from core.legacy_adapters import (LegacyAudit, LegacyAuthorization,
                                          legacy_client_context,
                                          legacy_hosting_context)
        from core.legacy_modules.account_selection import LegacyAccountSelection

        self.f = self.fixture
        self.f.prepare()
        import clients
        self.clients = clients
        self.user_id = self.f.user_for_client(self.f.CA)

        # Give one synthetic user two selectable direct contexts. Only CA has
        # hosting:view; each account owns a separate synthetic hosting record.
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO user_client_memberships "
                "(user_id,client_id,active,created_at,created_by) "
                "VALUES(?,?,1,?,'g58-fixture')",
                (self.user_id, self.f.CB, self.f.NOW),
            )
        self.f.set_client_permission(
            self.f.CA, "hosting", True, False, user_id=self.user_id)

        self.hosting_id_a = "1" * 32
        self.hosting_id_b = "2" * 32
        inventory = {
            "collected_at": self.f.NOW,
            "items": [
                {"id": self.hosting_id_a, "domain": "a.synthetic.example",
                 "aliases": [], "site_type": "configured", "root": "/private/a",
                 "owner": "synthetic-owner-a", "database": "synthetic-db-a",
                 "php_version": "8.2", "size_bytes": 2048,
                 "nginx_active": True, "php_active": True,
                 "php_configured": True},
                {"id": self.hosting_id_b, "domain": "b.synthetic.example",
                 "aliases": [], "site_type": "demo", "root": "/private/b",
                 "owner": "synthetic-owner-b", "database": "synthetic-db-b",
                 "php_version": "8.2", "size_bytes": 4096,
                 "nginx_active": True, "php_active": True,
                 "php_configured": True},
            ],
        }
        self.inventory_calls = []

        def synthetic_inventory():
            self.inventory_calls.append("called")
            return inventory

        identity_service = LabIdentityService()
        sessions = LabSessionLifecycle()
        oauth_flow = _FiniteClientOAuthFlow(
            identity_service, sessions, "subject-a")
        services = CoreServices(
            identity=identity_service,
            authorization=LegacyAuthorization(),
            audit=LegacyAudit(),
            sessions=sessions,
            client_context=legacy_client_context,
            hosting_context=legacy_hosting_context,
        )
        db_path = self.f.app.config["CLIENTS_DB"]
        self.app = create_modular_dashboard_app(
            secret_key="synthetic-g58-modular-client-hosting-key-32",
            services=services,
            enabled_plugins=(),
            template_folder=str((Path(self.f.app.root_path) /
                                 self.f.app.template_folder).resolve()),
            include_legacy_dashboard=True,
            include_core_client_auth_routes=True,
            oauth_flow=oauth_flow,
            account_selection=LegacyAccountSelection(),
            initialize_legacy_modules=False,
            legacy_modules={"legacy-hosting"},
            host_config={
                "FLAREBO_LAB": "1",
                "CLIENTS_DB": db_path,
                "HOSTING_INVENTORY": synthetic_inventory,
            },
            csrf_protector=SessionCSRF(
                session_token_key="csrf",
                form_token_fields=("csrf", "csrf_token")),
        )
        self.app.config["TESTING"] = True
        self.browser = self.app.test_client()

    def test_login_selection_dashboard_hosting_and_membership_revocation(self):
        # All required routes come from one composed Flask application, with
        # Core owning auth/selection/home and the existing hosting handlers.
        routes = list(self.app.url_map.iter_rules())
        self.assertEqual(
            sum(rule.endpoint == "core_dashboard_client_home" for rule in routes), 1)
        self.assertEqual(
            sum(rule.endpoint == "core_auth.select_account_page" for rule in routes), 1)
        self.assertEqual(
            sum(rule.endpoint == "core_auth.select_account" for rule in routes), 1)
        self.assertEqual(
            sum(rule.endpoint == "hosting.client_list" for rule in routes), 1)
        self.assertEqual(
            sum(rule.endpoint == "hosting.client_detail" for rule in routes), 1)
        self.assertNotIn("clients.client_dashboard", self.app.view_functions)
        self.assertEqual(
            self.app.extensions["47flare.dashboard.enabled_legacy_modules"],
            {"legacy-hosting"},
        )
        self.assertTrue(callable(self.app.config["HOSTING_INVENTORY"]))
        self.assertEqual(self.inventory_calls, [])

        started = self.browser.get("/dashboard/login/google?as=client")
        self.assertEqual(started.status_code, 302)
        callback = self.browser.get(started.headers["Location"])
        self.assertEqual(callback.status_code, 303)
        self.assertEqual(callback.headers["Location"], "/dashboard/select-account")

        selection = self.browser.get("/dashboard/select-account")
        self.assertEqual(selection.status_code, 200)
        self.assertIn(self.f.CA, selection.get_data(as_text=True))
        self.assertIn(self.f.CB, selection.get_data(as_text=True))
        with self.browser.session_transaction() as state:
            csrf = state["csrf"]
            before_invalid_post = dict(state)

        rejected_selection = self.browser.post("/dashboard/select-account", data={
            "csrf": "invalid-g58-csrf",
            "context_client_id": self.f.CA,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(rejected_selection.status_code, 403)
        with self.browser.session_transaction() as state:
            self.assertEqual(dict(state), before_invalid_post)

        selected = self.browser.post("/dashboard/select-account", data={
            "csrf": csrf,
            "context_client_id": self.f.CA,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(selected.status_code, 303)
        self.assertEqual(selected.headers["Location"], "/dashboard/client/")
        with self.browser.session_transaction() as state:
            self.assertEqual(state["user_id"], self.user_id)
            self.assertEqual(state["context_client_id"], self.f.CA)
            self.assertEqual(state["access_client_id"], self.f.CA)

        landing = self.browser.get("/dashboard/client/")
        self.assertEqual(landing.status_code, 200)
        landing_html = landing.get_data(as_text=True)
        self.assertIn("Cliente Exemplo", landing_html)
        self.assertNotIn("Outro Exemplo", landing_html)
        self.assertIn('href="/dashboard/client/hosting"', landing_html)
        self.assertIn('href="/dashboard/select-account"', landing_html)

        listing = self.browser.get("/dashboard/client/hosting")
        self.assertEqual(listing.status_code, 200)
        listing_html = listing.get_data(as_text=True)
        self.assertIn("a.synthetic.example", listing_html)
        self.assertNotIn("b.synthetic.example", listing_html)
        self.assertNotIn("synthetic-db-a", listing_html)
        self.assertEqual(len(self.inventory_calls), 1)

        detail = self.browser.get(
            "/dashboard/client/hosting/" + self.hosting_id_a)
        self.assertEqual(detail.status_code, 200)
        detail_html = detail.get_data(as_text=True)
        self.assertIn("a.synthetic.example", detail_html)
        self.assertNotIn("b.synthetic.example", detail_html)
        for private_value in ("/private/a", "synthetic-owner-a", "synthetic-db-a"):
            self.assertNotIn(private_value, detail_html)
        self.assertIn("Sharedhost", detail_html)

        # This user is a member of CB too, but the selected CA context cannot
        # read the hosting record owned by CB.
        other_detail = self.browser.get(
            "/dashboard/client/hosting/" + self.hosting_id_b)
        self.assertEqual(other_detail.status_code, 404)

        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "UPDATE user_client_memberships SET active=0 "
                "WHERE user_id=? AND client_id=?",
                (self.user_id, self.f.CA),
            )

        revoked_detail = self.browser.get(
            "/dashboard/client/hosting/" + self.hosting_id_a)
        self.assertIn(revoked_detail.status_code, {403, 404})
        revoked_landing = self.browser.get("/dashboard/client/")
        self.assertEqual(revoked_landing.status_code, 302)
        self.assertEqual(revoked_landing.headers["Location"],
                         "/dashboard/select-account")
        remaining_contexts = self.browser.get("/dashboard/select-account")
        self.assertEqual(remaining_contexts.status_code, 200)
        remaining_html = remaining_contexts.get_data(as_text=True)
        self.assertIn(self.f.CB, remaining_html)
        self.assertNotIn(self.f.CA, remaining_html)
        self.assertGreater(len(self.inventory_calls), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
