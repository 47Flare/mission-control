"""G59 end-to-end proof of Hosting as an optional Core plugin."""
import os
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class _SyntheticHostingReadPort:
    """Host-owned fixture adapter; account scope comes from Core context."""

    def __init__(self, context_resolver, records):
        self._context_resolver = context_resolver
        self._records = tuple(records)
        self.list_calls = 0
        self.detail_calls = []

    def _scope(self):
        context = self._context_resolver()
        return context.access_account_id if context is not None else None

    def list_for_current_account(self, scope):
        self.list_calls += 1
        resolved = self._scope()
        if resolved != scope.owner_account_id:
            return ()
        return tuple(item for item in self._records
                     if item["owner_account_id"] == scope.owner_account_id)

    def get_for_current_account(self, scope, hosting_id):
        self.detail_calls.append(hosting_id)
        resolved = self._scope()
        if resolved != scope.owner_account_id:
            return None
        return next((item for item in self._records
                     if item["owner_account_id"] == scope.owner_account_id
                     and item["id"] == hosting_id), None)


class G59ModularHostingJourneyTests(unittest.TestCase):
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
        from test_g58_modular_client_hosting_journey import _FiniteClientOAuthFlow

        self.f = self.fixture
        self.f.prepare()
        import clients
        self.clients = clients
        self.user_id = self.f.user_for_client(self.f.CA)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO user_client_memberships "
                "(user_id,client_id,active,created_at,created_by) "
                "VALUES(?,?,1,?,'g59-fixture')",
                (self.user_id, self.f.CB, self.f.NOW),
            )
        self.f.set_client_permission(
            self.f.CA, "hosting", True, False, user_id=self.user_id)

        self.hosting_id_a = "1" * 32
        self.hosting_id_b = "2" * 32
        stamp = "2026-01-15T12:00:00+00:00"
        common = {
            "site_type": "configured", "php_version": "8.2",
            "size_bytes": 2048, "nginx_active": True,
            "php_active": True, "php_configured": True,
            "collected_at": stamp, "server_name": "Sharedhost",
        }
        records = [
            {**common, "id": self.hosting_id_a,
             "owner_account_id": self.f.CA, "domain": "a.synthetic.example",
             "root": "/private/a", "owner": "synthetic-owner-a",
             "database": "synthetic-db-a"},
            {**common, "id": self.hosting_id_b,
             "owner_account_id": self.f.CB, "domain": "b.synthetic.example",
             "root": "/private/b", "owner": "synthetic-owner-b",
             "database": "synthetic-db-b"},
        ]

        identity = LabIdentityService()
        sessions = LabSessionLifecycle()
        oauth_flow = _FiniteClientOAuthFlow(
            identity, sessions, "subject-a")
        services = CoreServices(
            identity=identity,
            authorization=LegacyAuthorization(),
            audit=LegacyAudit(),
            sessions=sessions,
            client_context=legacy_client_context,
            hosting_context=legacy_hosting_context,
            plugin_ports={
                "hosting": _SyntheticHostingReadPort(legacy_client_context, records),
            },
        )
        self.read_port = services.plugin_ports["hosting"]
        self.app = create_modular_dashboard_app(
            secret_key="synthetic-g59-modular-hosting-key-at-least-32",
            services=services,
            enabled_plugins={"hosting"},
            template_folder=str((Path(self.f.app.root_path) /
                                 self.f.app.template_folder).resolve()),
            include_core_dashboard_shell=True,
            oauth_flow=oauth_flow,
            account_selection=LegacyAccountSelection(),
            allow_source_tree=True,
            host_config={
                "FLAREBO_LAB": "1",
                "CLIENTS_DB": self.f.app.config["CLIENTS_DB"],
            },
            csrf_protector=SessionCSRF(
                session_token_key="csrf",
                form_token_fields=("csrf", "csrf_token")),
        )
        self.app.config["TESTING"] = True
        self.browser = self.app.test_client()

    def test_core_plugin_preserves_g58_login_hosting_isolation_and_revocation(self):
        routes = list(self.app.url_map.iter_rules())
        manager = self.app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["hosting"], "enabled")
        self.assertEqual(
            sum(rule.endpoint == "core_dashboard_client_home" for rule in routes), 1)
        self.assertEqual(
            sum(rule.endpoint == "core_auth.select_account_page" for rule in routes), 1)
        self.assertEqual(
            sum(rule.endpoint == "core_auth.select_account" for rule in routes), 1)
        self.assertEqual(
            sum(rule.endpoint == "hosting_plugin.client_list" for rule in routes), 1)
        self.assertEqual(
            sum(rule.endpoint == "hosting_plugin.client_detail" for rule in routes), 1)
        self.assertNotIn("clients.client_dashboard", self.app.view_functions)
        self.assertNotIn("hosting.client_list", self.app.view_functions)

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
        rejected = self.browser.post("/dashboard/select-account", data={
            "csrf": "invalid-g59-csrf",
            "context_client_id": self.f.CA,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(rejected.status_code, 403)
        with self.browser.session_transaction() as state:
            self.assertEqual(dict(state), before_invalid_post)

        selected = self.browser.post("/dashboard/select-account", data={
            "csrf": csrf,
            "context_client_id": self.f.CA,
            "access_client_id": self.f.CA,
        })
        self.assertEqual(selected.status_code, 303)
        self.assertEqual(selected.headers["Location"], "/dashboard/client/")

        landing = self.browser.get("/dashboard/client/")
        self.assertEqual(landing.status_code, 200)
        landing_html = landing.get_data(as_text=True)
        self.assertIn("Cliente Exemplo", landing_html)
        self.assertNotIn("Outro Exemplo", landing_html)
        self.assertIn('href="/dashboard/client/hosting"', landing_html)

        listing = self.browser.get("/dashboard/client/hosting")
        self.assertEqual(listing.status_code, 200)
        listing_html = listing.get_data(as_text=True)
        self.assertIn("a.synthetic.example", listing_html)
        self.assertNotIn("b.synthetic.example", listing_html)
        self.assertNotIn("synthetic-db-a", listing_html)

        detail_path = f"/dashboard/client/hosting/{self.hosting_id_a}"
        detail = self.browser.get(detail_path)
        self.assertEqual(detail.status_code, 200)
        detail_html = detail.get_data(as_text=True)
        self.assertIn("a.synthetic.example", detail_html)
        self.assertIn("Sharedhost", detail_html)
        for private_value in ("/private/a", "synthetic-owner-a", "synthetic-db-a"):
            self.assertNotIn(private_value, detail_html)

        foreign_detail = self.browser.get(
            f"/dashboard/client/hosting/{self.hosting_id_b}")
        self.assertIn(foreign_detail.status_code, {403, 404})

        detail_calls_before_revocation = len(self.read_port.detail_calls)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "UPDATE user_client_memberships SET active=0 "
                "WHERE user_id=? AND client_id=?",
                (self.user_id, self.f.CA),
            )
        revoked_detail = self.browser.get(detail_path)
        self.assertIn(revoked_detail.status_code, {403, 404})
        self.assertEqual(len(self.read_port.detail_calls), detail_calls_before_revocation)
        revoked_landing = self.browser.get("/dashboard/client/")
        self.assertEqual(revoked_landing.status_code, 302)
        self.assertEqual(revoked_landing.headers["Location"],
                         "/dashboard/select-account")
        remaining = self.browser.get("/dashboard/select-account")
        self.assertEqual(remaining.status_code, 200)
        remaining_html = remaining.get_data(as_text=True)
        self.assertIn(self.f.CB, remaining_html)
        self.assertNotIn(self.f.CA, remaining_html)

        self.assertGreaterEqual(self.read_port.list_calls, 1)
        self.assertIn(self.hosting_id_a, self.read_port.detail_calls)
        self.assertNotIn(self.hosting_id_b, self.read_port.detail_calls)
