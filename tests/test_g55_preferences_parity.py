"""G55 HTTP evidence for synthetic pin/preferences parity.

All requests use the existing isolated ``test_panel`` fixture. No runtime code
is changed by this test module.
"""
import json
import os
import re
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")

EVIDENCE = Path(__file__).resolve().parents[1] / "docs/core/G55-client-preferences-parity.json"
BASE_SHA = "a71ee1a60f530024e327a3c15df6adce53bd3033"


class _SyntheticOAuth:
    def __init__(self, identity_service, sessions, fixtures):
        self.identity_service = identity_service
        self.sessions = sessions
        self.fixtures = fixtures
        self.pending = None

    def start(self):
        from flask import session
        self.pending = session.get("login_mode")
        return "/auth/google/callback?state=g55&code=synthetic"

    def callback(self, *, state, code):
        from core.contracts import Identity
        from core.oauth import OAuthFlowError
        if state != "g55" or code != "synthetic" or self.pending != "client":
            raise OAuthFlowError("invalid_state")
        self.pending = None
        identity = Identity(self.fixtures["client"], None, "client")
        self.sessions.establish(identity)
        return identity

    def logout(self):
        self.sessions.invalidate()

    def renew(self):
        return self.sessions.renew()

    def expire(self):
        self.sessions.invalidate()


class G55PreferencesParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel
        cls.f = test_panel

    def setUp(self):
        from core.dashboard_lab import create_modular_dashboard_lab_app
        from legacy_dashboard_composition import initialize_dashboard_state
        self.f.prepare()
        self.f.set_client_permission(self.f.CA, "hosting", True)
        self.user_id = self.f.user_for_client(self.f.CA)
        initialize_dashboard_state(self.f.app)
        import clients
        self.clients = clients
        with self.f.app.app_context(), clients.connect() as db:
            db.execute("DELETE FROM dashboard_pins")
            db.execute("DELETE FROM dashboard_pin_preferences")
            db.execute("INSERT INTO client_delegations "
                       "(owner_client_id,delegate_client_id,module,can_view,can_manage,"
                       "granted_at,granted_by,updated_at,updated_by) "
                       "VALUES(?,?, 'hosting',1,0,?,?,?,?)",
                       (self.f.CB, self.f.CA, self.f.NOW, "g55-fixture",
                        self.f.NOW, "g55-fixture"))
            db.execute("INSERT INTO client_ticket_delegations "
                       "(owner_client_id,delegate_client_id,can_view,can_manage,"
                       "updated_at,updated_by) VALUES(?,?,1,0,?,'g55-fixture')",
                       (self.f.CB, self.f.CA, self.f.NOW))
            db.execute(
                "INSERT INTO user_client_ticket_permissions "
                "(user_id,client_id,can_view,can_manage,updated_at,updated_by) "
                "VALUES(?,?,1,0,?,'g55-fixture') "
                "ON CONFLICT(user_id,client_id) DO UPDATE SET can_view=1,can_manage=0",
                (self.user_id, self.f.CA, self.f.NOW),
            )
        self.legacy = self.f.session_client(self.f.CA, "subject-a")
        self.f.app.config["TESTING"] = True
        template_folder = str((Path(self.f.app.root_path) /
                               self.f.app.template_folder).resolve())
        self.core_app = create_modular_dashboard_lab_app(
            secret_key="synthetic-g55-preferences-key-only",
            clients_db=self.f.app.config["CLIENTS_DB"],
            template_folder=template_folder,
            enabled_plugins={"legacy-support"},
            enable_synthetic_auth=True,
            synthetic_auth_fixtures={"client": "subject-a", "admin": "synthetic-admin"},
            core_only_auth=True,
            synthetic_oauth_flow_factory=lambda **services: _SyntheticOAuth(**services),
            initialize_dashboard_preferences=True,
        )
        self.core_app.config["TESTING"] = True
        self.core = self.core_app.test_client()
        self._login_and_select(self.f.CA, self.f.CA)
        self._select_legacy(self.f.CA, self.f.CA)

    def _login_and_select(self, context, access):
        start = self.core.get("/dashboard/login/google?as=client")
        self.assertEqual(start.status_code, 302)
        callback = self.core.get(start.headers["Location"])
        self.assertEqual(callback.status_code, 303)
        with self.core.session_transaction() as state:
            csrf = state["csrf"]
        selected = self.core.post("/dashboard/select-account", data={
            "csrf": csrf, "context_client_id": context, "access_client_id": access,
        })
        self.assertEqual(selected.status_code, 303)

    def _select_legacy(self, context, access):
        with self.legacy.session_transaction() as state:
            csrf = state["csrf"]
        selected = self.legacy.post("/dashboard/select-account", headers=self.f.H,
                                    data={"csrf": csrf,
                                          "context_client_id": context,
                                          "access_client_id": access})
        self.assertEqual(selected.status_code, 303)

    def _select_core(self, context, access):
        with self.core.session_transaction() as state:
            csrf = state["csrf"]
        selected = self.core.post("/dashboard/select-account", data={
            "csrf": csrf, "context_client_id": context, "access_client_id": access,
        })
        self.assertEqual(selected.status_code, 303)

    @staticmethod
    def _pressed(html):
        forms = re.findall(r'<form class="pin-form"[^>]*>(.*?)</form>', html)
        pinned = []
        for form in forms:
            if re.search(r'name="action" value="unpin"', form):
                match = re.search(r'name="tool" value="([^"]+)"', form)
                if match:
                    pinned.append(match.group(1))
        return sorted(set(pinned))

    def _scope_count(self):
        with self.f.app.app_context(), self.clients.connect() as db:
            return db.execute("SELECT COUNT(*) FROM dashboard_pin_preferences").fetchone()[0]

    def test_default_and_explicit_empty_selection_are_observed_over_http(self):
        legacy_default = self.legacy.get("/dashboard/client/", headers=self.f.H)
        core_default = self.core.get("/dashboard/client/")
        self.assertEqual((legacy_default.status_code, core_default.status_code), (200, 200))
        legacy_default_pins = self._pressed(legacy_default.get_data(as_text=True))
        core_default_pins = self._pressed(core_default.get_data(as_text=True))
        self.assertEqual(legacy_default_pins, [
            "/dashboard/client/domains", "/dashboard/client/hosting",
            "/dashboard/client/php", "/dashboard/client/resources",
        ])
        self.assertEqual(core_default_pins, ["/dashboard/tickets"])

        # Unpin every currently visible path via each public HTTP handler. This
        # creates an explicit preference row whose empty state must persist.
        for client, is_core, pins in ((self.legacy, False, legacy_default_pins),
                                      (self.core, True, core_default_pins)):
            for path in pins:
                csrf = self._csrf(client, is_core)
                response = client.post("/dashboard/quick-actions",
                                       headers={} if is_core else self.f.H,
                                       data={"csrf": csrf, "tool": path, "action": "unpin"})
                self.assertEqual(response.status_code, 303)
            page = client.get("/dashboard/client/", headers={} if is_core else self.f.H)
            self.assertEqual(page.status_code, 200)
            self.assertIn("Sem ações afixadas.", page.get_data(as_text=True))
        self.assertEqual(self._scope_count(), 1)
        self.assertGreaterEqual(len(legacy_default_pins), 1)
        self.assertGreaterEqual(len(core_default_pins), 1)

    @staticmethod
    def _csrf(client, is_core):
        if is_core:
            with client.session_transaction() as state:
                return state["csrf"]
        return "client-csrf"

    def test_pin_unpin_csrf_and_context_scoping(self):
        path = "/dashboard/tickets"
        for client, is_core in ((self.legacy, False), (self.core, True)):
            headers = {} if is_core else self.f.H
            csrf = self._csrf(client, is_core)
            refused = client.post("/dashboard/quick-actions", headers=headers,
                                  data={"csrf": "invalid-g55", "tool": path,
                                        "action": "pin"})
            self.assertEqual(refused.status_code, 400 if is_core else 403)
            pinned = client.post("/dashboard/quick-actions", headers=headers,
                                 data={"csrf": csrf, "tool": path, "action": "pin"})
            self.assertEqual(pinned.status_code, 303)
            page = client.get("/dashboard/client/", headers=headers)
            self.assertIn('aria-pressed="true"', page.get_data(as_text=True))
            unpinned = client.post("/dashboard/quick-actions", headers=headers,
                                   data={"csrf": csrf, "tool": path, "action": "unpin"})
            self.assertEqual(unpinned.status_code, 303)

        # Clear the CA scope through HTTP. Its explicit empty state must not
        # leak when the same user/access account selects delegated context CB.
        for client, is_core in ((self.legacy, False), (self.core, True)):
            headers = {} if is_core else self.f.H
            page = client.get("/dashboard/client/", headers=headers)
            for path in self._pressed(page.get_data(as_text=True)):
                response = client.post("/dashboard/quick-actions", headers=headers,
                                       data={"csrf": self._csrf(client, is_core),
                                             "tool": path, "action": "unpin"})
                self.assertEqual(response.status_code, 303)
        self.assertEqual(self._scope_count(), 1)
        # Keep the principal and access account fixed while changing the
        # selected context account to a synthetic delegated account. Its
        # unconfigured scope must still receive the default ticket pin.
        self._select_legacy(self.f.CB, self.f.CA)
        self._select_core(self.f.CB, self.f.CA)
        for client, headers in ((self.legacy, self.f.H), (self.core, {})):
            page = client.get("/dashboard/client/", headers=headers)
            self.assertEqual(page.status_code, 200)
            self.assertIn('aria-pressed="true"', page.get_data(as_text=True))
        with self.f.app.app_context(), self.clients.connect() as db:
            selected = db.execute(
                "SELECT context_id,access_id FROM dashboard_pin_preferences "
                "ORDER BY context_id").fetchall()
        self.assertEqual([(r[0], r[1]) for r in selected],
                         [(self.f.CA, self.f.CA)])

    def test_route_methods_and_policy_metadata_are_recorded_separately(self):
        expected = {
            "legacy": [
                ("/dashboard/quick-actions", "update_dashboard_pins", ("POST",),
                 {"POST": None}),
                ("/dashboard/client/", "clients.client_dashboard", ("GET",),
                 {"GET": "account:access"}),
            ],
            "core": [
                ("/dashboard/quick-actions", "core_dashboard_quick_actions", ("POST",),
                 {"POST": None}),
                ("/dashboard/client/", "core_dashboard_client_home", ("GET",),
                 {"GET": None}),
            ],
        }
        for name, app in (("legacy", self.f.app), ("core", self.core_app)):
            manager = app.extensions.get("47flare.plugin_manager")
            policies = getattr(manager, "_route_policies", {})
            actual = []
            for rule in app.url_map.iter_rules():
                if rule.rule not in {"/dashboard/quick-actions", "/dashboard/client/"}:
                    continue
                methods = tuple(sorted(m for m in rule.methods
                                       if m not in {"HEAD", "OPTIONS"}))
                actual.append((rule.rule, rule.endpoint, methods,
                               {m: policies.get((rule.endpoint, m)) for m in methods}))
            self.assertCountEqual(actual, expected[name])

    def test_revoked_grant_hides_pin_without_deleting_preference(self):
        self.f.set_client_permission(self.f.CA, "hosting", True)
        # The common visible path is Tickets; create a view grant and pin it.
        pin = self.legacy.post("/dashboard/quick-actions", headers=self.f.H,
                               data={"csrf": "client-csrf", "tool": "/dashboard/tickets",
                                     "action": "pin"})
        self.assertEqual(pin.status_code, 303)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute("UPDATE user_client_ticket_permissions SET can_view=0,can_manage=0 "
                       "WHERE user_id=? AND client_id=?", (self.user_id, self.f.CA))
        legacy_page = self.legacy.get("/dashboard/client/", headers=self.f.H)
        core_page = self.core.get("/dashboard/client/")
        self.assertEqual((legacy_page.status_code, core_page.status_code), (200, 200))
        self.assertNotIn('href="/dashboard/tickets"', legacy_page.get_data(as_text=True))
        self.assertNotIn('href="/dashboard/tickets"', core_page.get_data(as_text=True))
        with self.f.app.app_context(), self.clients.connect() as db:
            saved = db.execute("SELECT COUNT(*) FROM dashboard_pins WHERE tool_path=?",
                               ("/dashboard/tickets",)).fetchone()[0]
        self.assertEqual(saved, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
