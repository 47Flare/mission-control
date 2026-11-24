"""G56 HTTP parity with Core preferences stored behind an injected port."""
import os
import re
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class _MemoryPreferences:
    """Synthetic host storage; deliberately independent of clients SQLite."""
    def __init__(self):
        from core.contracts import DashboardPreferencesSnapshot
        self.snapshot_type = DashboardPreferencesSnapshot
        self.rows = {}
        self.read_calls = 0
        self.update_calls = 0

    @staticmethod
    def _scope(identity):
        from flask import session
        if identity.role == "superadmin":
            return (identity.subject_id, "admin", "admin")
        return (identity.subject_id, str(identity.account_id or ""),
                str(session.get("access_client_id") or identity.account_id or ""))

    def read(self, identity, visible_tools):
        self.read_calls += 1
        visible = [item["path"] for item in visible_tools]
        scope = self._scope(identity)
        paths = self.rows.get(scope, visible[:4])
        return self.snapshot_type(True, tuple(path for path in paths if path in visible))

    def update(self, identity, path, action, visible_tools):
        self.update_calls += 1
        visible = [item["path"] for item in visible_tools]
        if action not in {"pin", "unpin"}:
            raise ValueError("invalid_pin_action")
        if path not in visible:
            raise PermissionError("tool_not_authorized")
        scope = self._scope(identity)
        paths = list(self.rows.get(scope, visible[:4]))
        if action == "pin" and path not in paths:
            paths.append(path)
        elif action == "unpin" and path in paths:
            paths.remove(path)
        self.rows[scope] = paths
        return self.read(identity, visible_tools)


class _SyntheticOAuth:
    def __init__(self, identity_service, sessions, fixtures):
        self.identity_service = identity_service
        self.sessions = sessions
        self.fixtures = fixtures
        self.pending = None

    def start(self):
        from flask import session
        self.pending = session.get("login_mode")
        return "/auth/google/callback?state=g56&code=synthetic"

    def callback(self, *, state, code):
        from core.contracts import Identity
        from core.oauth import OAuthFlowError
        if state != "g56" or code != "synthetic" or self.pending != "client":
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


class G56PreferencesParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel
        cls.f = test_panel

    def setUp(self):
        from core.dashboard_lab import create_modular_dashboard_lab_app
        from legacy_dashboard_composition import initialize_dashboard_state
        from test_g53_client_home_dashboard_lab import _SyntheticCoreOAuthFlow
        self.f.prepare()
        initialize_dashboard_state(self.f.app)
        self.user_id = self.f.user_for_client(self.f.CA)
        self.f.set_client_permission(self.f.CA, "hosting", True, False, self.user_id)
        import clients
        self.clients = clients
        with self.f.app.app_context(), clients.connect() as db:
            db.execute("DELETE FROM dashboard_pins")
            db.execute("DELETE FROM dashboard_pin_preferences")
            db.execute("INSERT INTO user_client_ticket_permissions "
                       "(user_id,client_id,can_view,can_manage,updated_at,updated_by) "
                       "VALUES(?,?,1,0,?,'g56-fixture') "
                       "ON CONFLICT(user_id,client_id) DO UPDATE SET can_view=1,can_manage=0",
                       (self.user_id, self.f.CA, self.f.NOW))
            db.execute("INSERT INTO client_delegations "
                       "(owner_client_id,delegate_client_id,module,can_view,can_manage,"
                       "granted_at,granted_by,updated_at,updated_by) "
                       "VALUES(?,?, 'hosting',1,0,?,?,?,?)",
                       (self.f.CB, self.f.CA, self.f.NOW, "g56-fixture",
                        self.f.NOW, "g56-fixture"))
            db.execute("INSERT INTO client_ticket_delegations "
                       "(owner_client_id,delegate_client_id,can_view,can_manage,"
                       "updated_at,updated_by) VALUES(?,?,1,0,?,'g56-fixture')",
                       (self.f.CB, self.f.CA, self.f.NOW))
        self.legacy = self.f.session_client(self.f.CA, "subject-a")
        template_folder = str((Path(self.f.app.root_path) /
                               self.f.app.template_folder).resolve())
        self.core_app = create_modular_dashboard_lab_app(
            secret_key="synthetic-g56-preferences-session-key",
            clients_db=self.f.app.config["CLIENTS_DB"],
            template_folder=template_folder,
            enabled_plugins={"legacy-support"},
            enable_synthetic_auth=True,
            synthetic_auth_fixtures={"client": "subject-a", "admin": "synthetic-admin"},
            core_only_auth=True,
            synthetic_oauth_flow_factory=lambda **services: _SyntheticOAuth(**services),
        )
        self.core_app.config["TESTING"] = True
        # The test host explicitly injects separate in-memory storage after the
        # app's factory has composed routes and ports. No Core mutation reaches
        # the legacy dashboard_pins tables.
        self.port = _MemoryPreferences()
        self.core_app.extensions["47flare.dashboard.preferences"] = self.port
        self.core = self.core_app.test_client()
        self._login_core()
        self._select_legacy(self.f.CA, self.f.CA)
        self._select_core(self.f.CA, self.f.CA)

    def _login_core(self):
        start = self.core.get("/dashboard/login/google?as=client")
        self.assertEqual(start.status_code, 302)
        callback = self.core.get(start.headers["Location"])
        self.assertEqual(callback.status_code, 303)

    def _select_legacy(self, context, access):
        with self.legacy.session_transaction() as state:
            csrf = state["csrf"]
        result = self.legacy.post("/dashboard/select-account", headers=self.f.H,
                                  data={"csrf": csrf, "context_client_id": context,
                                        "access_client_id": access})
        self.assertEqual(result.status_code, 303)

    def _select_core(self, context, access):
        with self.core.session_transaction() as state:
            csrf = state["csrf"]
        result = self.core.post("/dashboard/select-account", data={
            "csrf": csrf, "context_client_id": context, "access_client_id": access,
        })
        self.assertEqual(result.status_code, 303)

    @staticmethod
    def _pinned(html):
        result = []
        for form in re.findall(r'<form class="pin-form"[^>]*>(.*?)</form>', html):
            if 'name="action" value="unpin"' in form:
                match = re.search(r'name="tool" value="([^"]+)"', form)
                if match:
                    result.append(match.group(1))
        return sorted(set(result))

    def _csrf(self, core):
        client = self.core if core else self.legacy
        with client.session_transaction() as state:
            return state["csrf"]

    def _db_counts(self):
        with self.f.app.app_context(), self.clients.connect() as db:
            return tuple(db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]
                         for table in ("dashboard_pin_preferences", "dashboard_pins"))

    def _unpin_all(self, client, core):
        headers = {} if core else self.f.H
        page = client.get("/dashboard/client/", headers=headers)
        self.assertEqual(page.status_code, 200)
        for path in self._pinned(page.get_data(as_text=True)):
            result = client.post("/dashboard/quick-actions", headers=headers, data={
                "csrf": self._csrf(core), "tool": path, "action": "unpin",
            })
            self.assertEqual(result.status_code, 303)

    def test_defaults_pin_unpin_explicit_empty_and_independent_storage(self):
        before = self._db_counts()
        legacy_page = self.legacy.get("/dashboard/client/", headers=self.f.H)
        core_page = self.core.get("/dashboard/client/")
        self.assertEqual((legacy_page.status_code, core_page.status_code), (200, 200))
        legacy_defaults = self._pinned(legacy_page.get_data(as_text=True))
        core_defaults = self._pinned(core_page.get_data(as_text=True))
        self.assertEqual(legacy_defaults, [
            "/dashboard/client/domains", "/dashboard/client/hosting",
            "/dashboard/client/php", "/dashboard/client/resources",
        ])
        self.assertEqual(core_defaults, ["/dashboard/tickets"])

        # Core pin/unpin changes the injected memory port and leaves legacy
        # preference tables untouched; legacy changes its own SQLite rows.
        path = "/dashboard/tickets"
        pinned = self.core.post("/dashboard/quick-actions", data={
            "csrf": self._csrf(True), "tool": path, "action": "unpin"})
        self.assertEqual(pinned.status_code, 303)
        self.assertIn(("subject-a", self.f.CA, self.f.CA), self.port.rows)
        self.assertEqual(self._db_counts(), before)

        self._unpin_all(self.legacy, False)
        self._unpin_all(self.core, True)
        for client, headers in ((self.legacy, self.f.H), (self.core, {})):
            page = client.get("/dashboard/client/", headers=headers)
            self.assertIn("Sem ações afixadas.", page.get_data(as_text=True))

        self.legacy.post("/dashboard/quick-actions", headers=self.f.H, data={
            "csrf": self._csrf(False), "tool": "/dashboard/client/hosting", "action": "pin"})
        self.assertIn("/dashboard/client/hosting", self._pinned(
            self.legacy.get("/dashboard/client/", headers=self.f.H).get_data(as_text=True)))
        self.assertNotIn("/dashboard/client/hosting", self._pinned(
            self.core.get("/dashboard/client/").get_data(as_text=True)))

    def test_context_delegation_and_scope_are_independent_between_backends(self):
        self._unpin_all(self.legacy, False)
        self._unpin_all(self.core, True)
        self._select_legacy(self.f.CB, self.f.CA)
        self._select_core(self.f.CB, self.f.CA)
        legacy_page = self.legacy.get("/dashboard/client/", headers=self.f.H)
        core_page = self.core.get("/dashboard/client/")
        self.assertEqual((legacy_page.status_code, core_page.status_code), (200, 200))
        self.assertIn("/dashboard/tickets", self._pinned(legacy_page.get_data(as_text=True)))
        self.assertIn("/dashboard/tickets", self._pinned(core_page.get_data(as_text=True)))
        before = self._db_counts()
        result = self.core.post("/dashboard/quick-actions", data={
            "csrf": self._csrf(True), "tool": "/dashboard/tickets", "action": "unpin"})
        self.assertEqual(result.status_code, 303)
        self.assertIn(("subject-a", self.f.CB, self.f.CA), self.port.rows)
        self.assertEqual(self._db_counts(), before)
        legacy_rows = self.legacy.post("/dashboard/quick-actions", headers=self.f.H, data={
            "csrf": self._csrf(False), "tool": "/dashboard/tickets", "action": "unpin"})
        self.assertEqual(legacy_rows.status_code, 303)
        self.assertEqual(self._db_counts()[0], before[0] + 1)

    def test_grant_revocation_filters_both_menus_but_preserves_each_pin(self):
        for client, core, headers in ((self.legacy, False, self.f.H), (self.core, True, {})):
            result = client.post("/dashboard/quick-actions", headers=headers, data={
                "csrf": self._csrf(core), "tool": "/dashboard/tickets", "action": "pin"})
            self.assertEqual(result.status_code, 303)
        core_scope = ("subject-a", self.f.CA, self.f.CA)
        self.assertIn("/dashboard/tickets", self.port.rows[core_scope])
        with self.f.app.app_context(), self.clients.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM dashboard_pins "
                                         "WHERE tool_path='/dashboard/tickets'").fetchone()[0], 1)
            db.execute("UPDATE user_client_ticket_permissions SET can_view=0,can_manage=0 "
                       "WHERE user_id=? AND client_id=?", (self.user_id, self.f.CA))
        legacy_page = self.legacy.get("/dashboard/client/", headers=self.f.H)
        core_page = self.core.get("/dashboard/client/")
        self.assertEqual((legacy_page.status_code, core_page.status_code), (200, 200))
        self.assertNotIn('href="/dashboard/tickets"', legacy_page.get_data(as_text=True))
        self.assertNotIn('href="/dashboard/tickets"', core_page.get_data(as_text=True))
        self.assertIn("/dashboard/tickets", self.port.rows[core_scope])
        with self.f.app.app_context(), self.clients.connect() as db:
            saved = db.execute("SELECT COUNT(*) FROM dashboard_pins "
                               "WHERE tool_path='/dashboard/tickets'").fetchone()[0]
        self.assertEqual(saved, 1)

    def test_delegation_revocation_ends_context_but_preserves_preference_records(self):
        self._select_legacy(self.f.CB, self.f.CA)
        self._select_core(self.f.CB, self.f.CA)
        for client, core, headers in ((self.legacy, False, self.f.H), (self.core, True, {})):
            pinned = client.post("/dashboard/quick-actions", headers=headers, data={
                "csrf": self._csrf(core), "tool": "/dashboard/tickets", "action": "pin"})
            self.assertEqual(pinned.status_code, 303)
        delegated_scope = ("subject-a", self.f.CB, self.f.CA)
        self.assertIn("/dashboard/tickets", self.port.rows[delegated_scope])
        with self.f.app.app_context(), self.clients.connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM dashboard_pins WHERE context_id=? AND access_id=? "
                "AND tool_path='/dashboard/tickets'", (self.f.CB, self.f.CA)).fetchone()[0], 1)
            db.execute("DELETE FROM client_ticket_delegations "
                       "WHERE owner_client_id=? AND delegate_client_id=?",
                       (self.f.CB, self.f.CA))
            db.execute("DELETE FROM client_delegations "
                       "WHERE owner_client_id=? AND delegate_client_id=?",
                       (self.f.CB, self.f.CA))
        for client, headers in ((self.legacy, self.f.H), (self.core, {})):
            response = client.get("/dashboard/client/", headers=headers,
                                  follow_redirects=False)
            self.assertEqual(response.status_code, 302)
            self.assertEqual(response.headers["Location"], "/dashboard/select-account")
            with client.session_transaction() as state:
                self.assertNotIn("context_client_id", state)
                self.assertNotIn("access_client_id", state)
        self.assertIn("/dashboard/tickets", self.port.rows[delegated_scope])
        with self.f.app.app_context(), self.clients.connect() as db:
            saved = db.execute(
                "SELECT COUNT(*) FROM dashboard_pins WHERE context_id=? AND access_id=? "
                "AND tool_path='/dashboard/tickets'", (self.f.CB, self.f.CA)).fetchone()[0]
        self.assertEqual(saved, 1)

    def test_routes_csrf_status_and_policy_metadata_remain_distinct(self):
        expected = {
            "legacy": [
                ("/dashboard/quick-actions", "update_dashboard_pins", ("POST",), {"POST": None}),
                ("/dashboard/client/", "clients.client_dashboard", ("GET",), {"GET": "account:access"}),
            ],
            "core": [
                ("/dashboard/quick-actions", "core_dashboard_quick_actions", ("POST",), {"POST": None}),
                ("/dashboard/client/", "core_dashboard_client_home", ("GET",), {"GET": None}),
            ],
        }
        for name, app in (("legacy", self.f.app), ("core", self.core_app)):
            manager = app.extensions.get("47flare.plugin_manager")
            policies = getattr(manager, "_route_policies", {})
            actual = []
            for rule in app.url_map.iter_rules():
                if rule.rule not in {"/dashboard/quick-actions", "/dashboard/client/"}:
                    continue
                methods = tuple(sorted(method for method in rule.methods
                                       if method not in {"HEAD", "OPTIONS"}))
                actual.append((rule.rule, rule.endpoint, methods,
                               {method: policies.get((rule.endpoint, method))
                                for method in methods}))
            self.assertCountEqual(actual, expected[name])
        calls = self.port.update_calls
        refused_legacy = self.legacy.post("/dashboard/quick-actions", headers=self.f.H,
                                          data={"csrf": "invalid", "tool": "/dashboard/tickets",
                                                "action": "pin"})
        refused_core = self.core.post("/dashboard/quick-actions", data={
            "csrf": "invalid", "tool": "/dashboard/tickets", "action": "pin"})
        self.assertEqual((refused_legacy.status_code, refused_core.status_code), (403, 400))
        self.assertEqual(self.port.update_calls, calls)


if __name__ == "__main__":
    unittest.main(verbosity=2)
