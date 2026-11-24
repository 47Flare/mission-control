"""G54 synthetic HTTP and route evidence: legacy portal vs Core-only G53."""
import json
import os
import re
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


BASE_SHA = "9a190e54f9bcf9c1bdf503d0c96d49b3faa5f88c"
EVIDENCE_PATH = Path(__file__).resolve().parents[1] / "docs" / "core" / "G54-client-journey-parity.json"


class _SyntheticCoreOAuthFlow:
    """Finite fake flow bound to the lab Core session and identity services."""
    def __init__(self, identity_service, sessions, fixtures):
        self.identity_service = identity_service
        self.sessions = sessions
        self.fixtures = dict(fixtures)
        self.pending = None

    def start(self):
        # This parity journey exercises a configured client identity. Role
        # selection is not a browser-controlled input in the unified login.
        self.pending = "client"
        return "/auth/google/callback?state=g54-state&code=synthetic-only"

    def callback(self, *, state, code):
        from core.contracts import Identity
        from core.oauth import OAuthFlowError
        if (state != "g54-state" or code != "synthetic-only"
                or self.pending not in {"client", "admin"}):
            raise OAuthFlowError("invalid_state")
        role = "client" if self.pending == "client" else "superadmin"
        subject = self.fixtures[role]
        self.pending = None
        identity = Identity(subject, None, role)
        self.sessions.establish(identity)
        return identity

    def logout(self):
        self.sessions.invalidate()

    def renew(self):
        return self.sessions.renew()

    def expire(self):
        self.sessions.invalidate()


class G54ClientJourneyParityTests(unittest.TestCase):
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
        self._grant_synthetic_contexts_and_tickets()
        self.legacy_app = self.f.app
        self.legacy_http = self.f.session_client(self.f.CA, "subject-a")
        self.legacy_app.config["TESTING"] = True
        self.core_app = create_modular_dashboard_lab_app(
            secret_key="synthetic-g54-client-journey-session-key",
            clients_db=self.f.app.config["CLIENTS_DB"],
            template_folder=str((Path(self.f.app.root_path) /
                                 self.f.app.template_folder).resolve()),
            enabled_plugins={"legacy-support"}, enable_synthetic_auth=True,
            synthetic_auth_fixtures={"client": "subject-a",
                                     "admin": "synthetic-admin"},
            core_only_auth=True,
            synthetic_oauth_flow_factory=lambda **services:
                _SyntheticCoreOAuthFlow(**services),
        )
        self.core_app.config["TESTING"] = True
        self.core_http = self.core_app.test_client()

    def _grant_synthetic_contexts_and_tickets(self):
        self.f.set_client_permission(self.f.CA, "php", True, False, self.user_id)
        with self.f.app.app_context(), self.clients.connect() as db:
            # One-hop module delegation gives subject-a a second account
            # context, while a separate view-only ticket grant exercises the
            # same Support authorization contract in both compositions.
            db.execute(
                "INSERT INTO client_delegations "
                "(owner_client_id,delegate_client_id,module,can_view,can_manage,"
                "granted_at,granted_by,updated_at,updated_by) "
                "VALUES(?,?, 'php',1,0,?,?,?,?)",
                (self.f.CB, self.f.CA, self.f.NOW, "g54-fixture",
                 self.f.NOW, "g54-fixture"),
            )
            db.execute(
                "INSERT INTO user_client_ticket_permissions "
                "(user_id,client_id,can_view,can_manage,updated_at,updated_by) "
                "VALUES(?,?,1,0,?,'g54-fixture') "
                "ON CONFLICT(user_id,client_id) DO UPDATE SET "
                "can_view=1,can_manage=0,updated_at=excluded.updated_at",
                (self.user_id, self.f.CA, self.f.NOW),
            )
            db.execute(
                "INSERT INTO client_ticket_delegations "
                "(owner_client_id,delegate_client_id,can_view,can_manage,"
                "updated_at,updated_by) VALUES(?,?,1,0,?,'g54-fixture')",
                (self.f.CB, self.f.CA, self.f.NOW),
            )

    @staticmethod
    def _route_inventory(app):
        manager = app.extensions.get("47flare.plugin_manager")
        policies = getattr(manager, "_route_policies", {})
        rows = []
        for rule in app.url_map.iter_rules():
            if not (rule.rule.startswith("/dashboard/client/")
                    or rule.rule == "/dashboard/client/"
                    or rule.rule.startswith("/dashboard/select-account")
                    or rule.rule.startswith("/dashboard/tickets")):
                continue
            methods = sorted(method for method in rule.methods
                             if method not in {"HEAD", "OPTIONS"})
            rows.append({
                "path": rule.rule,
                "endpoint": rule.endpoint,
                "methods": methods,
                "manager_policy": {
                    method: policies.get((rule.endpoint, method))
                    for method in methods
                },
            })
        return sorted(rows, key=lambda row: (row["path"], row["endpoint"]))

    @staticmethod
    def _route(rows, path):
        matches = [row for row in rows if row["path"] == path]
        return matches

    @staticmethod
    def _legacy_headers(fixture):
        return dict(fixture.H)

    def _legacy_select(self, context_id, access_id):
        headers = self._legacy_headers(self.f)
        selection = self.legacy_http.get("/dashboard/select-account", headers=headers)
        self.assertEqual(selection.status_code, 200)
        self.assertIn(self.f.CB, selection.get_data(as_text=True))
        invalid = self.legacy_http.post(
            "/dashboard/select-account", headers=headers,
            data={"csrf": "invalid-g54-csrf", "context_client_id": context_id,
                  "access_client_id": access_id},
        )
        self.assertEqual(invalid.status_code, 403)
        selected = self.legacy_http.post(
            "/dashboard/select-account", headers=headers,
            data={"csrf": "client-csrf", "context_client_id": context_id,
                  "access_client_id": access_id},
        )
        self.assertEqual(selected.status_code, 303)
        self.assertEqual(selected.headers.get("Location"), "/dashboard/client/")
        return selected

    def _core_login_and_select(self, context_id, access_id):
        started = self.core_http.get("/dashboard/login/google?as=client")
        self.assertEqual(started.status_code, 302)
        callback = self.core_http.get(started.headers["Location"])
        self.assertEqual(callback.status_code, 303)
        self.assertEqual(callback.headers.get("Location"), "/dashboard/select-account")
        selection = self.core_http.get("/dashboard/select-account")
        self.assertEqual(selection.status_code, 200)
        self.assertIn(self.f.CB, selection.get_data(as_text=True))
        with self.core_http.session_transaction() as state:
            csrf = state["csrf"]
        invalid = self.core_http.post("/dashboard/select-account", data={
            "csrf": "invalid-g54-csrf", "context_client_id": context_id,
            "access_client_id": access_id,
        })
        self.assertEqual(invalid.status_code, 403)
        selected = self.core_http.post("/dashboard/select-account", data={
            "csrf": csrf, "context_client_id": context_id,
            "access_client_id": access_id,
        })
        self.assertEqual(selected.status_code, 303)
        self.assertEqual(selected.headers.get("Location"), "/dashboard/client/")
        return selected

    def test_g53_routes_methods_endpoints_and_policies_are_recorded(self):
        legacy = self._route_inventory(self.legacy_app)
        core = self._route_inventory(self.core_app)
        self.assertEqual(len(legacy), 29)
        self.assertEqual(len(core), 12)

        legacy_home = self._route(legacy, "/dashboard/client/")
        core_home = self._route(core, "/dashboard/client/")
        self.assertEqual(legacy_home[0]["endpoint"], "clients.client_dashboard")
        self.assertEqual(legacy_home[0]["manager_policy"], {"GET": "account:access"})
        self.assertEqual(core_home[0]["endpoint"], "core_dashboard_client_home")
        self.assertEqual(core_home[0]["manager_policy"], {"GET": None})

        legacy_selection = self._route(legacy, "/dashboard/select-account")
        core_selection = self._route(core, "/dashboard/select-account")
        self.assertEqual({row["methods"][0] for row in legacy_selection}, {"GET", "POST"})
        self.assertEqual({row["methods"][0] for row in core_selection}, {"GET", "POST"})
        self.assertEqual({row["endpoint"] for row in legacy_selection},
                         {"clients.select_account_page", "clients.select_account"})
        self.assertEqual({row["endpoint"] for row in core_selection},
                         {"core_auth.select_account_page", "core_auth.select_account"})

        legacy_ticket = self._route(legacy, "/dashboard/tickets")
        core_ticket = self._route(core, "/dashboard/tickets")
        expected_ticket = {
            ("support.ticket_list", ("GET",), (("GET", "support:view"),)),
            ("support.ticket_create", ("POST",), (("POST", "support:manage"),)),
        }
        actual = lambda rows: {
            (row["endpoint"], tuple(row["methods"]),
             tuple(sorted(row["manager_policy"].items())))
            for row in rows
        }
        self.assertEqual(actual(legacy_ticket), expected_ticket)
        self.assertEqual(actual(core_ticket), expected_ticket)

        legacy_paths = {row["path"] for row in legacy}
        core_paths = {row["path"] for row in core}
        self.assertTrue({
            "/dashboard/client/hosting", "/dashboard/client/php",
            "/dashboard/client/resources", "/dashboard/client/domains",
            "/dashboard/client/servers", "/dashboard/client/history",
            "/dashboard/client/databases", "/dashboard/client/email",
            "/dashboard/client/files/<ident>",
        } <= legacy_paths - core_paths)
        self.assertFalse(core_paths - legacy_paths)

        evidence = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(evidence["base_commit"], BASE_SHA)
        self.assertEqual(evidence["route_inventory"]["legacy_relevant_route_count"], len(legacy))
        self.assertEqual(evidence["route_inventory"]["core_only_g53_relevant_route_count"], len(core))

    def test_account_selection_landing_catalog_and_tickets(self):
        self._legacy_select(self.f.CA, self.f.CA)
        self._core_login_and_select(self.f.CA, self.f.CA)

        legacy_home = self.legacy_http.get(
            "/dashboard/client/", headers=self._legacy_headers(self.f))
        core_home = self.core_http.get("/dashboard/client/")
        self.assertEqual((legacy_home.status_code, core_home.status_code), (200, 200))
        legacy_html = legacy_home.get_data(as_text=True)
        core_html = core_home.get_data(as_text=True)
        self.assertIn('href="/dashboard/tickets"', legacy_html)
        self.assertIn('href="/dashboard/tickets"', core_html)
        self.assertIn("Mudar de conta", legacy_html)
        self.assertIn("Mudar de conta", core_html)

        # Core-only G53 mounts Support but not the domain-specific legacy
        # modules. Record this as a concrete catalogue/route gap, not parity.
        legacy_catalog_paths = sorted(set(re.findall(
            r'href="(/dashboard/client/(?:history|hosting|php|resources|domains|servers|databases|email|files/[^"?]+))',
            legacy_html)))
        core_catalog_paths = sorted(set(re.findall(
            r'href="(/dashboard/client/(?:history|hosting|php|resources|domains|servers|databases|email|files/[^"?]+))',
            core_html)))
        self.assertTrue(legacy_catalog_paths)
        self.assertEqual(core_catalog_paths, [])

        evidence = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        journey = evidence["journeys"]["direct_account_selection_and_landing"]
        self.assertEqual(journey["legacy"]["client_catalog_links"], legacy_catalog_paths)
        self.assertEqual(journey["core_only_g53"]["client_catalog_links"], core_catalog_paths)
        self.assertEqual(journey["legacy"]["GET_landing"], legacy_home.status_code)
        self.assertEqual(journey["core_only_g53"]["GET_landing"], core_home.status_code)

        legacy_tickets = self.legacy_http.get(
            "/dashboard/tickets", headers=self._legacy_headers(self.f))
        core_tickets = self.core_http.get("/dashboard/tickets")
        self.assertEqual((legacy_tickets.status_code, core_tickets.status_code), (200, 200))
        legacy_manage = self.legacy_http.get(
            "/dashboard/tickets/new", headers=self._legacy_headers(self.f))
        core_manage = self.core_http.get("/dashboard/tickets/new")
        self.assertEqual((legacy_manage.status_code, core_manage.status_code), (403, 403))
        legacy_post = self.legacy_http.post(
            "/dashboard/tickets", headers=self._legacy_headers(self.f),
            data={"csrf": "invalid-g54-csrf", "subject": "synthetic", "body": "synthetic"})
        core_post = self.core_http.post(
            "/dashboard/tickets",
            data={"csrf": "invalid-g54-csrf", "subject": "synthetic", "body": "synthetic"})
        self.assertEqual((legacy_post.status_code, core_post.status_code), (403, 400))
        ticket_evidence = evidence["journeys"]["support_tickets_view_only"]
        self.assertEqual(ticket_evidence["legacy"]["GET_list"], legacy_tickets.status_code)
        self.assertEqual(ticket_evidence["core_only_g53"]["GET_list"], core_tickets.status_code)
        self.assertEqual(ticket_evidence["legacy"]["POST_invalid_csrf_create"],
                         legacy_post.status_code)
        self.assertEqual(ticket_evidence["core_only_g53"]["POST_invalid_csrf_create"],
                         core_post.status_code)

    def test_delegation_revocation_clears_selected_context_before_landing(self):
        self._legacy_select(self.f.CB, self.f.CA)
        self._core_login_and_select(self.f.CB, self.f.CA)
        legacy_before = self.legacy_http.get(
            "/dashboard/client/", headers=self._legacy_headers(self.f))
        core_before = self.core_http.get("/dashboard/client/")
        self.assertEqual((legacy_before.status_code, core_before.status_code), (200, 200))
        self.assertNotIn("Outro Exemplo", legacy_before.get_data(as_text=True))
        self.assertIn("Outro Exemplo", core_before.get_data(as_text=True))

        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute("UPDATE client_delegations SET can_view=0,can_manage=0 "
                       "WHERE owner_client_id=? AND delegate_client_id=? AND module='php'",
                       (self.f.CB, self.f.CA))
            db.execute("UPDATE client_ticket_delegations SET can_view=0,can_manage=0 "
                       "WHERE owner_client_id=? AND delegate_client_id=?",
                       (self.f.CB, self.f.CA))

        legacy_after = self.legacy_http.get(
            "/dashboard/client/", headers=self._legacy_headers(self.f),
            follow_redirects=False)
        core_after = self.core_http.get("/dashboard/client/", follow_redirects=False)
        self.assertEqual((legacy_after.status_code, core_after.status_code), (302, 302))
        self.assertEqual(legacy_after.headers["Location"], "/dashboard/select-account")
        self.assertEqual(core_after.headers["Location"], "/dashboard/select-account")
        for client in (self.legacy_http, self.core_http):
            with client.session_transaction() as state:
                self.assertNotIn("context_client_id", state)
                self.assertNotIn("access_client_id", state)
                self.assertNotIn("client_id", state)
        legacy_tickets = self.legacy_http.get(
            "/dashboard/tickets", headers=self._legacy_headers(self.f))
        core_tickets = self.core_http.get("/dashboard/tickets")
        self.assertEqual((legacy_tickets.status_code, core_tickets.status_code), (403, 403))
        revocation = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))["delegation_revocation"]
        self.assertEqual(revocation["after"]["legacy_landing"], legacy_after.status_code)
        self.assertEqual(revocation["after"]["core_landing"], core_after.status_code)
        self.assertEqual(revocation["after"]["legacy_ticket_list"], legacy_tickets.status_code)
        self.assertEqual(revocation["after"]["core_ticket_list"], core_tickets.status_code)


if __name__ == "__main__":
    unittest.main(verbosity=2)
