"""HTTP observations from real Flask test clients with synthetic auth adapters."""
import os
import unittest
from pathlib import Path
from unittest.mock import patch

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")

from core.composition_parity import compare_auth_evidence
from core.dashboard import create_modular_dashboard_app
import test_core_identity_oauth as oauth_fixtures


class _SyntheticLegacyFlow:
    def start(self):
        return "https://oauth.example.invalid/authorize?synthetic=1"

    def logout(self):
        return None

    def callback(self, **_kwargs):
        return None


class _HTTPAccountSelection:
    def __init__(self):
        self.selected = None
        self.calls = []

    def contexts(self):
        return [{"context_client_id": "synthetic-account",
                 "access_client_id": "synthetic-account", "name": "Synthetic account",
                 "access_name": "Synthetic account", "delegated": False,
                 "id": "synthetic-account"}]

    def current_context(self):
        return {"client": {"id": "synthetic-account"},
                "access_client_id": "synthetic-account"}

    def select(self, context_client_id, access_client_id):
        self.calls.append((context_client_id, access_client_id))
        self.selected = self.current_context()
        return self.selected


class G51AuthHTTPParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture
        import auth
        fixture.prepare()
        cls.legacy_app = fixture.app
        cls.auth = auth

    def setUp(self):
        self.core_fixture = oauth_fixtures.CoreIdentityOAuthTests()
        self.core_fixture.setUp()
        template_folder = str(Path(__file__).resolve().parents[1] / "templates")
        services = self.core_fixture.app.extensions["47flare.plugin_manager"].services
        self.selection_port = _HTTPAccountSelection()
        self.modular_app = create_modular_dashboard_app(
            secret_key="synthetic-oauth-session-key-32-bytes-minimum",
            services=services, enabled_plugins=(),
            oauth_flow=self.core_fixture.flow,
            account_selection=self.selection_port,
            template_folder=template_folder)
        self.clients = {"legacy": self.legacy_app.test_client(),
                        "modular": self.modular_app.test_client()}

    def tearDown(self):
        self.core_fixture.tearDown()

    @staticmethod
    def _markers(response):
        body = response.get_data(as_text=True).casefold()
        return sorted(marker for marker, present in {
            "login-form": "<form" in body,
            "client-login": "client" in body,
            "provider-redirect": "oauth.example.invalid" in response.headers.get("Location", ""),
            "login-error": "autenticação" in body or "authentication" in body,
        }.items() if present)

    def _record(self, bootstrap, journey, method, path, response, client, *,
                csrf="not_applicable", authorization="allow", before=None):
        with client.session_transaction() as state:
            after = dict(state)
        transition = "changed" if before is not None and before != after else "unchanged"
        effects = ["session-changed"] if transition == "changed" else []
        return {"journey": journey, "method": method, "path": path,
                "profile": journey, "context": "synthetic",
                "route_present": True, "status": response.status_code,
                "content": self._markers(response), "csrf": csrf,
                "authorization": authorization,
                "session_transition": transition, "effects": effects}

    def test_real_http_auth_observations_are_compared_without_claiming_oauth_parity(self):
        cases = {"legacy": [], "modular": []}
        for bootstrap, client in self.clients.items():
            before = {}
            for role, path in (("admin_page", "/dashboard/login"),
                               ("client_page", "/dashboard/client/login")):
                response = client.get(path)
                cases[bootstrap].append(self._record(
                    bootstrap, role, "GET", path, response, client))
            with client.session_transaction() as state:
                before = dict(state)
            if bootstrap == "legacy":
                with patch.object(self.auth, "_oauth_flow", return_value=_SyntheticLegacyFlow()):
                    response = client.get("/dashboard/login/google")
            else:
                response = client.get("/dashboard/login/google")
            cases[bootstrap].append(self._record(
                bootstrap, "admin_start", "GET", "/dashboard/login/google",
                response, client, before=before))
            with client.session_transaction() as state:
                before = dict(state)
            response = client.get("/auth/google/callback")
            cases[bootstrap].append(self._record(
                bootstrap, "callback_missing_state", "GET", "/auth/google/callback",
                response, client, authorization="deny", before=before))

        compared = compare_auth_evidence({"cases": cases["legacy"]},
                                         {"cases": cases["modular"]})
        self.assertEqual(len(compared["cases"]), 4)
        self.assertTrue(all("status" in row and "csrf_result" in row
                            and "session_result" in row for row in compared["cases"]))
        self.assertTrue(any(row["result"] == "behavior_difference"
                            for row in compared["cases"]))

    def test_routes_absent_without_auth_blueprint_or_account_selection_port(self):
        routes = {rule.rule for rule in self.modular_app.url_map.iter_rules()}
        self.assertIn("/dashboard/select-account", routes)
        no_auth = create_modular_dashboard_app(
            secret_key="synthetic-oauth-session-key-32-bytes-minimum",
            services=self.core_fixture.app.extensions["47flare.plugin_manager"].services,
            enabled_plugins=())
        no_auth_routes = {rule.rule for rule in no_auth.url_map.iter_rules()}
        self.assertNotIn("/dashboard/login", no_auth_routes)
        without_port = create_modular_dashboard_app(
            secret_key="synthetic-oauth-session-key-32-bytes-minimum",
            services=self.core_fixture.app.extensions["47flare.plugin_manager"].services,
            enabled_plugins=(), oauth_flow=self.core_fixture.flow)
        no_port_routes = {rule.rule for rule in without_port.url_map.iter_rules()}
        self.assertIn("/dashboard/login", no_port_routes)
        self.assertNotIn("/dashboard/client/login", no_port_routes)
        self.assertNotIn("/dashboard/select-account", no_port_routes)

    def test_core_account_selection_and_logout_are_observed_over_http(self):
        sessions = self.core_fixture.sessions
        token = "synthetic-csrf-token-value-with-sufficient-length"
        logout_client = self.modular_app.test_client()
        with logout_client.session_transaction() as state:
            state[sessions.IDENTITY_KEY] = {
                "subject_id": "synthetic-admin", "account_id": None,
                "role": "superadmin"}
            state[sessions.EXPIRY_KEY] = self.core_fixture.clock_value[0] + 60
            state["csrf"] = token
        denied = logout_client.post("/dashboard/logout", data={"csrf": "invalid"})
        self.assertEqual(denied.status_code, 403)
        accepted = logout_client.post("/dashboard/logout", data={"csrf": token})
        self.assertEqual(accepted.status_code, 303)
        with logout_client.session_transaction() as state:
            self.assertNotIn(sessions.IDENTITY_KEY, state)

        select_client = self.modular_app.test_client()
        with select_client.session_transaction() as state:
            state[sessions.IDENTITY_KEY] = {
                "subject_id": "synthetic-client", "account_id": "synthetic-account",
                "role": "client"}
            state[sessions.EXPIRY_KEY] = self.core_fixture.clock_value[0] + 60
            state["csrf"] = token
            state["context_target"] = "/dashboard/client/"
        page = select_client.get("/dashboard/select-account")
        denied = select_client.post("/dashboard/select-account", data={
            "context_client_id": "synthetic-account",
            "access_client_id": "synthetic-account", "csrf": "invalid"})
        accepted = select_client.post("/dashboard/select-account", data={
            "context_client_id": "synthetic-account",
            "access_client_id": "synthetic-account", "csrf": token})
        self.assertEqual(page.status_code, 200)
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(accepted.status_code, 303)
        self.assertEqual(self.selection_port.calls,
                         [("synthetic-account", "synthetic-account")])


if __name__ == "__main__":
    unittest.main()
