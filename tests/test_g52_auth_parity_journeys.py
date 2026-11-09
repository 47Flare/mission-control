"""Paired synthetic HTTP auth journeys across legacy and modular bootstraps."""
import os
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")

from core.composition_parity import compare_auth_evidence
from core.contracts import Identity
from core.dashboard import create_modular_dashboard_app
from core.oauth import OAuthFlowError
import test_core_identity_oauth as oauth_fixtures


class _LegacyInvalidFlow:
    def start(self):
        return "https://oauth.example.invalid/authorize?synthetic=1"

    def callback(self, *, state, code):
        if state != "legacy-state":
            raise OAuthFlowError("invalid_state")
        if not code:
            raise OAuthFlowError("invalid_code")
        raise OAuthFlowError("provider_error")


class G52AuthParityJourneyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture
        import auth
        fixture.prepare()
        cls.legacy_app = fixture.app
        cls.auth = auth

    def setUp(self):
        self.fixture = oauth_fixtures.CoreIdentityOAuthTests()
        self.fixture.setUp()
        self.fixture.flow.identity_resolver = lambda verified: Identity(
            verified.subject_id, None, "superadmin", True)
        services = self.fixture.app.extensions["47flare.plugin_manager"].services
        template_folder = str(Path(__file__).resolve().parents[1] / "templates")
        self.modular_app = create_modular_dashboard_app(
            secret_key="synthetic-oauth-session-key-32-bytes-minimum",
            services=services, enabled_plugins=(), oauth_flow=self.fixture.flow,
            account_selection=None, template_folder=template_folder)
        self.apps = {"legacy": self.legacy_app, "modular": self.modular_app}

    def tearDown(self):
        self.fixture.tearDown()

    @staticmethod
    def _content(response):
        body = response.get_data(as_text=True).casefold()
        location = response.headers.get("Location", "").casefold()
        markers = {
            "invalid-auth": "autenticação inválida" in body or "invalid authentication" in body,
            "callback-failure": "não foi possível validar" in body or "unable to validate" in body,
            "provider-redirect": "oauth.example.invalid" in location,
            "account-denied": "conta não autorizada" in body or "account not authorized" in body,
        }
        return sorted(name for name, found in markers.items() if found)

    @staticmethod
    def _route_present(app, path):
        return any(rule.rule == path and "GET" in rule.methods
                   for rule in app.url_map.iter_rules())

    @staticmethod
    def _get(client, path):
        return client.get(path, headers={"X-Flarebo-Proxy": "fixture-proxy"})

    def _observe(self, bootstrap, journey, path, response, client, before,
                 *, csrf="not_applicable", authorization="deny"):
        with client.session_transaction() as state:
            after = dict(state)
        transition = "changed" if before != after else "unchanged"
        return {"journey": journey, "method": "GET", "path": path,
                "profile": "admin", "context": "synthetic",
                "route_present": self._route_present(self.apps[bootstrap], path),
                "status": response.status_code, "content": self._content(response),
                "csrf": csrf, "authorization": authorization,
                "session_transition": transition,
                "effects": ["session-changed"] if transition == "changed" else []}

    def _capture(self, bootstrap):
        app = self.apps[bootstrap]
        client = app.test_client()
        cases = []
        invalid_flow = _LegacyInvalidFlow()
        patcher = (patch.object(self.auth, "_oauth_flow", return_value=invalid_flow)
                   if bootstrap == "legacy" else None)
        if patcher:
            patcher.start()
        try:
            # Callback without any login journey: route-level rejection.
            with client.session_transaction() as session:
                state_before = dict(session)
            response = self._get(client, "/auth/google/callback")
            cases.append(self._observe(bootstrap, "callback_without_login_mode",
                                       "/auth/google/callback", response, client,
                                       state_before))

            # Missing state after a login start. Legacy uses an explicit fake
            # invalid-state contract; Core consumes its real synthetic state store.
            start = self._get(client, "/dashboard/login/google")
            with client.session_transaction() as session:
                before = dict(session)
            response = self._get(client, "/auth/google/callback")
            cases.append(self._observe(bootstrap, "callback_missing_state",
                                       "/auth/google/callback", response, client,
                                       before))

            # Tampered state is distinct from missing state in the captured journey.
            start = self._get(client, "/dashboard/login/google")
            if bootstrap == "modular":
                issued_state = parse_qs(urlsplit(start.headers.get("Location", "")).query).get(
                    "state", [None])[0]
                bad_state = (issued_state + "-tampered" if issued_state
                             else "synthetic-tampered-state")
            else:
                bad_state = "synthetic-tampered-state"
            with client.session_transaction() as session:
                before = dict(session)
            response = self._get(client, "/auth/google/callback?state=" + bad_state)
            cases.append(self._observe(bootstrap, "callback_tampered_state",
                                       "/auth/google/callback", response, client,
                                       before))

            # A known state with no code reaches a separate validation branch.
            start = self._get(client, "/dashboard/login/google")
            if bootstrap == "modular":
                issued_state = parse_qs(urlsplit(start.headers.get("Location", "")).query).get(
                    "state", [None])[0]
            else:
                issued_state = "legacy-state"
            with client.session_transaction() as session:
                before = dict(session)
            query = "?state=" + issued_state if issued_state else ""
            response = self._get(client, "/auth/google/callback" + query)
            cases.append(self._observe(bootstrap, "callback_missing_code",
                                       "/auth/google/callback", response, client,
                                       before))
        finally:
            if patcher:
                patcher.stop()
        return cases

    def _capture_valid_admin_callback(self, bootstrap):
        app = self.apps[bootstrap]
        client = app.test_client()
        valid_flow_patch = (patch.object(self.auth, "_oauth_flow",
                                         return_value=self.fixture.flow)
                            if bootstrap == "legacy" else None)
        if valid_flow_patch:
            valid_flow_patch.start()
        issued_states = []
        provider = self.fixture.provider
        original_authorization_url = provider.authorization_url
        state_capture = patch.object(
            provider, "authorization_url",
            side_effect=lambda config, state, nonce: (
                issued_states.append(state),
                original_authorization_url(config, state, nonce))[1])
        state_capture.start()
        try:
            start = self._get(client, "/dashboard/login/google")
            self.assertEqual(start.status_code, 302)
            self.assertEqual(len(issued_states), 1)
            issued_state = issued_states[0]
            with client.session_transaction() as state:
                before = dict(state)
            response = self._get(client, "/auth/google/callback?state=" + issued_state
                                 + "&code=synthetic-valid-code")
            return self._observe(bootstrap, "callback_valid_admin",
                                 "/auth/google/callback", response, client, before,
                                 authorization="allow")
        finally:
            state_capture.stop()
            if valid_flow_patch:
                valid_flow_patch.stop()

    def test_invalid_callback_journeys_are_compared_per_observation(self):
        legacy = self._capture("legacy")
        modular = self._capture("modular")
        legacy.append(self._capture_valid_admin_callback("legacy"))
        modular.append(self._capture_valid_admin_callback("modular"))
        comparison = compare_auth_evidence({"cases": legacy}, {"cases": modular})
        self.assertEqual(len(comparison["cases"]), 5)
        self.assertEqual({row["journey"] for row in comparison["cases"]},
                         {"callback_without_login_mode", "callback_missing_state",
                          "callback_tampered_state", "callback_missing_code",
                          "callback_valid_admin"})
        valid = next(row for row in comparison["cases"]
                     if row["journey"] == "callback_valid_admin")
        self.assertEqual(valid["status"], {"legacy": 303, "modular": 303})
        self.assertEqual(valid["route_presence"], "present_both")
        for row in comparison["cases"]:
            self.assertIn(row["route_presence"], {"present_both", "missing_in_one"})
            self.assertEqual(set(row["status"]), {"legacy", "modular"})
            self.assertEqual(set(row["content"]), {"legacy", "modular"})
            self.assertEqual(set(row["csrf_result"]), {"legacy", "modular"})
            self.assertEqual(set(row["session_result"]), {"legacy", "modular"})
        self.assertTrue(all("result" in row and "effects_result" in row
                            for row in comparison["cases"]))

    def test_modular_bootstrap_has_no_callback_when_auth_is_not_composed(self):
        no_auth = create_modular_dashboard_app(
            secret_key="synthetic-oauth-session-key-32-bytes-minimum",
            services=self.fixture.app.extensions["47flare.plugin_manager"].services,
            enabled_plugins=())
        client = no_auth.test_client()
        response = client.get("/auth/google/callback")
        self.assertEqual(response.status_code, 404)
        self.assertFalse(self._route_present(no_auth, "/auth/google/callback"))


if __name__ == "__main__":
    unittest.main()

