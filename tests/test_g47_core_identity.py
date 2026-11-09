"""G47 Forge tests for the injected legacy OAuth/Core composition boundary."""
from __future__ import annotations

import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from core.authlib_google import AuthlibGoogleProvider
from core.contracts import Identity
from core.legacy_identity import build_legacy_oauth_flow
from core.oauth import CoreOAuthFlow, OAuthConfiguration
from core.oauth_lab import SQLiteLabOAuthStateStore


class G47CoreIdentityTests(unittest.TestCase):
    def setUp(self):
        self.sessions = SimpleNamespace(
            establish=Mock(), invalidate=Mock(), renew=Mock(return_value=True),
            expire=Mock())
        self.identity = SimpleNamespace(current_identity=Mock(return_value=None))
        self.audit = SimpleNamespace(emit=Mock())
        self.services = SimpleNamespace(sessions=self.sessions,
                                        identity=self.identity, audit=self.audit)
        self.provider = SimpleNamespace(
            authorization_url=Mock(return_value="https://provider.invalid/authorize"),
            exchange_and_validate=Mock())
        self._temporary = tempfile.TemporaryDirectory(prefix="g47-oauth-state-")
        self.addCleanup(self._temporary.cleanup)
        root = Path(self._temporary.name)
        self.state_store = SQLiteLabOAuthStateStore(
            "oauth-state.sqlite", lab_root=root, max_age_seconds=300)

    def build(self, **overrides):
        options = dict(
            core_services=self.services,
            provider=self.provider,
            client_id="synthetic-client",
            redirect_uri="https://dashboard.invalid/auth/callback",
            issuer="https://issuer.invalid",
            scopes=("openid", "email"),
            admin_email="admin@example.test",
            admin_subject_path="synthetic-admin-subject",
            state_store=self.state_store,
        )
        options.update(overrides)
        return build_legacy_oauth_flow(**options)

    def test_factory_uses_injected_core_services_provider_and_state_store(self):
        flow = self.build()
        self.assertIsInstance(flow, CoreOAuthFlow)
        self.assertIs(flow.sessions, self.sessions)
        self.assertIs(flow.identity_service, self.identity)
        self.assertIs(flow.audit, self.audit)
        self.assertIs(flow.provider, self.provider)
        self.assertIs(flow.state_store, self.state_store)
        self.assertEqual(flow.configuration, OAuthConfiguration(
            "https://issuer.invalid", "synthetic-client",
            "https://dashboard.invalid/auth/callback", ("openid", "email")))

    def test_lab_composition_consumes_state_once_from_server_side_store(self):
        flow = self.build()
        state = "s" * 32
        nonce = "n" * 32
        flow.state_store.store(state, nonce)
        self.assertEqual(flow.state_store.consume(state), nonce)
        self.assertIsNone(flow.state_store.consume(state))

    def test_factory_rejects_missing_state_store_without_fallback(self):
        with self.assertRaisesRegex(ValueError, "state store must be injected"):
            self.build(state_store=None)

    def test_factory_rejects_incomplete_core_lifecycle(self):
        services = SimpleNamespace(sessions=SimpleNamespace(invalidate=Mock()),
                                   identity=self.identity, audit=self.audit)
        with self.assertRaisesRegex(ValueError, "session lifecycle is unavailable"):
            self.build(core_services=services)

    def test_factory_rejects_incomplete_provider(self):
        with self.assertRaisesRegex(ValueError, "provider contract is incomplete"):
            self.build(provider=SimpleNamespace(authorization_url=Mock()))

    def test_authlib_provider_adapter_can_be_injected_without_network(self):
        # The real adapter validates Authlib method names and makes no request
        # during construction; a local fake remote is sufficient here.
        class FakeRemote:
            def authorize_redirect(self, *_args, **_kwargs):
                return SimpleNamespace(location="https://provider.invalid/authorize")

            def authorize_access_token(self, **_kwargs):
                return {"id_token": "synthetic", "userinfo": {
                    "iss": "https://issuer.invalid", "sub": "synthetic-subject",
                    "nonce": "n" * 32, "email_verified": True,
                    "aud": "synthetic-client"}}

        adapter = AuthlibGoogleProvider(FakeRemote())
        self.assertEqual(adapter.authorization_url(
            OAuthConfiguration("https://issuer.invalid", "synthetic-client",
                               "https://dashboard.invalid/auth/callback"),
            "s" * 32, "n" * 32), "https://provider.invalid/authorize")
        verified = adapter.exchange_and_validate(
            "synthetic-code",
            OAuthConfiguration("https://issuer.invalid", "synthetic-client",
                               "https://dashboard.invalid/auth/callback"),
            "n" * 32)
        self.assertEqual(verified.subject_id, "synthetic-subject")
        self.assertEqual(verified.audience, ("synthetic-client",))


if __name__ == "__main__":
    unittest.main()
