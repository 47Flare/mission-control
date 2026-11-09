"""Contracts for shared host lifecycle and the injected Authlib provider."""
import unittest
from urllib.parse import parse_qs, urlsplit

from flask import Flask, redirect, session

from core.authlib_google import AuthlibGoogleProvider
from core.contracts import Identity
from core.oauth import (CoreOAuthFlow, OAuthConfiguration, OAuthFlowError, SessionOAuthStateStore,
                        VerifiedOAuthIdentity)
from core.session_lifecycle import HostSessionLifecycle


class _Remote:
    def __init__(self):
        self.calls = []

    def authorize_redirect(self, uri, **kwargs):
        self.calls.append(("start", uri, kwargs))
        return redirect("https://provider.invalid/auth?state=" + kwargs["state"])

    def authorize_access_token(self, **kwargs):
        self.calls.append(("callback", kwargs))
        return {"userinfo": {"iss": "https://issuer.invalid", "sub": "synthetic-user",
                              "nonce": self.nonce, "email_verified": True}}


class _UntrustedMappingProvider:
    def authorization_url(self, _configuration, state, _nonce):
        return "https://provider.invalid/auth?state=" + state

    def exchange_and_validate(self, _code, _configuration, _nonce):
        return {"iss": "https://issuer.invalid", "sub": "synthetic-user",
                "nonce": "synthetic-nonce", "email_verified": True}


class CoreHostAdapterTests(unittest.TestCase):
    def test_host_lifecycle_writes_canonical_identity_and_rotates_csrf(self):
        app = Flask("synthetic-host-lifecycle")
        app.secret_key = "synthetic-host-lifecycle-key-at-least-32-bytes"

        def write(identity):
            session.clear()
            session["admin_sub" if identity.role == "superadmin" else "user_id"] = identity.subject_id

        lifecycle = HostSessionLifecycle(identity_writer=write)
        with app.test_request_context("/"):
            session["csrf"] = "old"
            lifecycle.establish(Identity("synthetic-admin", None, "superadmin"))
            self.assertEqual(session["admin_sub"], "synthetic-admin")
            self.assertNotEqual(session["csrf"], "old")
            lifecycle.invalidate()
            self.assertNotIn("admin_sub", session)
            self.assertTrue(session["csrf"])

    def test_establish_restores_session_when_host_writer_fails(self):
        app = Flask("synthetic-host-lifecycle-failure")
        app.secret_key = "synthetic-host-lifecycle-key-at-least-32-bytes"
        lifecycle = HostSessionLifecycle(identity_writer=lambda _identity: (_ for _ in ()).throw(
            RuntimeError("synthetic failure")))
        with app.test_request_context("/"):
            session.update(user_id="before", csrf="synthetic-csrf")
            with self.assertRaises(RuntimeError):
                lifecycle.establish(Identity("after", None, "client"))
            self.assertEqual(session.get("user_id"), "before")
            self.assertEqual(session.get("csrf"), "synthetic-csrf")

    def test_injected_authlib_adapter_runs_only_synthetic_protocol_calls(self):
        remote = _Remote()
        provider = AuthlibGoogleProvider(remote)
        self.assertEqual(remote.calls, [])
        app = Flask("synthetic-authlib-adapter")
        app.secret_key = "synthetic-host-lifecycle-key-at-least-32-bytes"
        lifecycle = HostSessionLifecycle(identity_writer=lambda identity: session.update(
            user_id=identity.subject_id))
        remote.nonce = None
        config = OAuthConfiguration("https://issuer.invalid", "synthetic-client",
                                    "https://dashboard.invalid/callback")
        flow = CoreOAuthFlow(
            configuration=config,
            provider=provider,
            identity_resolver=lambda verified: Identity(verified.subject_id, None, "client"),
            state_store=SessionOAuthStateStore(), sessions=lifecycle,
            identity_service=type("IdentityService", (), {"current_identity": lambda _self: None})(),
            audit=type("Audit", (), {"emit": lambda *_args: None})(),
        )
        with app.test_request_context("/"):
            url = flow.start()
            state = parse_qs(urlsplit(url).query)["state"][0]
            remote.nonce = session[SessionOAuthStateStore.KEY]["nonce"]
            identity = flow.callback(state=state, code="synthetic-code")
            self.assertEqual(identity.subject_id, "synthetic-user")
            self.assertEqual(session["user_id"], "synthetic-user")
        self.assertEqual([item[0] for item in remote.calls], ["start", "callback"])

    def test_authlib_adapter_rejects_invalid_remote_shape(self):
        with self.assertRaisesRegex(ValueError, "authorize_redirect"):
            AuthlibGoogleProvider(object())

    def test_core_rejects_untyped_provider_mapping_as_unverified_identity(self):
        app = Flask("synthetic-untrusted-provider")
        app.secret_key = "synthetic-host-lifecycle-key-at-least-32-bytes"
        resolved = []
        flow = CoreOAuthFlow(
            configuration=OAuthConfiguration("https://issuer.invalid", "synthetic-client",
                                             "https://dashboard.invalid/callback"),
            provider=_UntrustedMappingProvider(),
            identity_resolver=lambda identity: resolved.append(identity),
            state_store=SessionOAuthStateStore(),
            sessions=HostSessionLifecycle(identity_writer=lambda _identity: None),
            identity_service=type("IdentityService", (), {"current_identity": lambda _self: None})(),
            audit=type("Audit", (), {"emit": lambda *_args: None})(),
        )
        with app.test_request_context("/"):
            url = flow.start()
            state = parse_qs(urlsplit(url).query)["state"][0]
            with self.assertRaisesRegex(OAuthFlowError, "invalid_identity"):
                flow.callback(state=state, code="synthetic-code")
        self.assertEqual(resolved, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
