"""Provider-neutral OAuth callback orchestration for Core hosts.

The provider adapter owns protocol details and secret retrieval. This module
owns one-time state, identity handoff, session transitions, and safe audit
events. It never performs network I/O or stores provider tokens itself.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import secrets
from hmac import compare_digest
from typing import Protocol
from urllib.parse import parse_qs, urlsplit

from flask import session

from .contracts import Identity


class OAuthProvider(Protocol):
    """Trusted adapter; callback must validate signature, audience, issuer and nonce."""

    def authorization_url(self, configuration, state: str, nonce: str) -> str: ...
    def exchange_and_validate(self, code: str, configuration, nonce: str): ...


class OAuthStateStore(Protocol):
    def store(self, state: str, nonce: str) -> None: ...
    def consume(self, state: str) -> str | None: ...


class OAuthIdentityResolver(Protocol):
    def __call__(self, provider_identity: "VerifiedOAuthIdentity") -> Identity | None: ...


class OAuthFlowError(RuntimeError):
    """Sanitized OAuth outcome; contains no provider exception or token data."""

    def __init__(self, code, *, diagnostic_type=None, diagnostic_provider_code=None,
                 diagnostic_reason=None):
        self.code = code
        # These optional fields are deliberately metadata-only. The original
        # exception, description, response body and tokens never cross this
        # boundary.
        self.diagnostic_type = diagnostic_type
        self.diagnostic_provider_code = diagnostic_provider_code
        self.diagnostic_reason = diagnostic_reason
        super().__init__(code)


_SAFE_PROVIDER_CODES = frozenset({
    "access_denied", "invalid_client", "invalid_grant", "invalid_request",
    "invalid_scope", "redirect_uri_mismatch", "server_error",
    "temporarily_unavailable", "unauthorized_client",
})


def _provider_diagnostic(exc):
    """Return bounded diagnostic labels, never exception text or response data."""
    name = type(exc).__name__
    if (not isinstance(name, str) or not name.isascii() or not name.isalnum()
            or len(name) > 64):
        name = "ProviderException"
    value = getattr(exc, "error", None)
    code = value if isinstance(value, str) and value in _SAFE_PROVIDER_CODES else None
    return name, code


@dataclass(frozen=True)
class OAuthConfiguration:
    issuer: str
    client_id: str
    redirect_uri: str
    scopes: tuple[str, ...] = ("openid", "email", "profile")

    def __post_init__(self):
        for name, value in (("issuer", self.issuer), ("redirect_uri", self.redirect_uri)):
            parsed = urlsplit(value) if isinstance(value, str) else None
            if (parsed is None or parsed.scheme != "https" or not parsed.netloc
                    or parsed.username is not None or parsed.password is not None
                    or parsed.fragment):
                raise ValueError("OAuth URLs must be absolute HTTPS URLs")
        if not isinstance(self.client_id, str) or not self.client_id.strip():
            raise ValueError("OAuth client_id is required")
        if (not isinstance(self.scopes, tuple) or not self.scopes
                or any(not isinstance(scope, str) or not scope for scope in self.scopes)):
            raise ValueError("OAuth scopes must be a non-empty tuple")


@dataclass(frozen=True)
class VerifiedOAuthIdentity:
    issuer: str
    subject_id: str
    nonce: str
    email_verified: bool
    audience: tuple[str, ...] = ()
    email: str | None = None
    hosted_domain: str | None = None


class SessionOAuthStateStore:
    """Legacy session store; sequential replay only, not concurrent consumption safe.

    Keep this adapter for compatibility tests only. Operational callback flows
    must inject a server-side store whose consume operation is atomic.
    """

    KEY = "_core_oauth_pending"

    def __init__(self, *, clock=None, max_age_seconds=300):
        if type(max_age_seconds) is not int or not 30 <= max_age_seconds <= 3600:
            raise ValueError("OAuth state lifetime must be between 30 and 3600 seconds")
        self._clock = clock or (lambda: datetime.now(timezone.utc).timestamp())
        self.max_age_seconds = max_age_seconds

    def store(self, state, nonce):
        if (not isinstance(state, str) or not 32 <= len(state) <= 512
                or not isinstance(nonce, str) or not 32 <= len(nonce) <= 512):
            raise ValueError("OAuth state and nonce must be bounded random strings")
        session[self.KEY] = {
            "state_hash": sha256(state.encode("utf-8")).hexdigest(),
            "nonce": nonce,
            "issued_at": self._clock(),
        }

    def discard(self, state):
        record = session.get(self.KEY)
        if not isinstance(record, dict) or not isinstance(state, str):
            return False
        expected = record.get("state_hash")
        supplied = sha256(state.encode("utf-8")).hexdigest()
        if isinstance(expected, str) and compare_digest(expected, supplied):
            session.pop(self.KEY, None)
            return True
        return False

    def consume(self, state):
        record = session.pop(self.KEY, None)
        if (not isinstance(record, dict) or not isinstance(state, str)
                or not 32 <= len(state) <= 512):
            return None
        expected = record.get("state_hash")
        nonce = record.get("nonce")
        issued_at = record.get("issued_at")
        supplied = sha256(state.encode("utf-8")).hexdigest()
        age = self._clock() - issued_at if type(issued_at) in (int, float) else None
        if (not isinstance(expected, str) or not compare_digest(expected, supplied)
                or not isinstance(nonce, str) or not 32 <= len(nonce) <= 512 or age is None
                or age < 0 or age > self.max_age_seconds):
            return None
        return nonce


class CoreOAuthFlow:
    """Coordinate an injected provider, Core identity resolver, sessions and audit."""

    def __init__(self, *, configuration, provider, identity_resolver,
                 state_store, sessions, identity_service, audit):
        self.configuration = configuration
        self.provider = provider
        self.identity_resolver = identity_resolver
        self.state_store = state_store
        self.sessions = sessions
        self.identity_service = identity_service
        self.audit = audit

    def _audit(self, event, fields):
        self.audit.emit(event, fields)

    @staticmethod
    def _actor_hash(identity):
        if identity is None or not getattr(identity, "subject_id", None):
            return "anonymous"
        return sha256(identity.subject_id.encode("utf-8")).hexdigest()

    def start(self):
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        try:
            self.state_store.store(state, nonce)
        except Exception as exc:
            self._audit("auth.oauth_failed", {
                "stage": "state_store", "reason": "state_store_unavailable",
                "error_type": type(exc).__name__,
            })
            raise OAuthFlowError("state_store_unavailable") from None
        try:
            url = self.provider.authorization_url(self.configuration, state, nonce)
            parsed = urlsplit(url) if isinstance(url, str) else None
            if parsed is None or parsed.scheme != "https" or not parsed.netloc:
                raise OAuthFlowError("invalid_authorization_url")
            provider_states = parse_qs(parsed.query, keep_blank_values=True).get("state", [])
            if (len(provider_states) != 1
                    or not compare_digest(provider_states[0], state)):
                raise OAuthFlowError("authorization_state_mismatch")
        except OAuthFlowError as exc:
            self._discard_state(state)
            self._audit("auth.oauth_failed", {"stage": "start", "reason": exc.code})
            raise
        except Exception as exc:
            self._discard_state(state)
            error_type, provider_code = _provider_diagnostic(exc)
            self._audit("auth.oauth_failed", {
                "stage": "start", "reason": "provider_error",
                "error_type": error_type,
                "provider_code": provider_code or "unspecified",
            })
            raise OAuthFlowError("provider_error", diagnostic_type=error_type,
                                 diagnostic_provider_code=provider_code) from None
        self._audit("auth.oauth_started", {"result": "pending"})
        return url

    def _discard_state(self, state):
        discard = getattr(self.state_store, "discard", None)
        if callable(discard):
            try:
                discard(state)
            except Exception:
                pass
            return
        key = getattr(self.state_store, "KEY", None)
        if isinstance(key, str):
            session.pop(key, None)

    def verify_callback(self, *, state, code):
        """Consume and validate provider state/claims without resolving or logging in."""
        state_failure = None
        try:
            consume_diagnostic = getattr(self.state_store, "consume_diagnostic", None)
            if callable(consume_diagnostic):
                result = consume_diagnostic(state)
                nonce = result.nonce if result.consumed else None
                state_failure = result.reason
            else:
                nonce = self.state_store.consume(state)
        except Exception as exc:
            self._audit("auth.oauth_failed", {
                "stage": "state_store", "reason": "state_store_unavailable",
                "error_type": type(exc).__name__,
            })
            raise OAuthFlowError("state_store_unavailable") from None
        if nonce is None:
            safe_reasons = {
                "invalid_state_format", "session_binding_missing", "state_not_found",
                "state_expired", "binding_mismatch", "invalid_nonce",
            }
            fields = {"stage": "callback", "reason": "invalid_state"}
            if state_failure in safe_reasons:
                fields["state_failure"] = state_failure
            self._audit("auth.oauth_failed", fields)
            raise OAuthFlowError("invalid_state",
                                 diagnostic_reason=state_failure if state_failure in safe_reasons
                                 else None)
        if not isinstance(code, str) or not code or len(code) > 4096:
            self._audit("auth.oauth_failed", {"stage": "callback", "reason": "invalid_code"})
            raise OAuthFlowError("invalid_code")
        try:
            provider_identity = self.provider.exchange_and_validate(
                code, self.configuration, nonce)
        except Exception as exc:
            error_type, provider_code = _provider_diagnostic(exc)
            self._audit("auth.oauth_failed", {
                "stage": "provider", "reason": "provider_error",
                "error_type": error_type,
                "provider_code": provider_code or "unspecified",
            })
            raise OAuthFlowError("provider_error", diagnostic_type=error_type,
                                 diagnostic_provider_code=provider_code) from None
        if (not isinstance(provider_identity, VerifiedOAuthIdentity)
                or provider_identity.issuer != self.configuration.issuer
                or provider_identity.email_verified is not True
                or not isinstance(provider_identity.audience, tuple)
                or self.configuration.client_id not in provider_identity.audience
                or not isinstance(provider_identity.subject_id, str)
                or not provider_identity.subject_id
                or not isinstance(provider_identity.nonce, str)
                or not compare_digest(provider_identity.nonce, nonce)):
            self._audit("auth.oauth_failed", {
                "stage": "identity_validation", "reason": "invalid_identity"})
            raise OAuthFlowError("invalid_identity")
        return provider_identity

    def callback(self, *, state, code):
        provider_identity = self.verify_callback(state=state, code=code)
        try:
            identity = self.identity_resolver(provider_identity)
        except Exception as exc:
            self._audit("auth.oauth_failed", {
                "stage": "identity_resolution", "reason": "identity_service_unavailable",
                "error_type": type(exc).__name__,
            })
            raise OAuthFlowError("identity_service_unavailable") from None
        if (not isinstance(identity, Identity) or identity.authenticated is not True
                or identity.subject_id != provider_identity.subject_id
                or identity.role not in {"superadmin", "client"}):
            self._audit("auth.oauth_failed", {
                "stage": "identity_resolution", "reason": "identity_not_authorized"})
            raise OAuthFlowError("identity_not_authorized")
        try:
            self.sessions.establish(identity)
            self._audit("auth.login", {
                "actor_hash": self._actor_hash(identity),
                "role": identity.role,
                "result": "authenticated",
            })
        except Exception:
            self.sessions.invalidate()
            self._audit("auth.oauth_failed", {
                "stage": "session", "reason": "session_unavailable"})
            raise OAuthFlowError("session_unavailable") from None
        return identity

    def logout(self):
        identity = self.identity_service.current_identity()
        self.sessions.invalidate()
        self._audit("auth.logout", {
            "actor_hash": self._actor_hash(identity), "result": "logged_out"})

    def renew(self):
        identity = self.identity_service.current_identity()
        renewed = self.sessions.renew()
        self._audit("auth.session_renewed", {
            "actor_hash": self._actor_hash(identity),
            "result": "renewed" if renewed else "denied",
        })
        return renewed

    def expire(self):
        identity = self.identity_service.current_identity()
        self.sessions.expire()
        self._audit("auth.session_expired", {
            "actor_hash": self._actor_hash(identity), "result": "expired"})
