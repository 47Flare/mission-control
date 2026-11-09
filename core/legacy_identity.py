"""Host-side resolution through the existing Mission Control identity authority."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

from flask import session

from .contracts import Identity
from .oauth import CoreOAuthFlow, OAuthConfiguration, VerifiedOAuthIdentity


def build_legacy_oauth_flow(*, core_services, provider, client_id, redirect_uri,
                            issuer="https://accounts.google.com", scopes=("openid", "email"),
                            admin_email, admin_subject_path, client_binder=None,
                            state_store=None):
    """Compose legacy OAuth from host-supplied provider and Core services.

    This keeps Flask/Authlib registration in the host while making the OAuth
    service graph reusable by hosts that inject the same Core contracts.
    Operational hosts must provide the existing OAuth state store explicitly;
    no alternate or session-backed store is selected here.
    """
    if core_services is None:
        raise ValueError("Core services are required for legacy OAuth")
    sessions = getattr(core_services, "sessions", None)
    identity = getattr(core_services, "identity", None)
    audit = getattr(core_services, "audit", None)
    if not all(callable(getattr(sessions, name, None)) for name in
               ("establish", "invalidate", "renew", "expire")):
        raise ValueError("Core session lifecycle is unavailable")
    if not callable(getattr(identity, "current_identity", None)):
        raise ValueError("Core identity service is unavailable")
    if not callable(getattr(audit, "emit", None)):
        raise ValueError("Core audit sink is unavailable")
    if not callable(getattr(provider, "authorization_url", None)) or not callable(
            getattr(provider, "exchange_and_validate", None)):
        raise ValueError("OAuth provider contract is incomplete")
    if state_store is None or not all(callable(getattr(state_store, name, None))
                                      for name in ("store", "consume")):
        raise ValueError("OAuth state store must be injected")
    configuration = OAuthConfiguration(
        issuer=issuer, client_id=client_id, redirect_uri=redirect_uri,
        scopes=tuple(scopes),
    )
    return CoreOAuthFlow(
        configuration=configuration,
        provider=provider,
        identity_resolver=LegacyGoogleIdentityResolver(
            admin_email=admin_email,
            admin_subject_path=admin_subject_path,
            client_binder=client_binder,
        ),
        state_store=state_store,
        sessions=sessions,
        identity_service=identity,
        audit=audit,
    )


class LegacyGoogleIdentityResolver:
    """Resolve verified Google claims using the existing client/admin policies."""

    def __init__(self, *, admin_email, admin_subject_path, client_binder=None):
        self.admin_email = admin_email
        self.admin_subject_path = admin_subject_path
        self.client_binder = client_binder

    def __call__(self, verified: VerifiedOAuthIdentity) -> Identity | None:
        if not isinstance(verified, VerifiedOAuthIdentity):
            return None
        if (verified.email_verified is not True or not verified.email
                or not verified.subject_id):
            return None
        mode = session.get("login_mode")
        if mode == "client":
            binder = self.client_binder
            if binder is None:
                import clients
                binder = clients.bind_google
            bound = binder({
                "sub": verified.subject_id,
                "email": verified.email,
                "email_verified": True,
                "hd": verified.hosted_domain or "",
            })
            if not isinstance(bound, dict) or not bound.get("user_id"):
                return None
            return Identity(verified.subject_id, None, "client")

        if mode != "admin":
            return None
        allowed_email = (self.admin_email() if callable(self.admin_email)
                         else self.admin_email)
        if not allowed_email or verified.email != allowed_email:
            return None
        subject = verified.subject_id
        subject_path = Path(self.admin_subject_path() if callable(self.admin_subject_path)
                            else self.admin_subject_path)
        try:
            with subject_path.open("x", encoding="utf-8") as stream:
                stream.write(subject)
            subject_path.chmod(0o600)
        except FileExistsError:
            existing = subject_path.read_text(encoding="utf-8")
            if not secrets.compare_digest(existing, subject):
                return None
        return Identity(subject, None, "superadmin")
