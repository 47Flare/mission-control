"""Optional Google/Authlib protocol adapter, separate from Flask composition.

The host constructs and injects an Authlib remote client. This adapter makes no
network calls until one of its methods is invoked and owns no identity policy.
"""
from __future__ import annotations

from .oauth import VerifiedOAuthIdentity


class AuthlibGoogleProvider:
    """Adapt the existing Authlib remote client to Core's OAuthProvider port."""

    def __init__(self, remote):
        if not callable(getattr(remote, "authorize_redirect", None)):
            raise ValueError("Authlib remote must support authorize_redirect")
        if not callable(getattr(remote, "authorize_access_token", None)):
            raise ValueError("Authlib remote must support authorize_access_token")
        self._remote = remote

    def authorization_url(self, configuration, state, nonce):
        response = self._remote.authorize_redirect(configuration.redirect_uri,
                                                   state=state, nonce=nonce)
        location = getattr(response, "location", None)
        if not isinstance(location, str) or not location:
            raise ValueError("Authlib did not return an authorization URL")
        return location

    def exchange_and_validate(self, code, configuration, nonce):
        # Authlib parses/validates the ID token with the registered discovery
        # metadata and nonce. A userinfo dict alone is never a proof of origin.
        token = self._remote.authorize_access_token()
        if not isinstance(token, dict):
            raise ValueError("Authlib returned an invalid token response")
        claims = token.get("userinfo")
        if not isinstance(token.get("id_token"), str) or not isinstance(claims, dict):
            raise ValueError("Authlib returned no validated identity claims")
        issuer = claims.get("iss")
        subject = claims.get("sub")
        verified_nonce = claims.get("nonce")
        email_verified = claims.get("email_verified")
        if (issuer != configuration.issuer or not isinstance(subject, str) or not subject
                or not isinstance(verified_nonce, str) or verified_nonce != nonce
                or email_verified is not True):
            raise ValueError("Authlib returned invalid identity claims")
        return VerifiedOAuthIdentity(issuer, subject, verified_nonce, True)
