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

    def exchange_and_validate(self, code, _configuration, nonce):
        # Authlib performs its established token exchange and ID-token checks;
        # CoreOAuthFlow subsequently checks issuer, nonce and verified identity.
        token = self._remote.authorize_access_token(code=code)
        if not isinstance(token, dict):
            raise ValueError("Authlib returned an invalid token response")
        userinfo = token.get("userinfo")
        if not isinstance(userinfo, dict):
            raise ValueError("Authlib returned no validated userinfo")
        return VerifiedOAuthIdentity(
            issuer=userinfo.get("iss"),
            subject_id=userinfo.get("sub"),
            nonce=userinfo.get("nonce"),
            email_verified=userinfo.get("email_verified") is True,
        )
