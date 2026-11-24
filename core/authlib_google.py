"""Optional Google/Authlib protocol adapter, separate from Flask composition.

The host constructs and injects an Authlib remote client. This adapter makes no
network calls until one of its methods is invoked and owns no identity policy.
"""
from __future__ import annotations

from flask import request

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
                                                   state=state, nonce=nonce,
                                                   prompt="select_account")
        location = getattr(response, "location", None)
        if not isinstance(location, str) or not location:
            raise ValueError("Authlib did not return an authorization URL")
        return location

    def exchange_and_validate(self, code, configuration, nonce):
        # Authlib parses/validates the ID token with the registered discovery
        # metadata and nonce. A userinfo dict alone is never a proof of origin.
        # Authlib's Flask client reads the authorization code from the current
        # request itself. Check that it is the same code validated by Core,
        # then do not pass it again as a keyword (which duplicates the
        # request-derived ``code`` in Authlib 1.9.x).
        if request.method != "GET" or request.args.get("code") != code:
            raise ValueError("authorization code does not match callback request")
        token = self._remote.authorize_access_token(
            claims_options={
                "iss": {"essential": True, "value": configuration.issuer},
                "aud": {"essential": True, "value": configuration.client_id},
            },
        )
        if not isinstance(token, dict):
            raise ValueError("Authlib returned an invalid token response")
        claims = token.get("userinfo")
        if not isinstance(token.get("id_token"), str) or not isinstance(claims, dict):
            raise ValueError("Authlib returned no validated identity claims")
        issuer = claims.get("iss")
        subject = claims.get("sub")
        verified_nonce = claims.get("nonce")
        email_verified = claims.get("email_verified")
        raw_audience = claims.get("aud")
        audience = (raw_audience,) if isinstance(raw_audience, str) else raw_audience
        if (issuer != configuration.issuer or not isinstance(subject, str) or not subject
                or not isinstance(verified_nonce, str) or verified_nonce != nonce
                or email_verified is not True or not isinstance(audience, (tuple, list))
                or configuration.client_id not in audience
                or any(not isinstance(value, str) or not value for value in audience)):
            raise ValueError("Authlib returned invalid identity claims")
        email = claims.get("email")
        hosted_domain = claims.get("hd")
        if email is not None and not isinstance(email, str):
            raise ValueError("Authlib returned invalid email claim")
        if hosted_domain is not None and not isinstance(hosted_domain, str):
            raise ValueError("Authlib returned invalid hosted-domain claim")
        return VerifiedOAuthIdentity(issuer, subject, verified_nonce, True,
                                     tuple(audience), email, hosted_domain)

