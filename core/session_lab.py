"""Synthetic, process-local Flask session lifecycle for Core contract tests.

This adapter is never selected by the legacy or modular application factory.
It stores no users, credentials, provider tokens, or operational session data.
"""
from __future__ import annotations

import secrets
import time

from flask import current_app, session

from .contracts import Identity


class SyntheticSessionLifecycle:
    """Signed-cookie session lifecycle with explicit expiry and revocation."""

    IDENTITY_KEY = "_core_lab_identity"
    EXPIRY_KEY = "_core_lab_expires_at"

    def __init__(self, *, ttl_seconds=900, clock=None):
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 86400:
            raise ValueError("synthetic session ttl must be between 1 and 86400 seconds")
        self.ttl_seconds = ttl_seconds
        self._clock = clock or time.time
        self._revoked_subjects = set()

    def current_identity(self):
        raw = session.get(self.IDENTITY_KEY)
        expires_at = session.get(self.EXPIRY_KEY)
        if not isinstance(raw, dict) or type(expires_at) not in (float, int):
            return None
        if self._clock() >= expires_at:
            self.expire()
            return None
        subject = raw.get("subject_id")
        account = raw.get("account_id")
        role = raw.get("role")
        if (not isinstance(subject, str) or not 1 <= len(subject) <= 255
                or (account is not None
                    and (not isinstance(account, str) or not 1 <= len(account) <= 255))
                or role not in {"superadmin", "client"}
                or subject in self._revoked_subjects):
            self.invalidate()
            return None
        try:
            return Identity(
                subject_id=subject,
                account_id=account,
                role=role,
                authenticated=True,
            )
        except (TypeError, ValueError):
            self.invalidate()
            return None

    def establish(self, identity):
        if (not isinstance(identity, Identity) or identity.authenticated is not True
                or not isinstance(identity.subject_id, str)
                or not 1 <= len(identity.subject_id) <= 255
                or identity.role not in {"superadmin", "client"}
                or (identity.account_id is not None and (
                    not isinstance(identity.account_id, str)
                    or not 1 <= len(identity.account_id) <= 255))):
            raise ValueError("invalid synthetic identity")
        session.clear()
        session.permanent = True
        session[self.IDENTITY_KEY] = {
            "subject_id": identity.subject_id,
            "account_id": identity.account_id,
            "role": identity.role,
        }
        session[self.EXPIRY_KEY] = self._clock() + self.ttl_seconds
        self.rotate_csrf()

    def rotate_csrf(self):
        protector = current_app.extensions.get("47flare.csrf")
        rotate = getattr(protector, "rotate", None)
        if callable(rotate):
            return rotate()
        token = secrets.token_urlsafe(32)
        session["csrf"] = token
        return token

    def renew(self):
        identity = self.current_identity()
        if identity is None:
            return False
        session[self.EXPIRY_KEY] = self._clock() + self.ttl_seconds
        self.rotate_csrf()
        return True

    def expire(self):
        self.invalidate()

    def invalidate(self):
        session.clear()
        self.rotate_csrf()

    def revoke(self, subject_id):
        if not isinstance(subject_id, str) or not subject_id:
            raise ValueError("synthetic subject is required")
        self._revoked_subjects.add(subject_id)
