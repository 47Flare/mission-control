"""Shared host-side session transitions for the legacy Dashboard and Core.

This module owns no identity store and no expiry policy. A host supplies the
small operations that write its canonical session representation and renewal
policy; Core owns transition ordering and CSRF rotation around them.
"""
from __future__ import annotations

import secrets

from flask import current_app, session


class HostSessionLifecycle:
    """Apply explicit session transitions using the host's existing authority."""

    def __init__(self, *, identity_writer, renewer=None):
        if not callable(identity_writer):
            raise ValueError("a host identity writer is required")
        if renewer is not None and not callable(renewer):
            raise ValueError("session renewer must be callable")
        self._identity_writer = identity_writer
        self._renewer = renewer

    def establish(self, identity):
        previous = dict(session)
        was_permanent = session.permanent
        try:
            self._identity_writer(identity)
            self.rotate_csrf()
        except Exception:
            session.clear()
            session.update(previous)
            session.permanent = was_permanent
            raise

    def renew(self):
        if not callable(self._renewer):
            return False
        renewed = self._renewer() is True
        if renewed:
            self.rotate_csrf()
        return renewed

    def expire(self):
        self.invalidate()

    def rotate_csrf(self):
        protector = current_app.extensions.get("47flare.csrf")
        rotate = getattr(protector, "rotate", None)
        if callable(rotate):
            return rotate()
        value = secrets.token_urlsafe(32)
        session["csrf"] = value
        return value

    def invalidate(self):
        session.clear()
        self.rotate_csrf()
