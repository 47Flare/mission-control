"""Shared host-side session transitions for the legacy Dashboard and Core.

This module owns no identity store and no expiry policy. A host supplies the
small operations that write its canonical session representation and renewal
policy; Core owns transition ordering and CSRF rotation around them.
"""
from __future__ import annotations

import secrets

from flask import current_app, session

from .contracts import Identity


def write_legacy_identity(identity):
    """Write the canonical signed-session fields after current identity checks."""
    if not isinstance(identity, Identity) or identity.authenticated is not True:
        raise ValueError("authenticated Core identity is required")
    if identity.role == "superadmin":
        if not isinstance(identity.subject_id, str) or not identity.subject_id:
            raise ValueError("administrator subject is required")
        session.clear()
        session.permanent = True
        session["admin_sub"] = identity.subject_id
        return
    if identity.role != "client":
        raise ValueError("unsupported legacy session role")
    import clients
    with clients.connect() as db:
        row = db.execute(
            "SELECT i.id AS identity_id,i.user_id FROM user_identities i "
            "JOIN users u ON u.id=i.user_id AND u.active=1 "
            "WHERE i.provider='google' AND i.subject=?",
            (identity.subject_id,),
        ).fetchone()
    if not row:
        raise ValueError("authorized Google identity is unavailable")
    session.clear()
    session.permanent = True
    session["user_id"] = row["user_id"]
    session["identity_id"] = row["identity_id"]


def renew_legacy_session():
    """Renew only while the canonical legacy identity remains live."""
    from .legacy_adapters import LegacySessionIdentity
    if LegacySessionIdentity().current_identity() is None:
        return False
    session.permanent = True
    session.modified = True
    return True


def legacy_session_lifecycle():
    """Build the shared legacy session service with canonical identity policy."""
    return HostSessionLifecycle(identity_writer=write_legacy_identity,
                                renewer=renew_legacy_session)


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
        try:
            self._identity_writer(identity)
            self.rotate_csrf()
        except Exception:
            session.clear()
            session.update(previous)
            raise

    def renew(self):
        if not callable(self._renewer):
            return False
        previous = dict(session)
        try:
            renewed = self._renewer() is True
            if renewed:
                self.rotate_csrf()
            return renewed
        except Exception:
            session.clear()
            session.update(previous)
            raise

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
