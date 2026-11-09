"""Host-side resolution through the existing Mission Control identity authority."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

from flask import session

from .contracts import Identity
from .oauth import VerifiedOAuthIdentity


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
