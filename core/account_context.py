"""Authorized Superadmin-to-account context resolution for Core adapters."""
from __future__ import annotations

import re

from .contracts import AuthorizationRequest, ClientContext


_ACCOUNT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")


class SuperadminAccountContextResolver:
    """Resolve an active account only for the current, authorized Superadmin.

    A browser-supplied account ID is merely a lookup key. The resolver checks
    the live identity, active account state, and Core's admin account-view
    authorization before returning a context suitable for an operation.
    """

    def __init__(self, identity_service, authorization, account_is_active):
        if (not callable(getattr(identity_service, "current_identity", None))
                or not callable(getattr(authorization, "authorize", None))
                or not callable(account_is_active)):
            raise ValueError("superadmin_account_context_dependencies_required")
        self._identity_service = identity_service
        self._authorization = authorization
        self._account_is_active = account_is_active

    def __call__(self, account_id: str) -> ClientContext | None:
        if not isinstance(account_id, str) or _ACCOUNT_ID.fullmatch(account_id) is None:
            return None
        identity = self._identity_service.current_identity()
        if (identity is None or identity.authenticated is not True
                or identity.role != "superadmin"):
            return None
        try:
            if self._account_is_active(account_id) is not True:
                return None
            context = ClientContext(account_id, account_id, delegated=True)
            decision = self._authorization.authorize(AuthorizationRequest(
                identity=identity,
                permission="admin:accounts:view",
                client=context,
                resource_id=account_id,
                resource_type="account",
            ))
            return context if getattr(decision, "allowed", False) is True else None
        except Exception:
            return None
