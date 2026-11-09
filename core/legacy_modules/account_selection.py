"""Core account-selection port backed by the existing ``clients`` authority.

The adapter has no database access of its own. User IDs come only from the
current signed-in session through ``clients.current_user``; submitted account
IDs select a context returned by the same authority and are revalidated before
and after the session transition.
"""
from __future__ import annotations

from typing import Protocol, Sequence

from flask import abort


class AccountSelectionPort(Protocol):
    """Structural contract consumed by ``core.auth_routes``."""

    def contexts(self) -> Sequence[dict]: ...
    def current_context(self) -> dict | None: ...
    def select(self, context_client_id: str, access_client_id: str) -> dict: ...


class LegacyAccountSelection:
    """Adapt ``clients.py`` account selection to the Core auth route contract."""

    def __init__(self, authority=None):
        # Injection keeps the adapter independently testable. Production hosts
        # use the canonical clients module and never provide a second store.
        self._authority = authority

    @property
    def authority(self):
        if self._authority is None:
            import clients
            return clients
        return self._authority

    @staticmethod
    def _public_context(row):
        if not isinstance(row, dict):
            try:
                row = dict(row)
            except (TypeError, ValueError):
                return None
        context_id = row.get("context_client_id")
        access_id = row.get("access_client_id")
        if (not isinstance(context_id, str) or not context_id
                or not isinstance(access_id, str) or not access_id):
            return None
        return {
            "context_client_id": context_id,
            "access_client_id": access_id,
            "name": str(row.get("name") or ""),
            "access_name": str(row.get("access_name") or ""),
            "delegated": bool(row.get("delegated")),
        }

    def _active_user(self):
        user = self.authority.current_user()
        if not user:
            abort(403)
        user = dict(user)
        if not user.get("id") or user.get("active") != 1:
            abort(403)
        return user

    def _contexts_for(self, user):
        # user_contexts is the one authority that resolves active memberships,
        # active accounts, explicit grants and one-hop delegations.
        rows = self.authority.user_contexts(user["id"])
        if not isinstance(rows, (list, tuple)):
            abort(403)
        contexts = [context for row in rows
                    if (context := self._public_context(row)) is not None]
        return contexts

    def contexts(self) -> Sequence[dict]:
        user = self._active_user()
        return self._contexts_for(user)

    def current_context(self) -> dict | None:
        user = self._active_user()
        current = self.authority.current_account_context(required=False)
        if current is None:
            return None
        if str(current.get("user_id")) != str(user["id"]):
            abort(403)
        client = current.get("client")
        context_id = client["id"] if client else None
        access_id = current.get("access_client_id")
        return next((item for item in self._contexts_for(user)
                     if item["context_client_id"] == context_id
                     and item["access_client_id"] == access_id), None)

    def select(self, context_client_id: str, access_client_id: str) -> dict:
        if (not isinstance(context_client_id, str) or not context_client_id
                or not isinstance(access_client_id, str) or not access_client_id):
            abort(403)
        user = self._active_user()
        candidate = next((item for item in self._contexts_for(user)
                          if item["context_client_id"] == context_client_id
                          and item["access_client_id"] == access_client_id), None)
        if candidate is None:
            abort(403)

        # The authority rechecks the current session's user, membership and
        # active owner before changing its selector and rotating CSRF as needed.
        self.authority.set_user_context(
            user["id"], context_client_id, access_client_id)
        current = self.authority.current_account_context(required=False)
        client = current.get("client") if current else None
        if (current is None or str(current.get("user_id")) != str(user["id"])
                or not client or client["id"] != context_client_id
                or current.get("access_client_id") != access_client_id):
            abort(403)
        fresh = next((item for item in self._contexts_for(user)
                      if item["context_client_id"] == context_client_id
                      and item["access_client_id"] == access_client_id), None)
        if fresh is None:
            abort(403)
        return fresh
