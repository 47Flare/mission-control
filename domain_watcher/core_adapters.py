"""Adapters for the approved Atlas host capabilities used by Domain Watcher."""
from __future__ import annotations


SERVICE_KEY = "domain-watcher.domains"


class CoreAccountDirectoryAdapter:
    """Bind active-account and own-service lookups to Core authorization."""

    def __init__(self, *, identity, client_context, account_directory,
                 account_context, resources):
        self.identity = identity
        self.client_context = client_context
        self.account_directory = account_directory
        self.account_context = account_context
        self.resources = resources

    def list_active(self):
        listing = getattr(self.account_directory, "list_active", None)
        if not callable(listing):
            raise RuntimeError("core account directory unavailable")
        return listing()

    def exists(self, account_id: str) -> bool:
        if not isinstance(account_id, str) or not account_id:
            return False
        if not callable(self.account_context):
            return False
        try:
            return self.account_context(account_id) is not None
        except Exception:
            return False

    def service_id(self, account_id: str, provider_id: str) -> str | None:
        if provider_id != "domain-watcher" or not callable(
                getattr(self.resources, "resolve_service_id", None)):
            return None
        try:
            identity = self.identity.current_identity()
            if identity is None or identity.authenticated is not True:
                return None
            if identity.role == "superadmin":
                if not callable(self.account_context):
                    return None
                context = self.account_context(account_id)
                if context is None:
                    return None
                return self.resources.resolve_service_id(
                    SERVICE_KEY, context=context)
            if not callable(self.client_context):
                return None
            context = self.client_context()
            if context is None or context.access_account_id != account_id:
                return None
            return self.resources.resolve_service_id(
                SERVICE_KEY, permission="domain-watcher:manage")
        except Exception:
            return None
