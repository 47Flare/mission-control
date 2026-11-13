"""Authorized minimal directory of active accounts for plugin administration."""
from __future__ import annotations

from .contracts import AuthorizationRequest


class SuperadminAccountDirectory:
    def __init__(self, identity_service, authorization, list_active_accounts):
        if (not callable(getattr(identity_service, "current_identity", None))
                or not callable(getattr(authorization, "authorize", None))
                or not callable(list_active_accounts)):
            raise ValueError("superadmin_account_directory_dependencies_required")
        self._identity_service = identity_service
        self._authorization = authorization
        self._list_active_accounts = list_active_accounts

    def for_plugin(self, plugin_id):
        if not isinstance(plugin_id, str) or not plugin_id:
            raise ValueError("plugin_id_required")
        return _ScopedAccountDirectory(self, plugin_id)


class _ScopedAccountDirectory:
    def __init__(self, directory, plugin_id):
        self._directory = directory
        self._plugin_id = plugin_id

    def list_active(self):
        directory = self._directory
        identity = directory._identity_service.current_identity()
        if (identity is None or identity.authenticated is not True
                or identity.role != "superadmin"):
            raise PermissionError("superadmin_required")
        decision = directory._authorization.authorize(AuthorizationRequest(
            identity=identity, permission="admin:accounts:view"))
        if getattr(decision, "allowed", False) is not True:
            raise PermissionError("account_directory_forbidden")
        rows = directory._list_active_accounts()
        return tuple({"id": row["id"], "name": row["name"]} for row in rows)
