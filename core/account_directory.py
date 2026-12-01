"""Authorized account resolution for approved Core plugins."""
from __future__ import annotations

from .contracts import AuthorizationRequest, ClientContext


class SuperadminAccountDirectory:
    """Host provider; PluginManager binds it to one plugin and its permissions."""

    def __init__(self, identity_service, authorization, list_active_accounts,
                 *, resolve_admin_context, client_context, account_is_active,
                 audit=None):
        if (not callable(getattr(identity_service, "current_identity", None))
                or not callable(getattr(authorization, "authorize", None))
                or not callable(list_active_accounts)
                or not callable(resolve_admin_context)
                or not callable(client_context)
                or not callable(account_is_active)):
            raise ValueError("account_directory_dependencies_required")
        self._identity_service = identity_service
        self._authorization = authorization
        self._list_active_accounts = list_active_accounts
        self._resolve_admin_context = resolve_admin_context
        self._client_context = client_context
        self._account_is_active = account_is_active
        self._audit = audit

    def for_plugin(self, plugin_id, permissions=()):
        if (not isinstance(plugin_id, str) or not plugin_id
                or not isinstance(permissions, (tuple, list))
                or any(not isinstance(item, str) for item in permissions)):
            raise ValueError("account_directory_scope_invalid")
        return _PluginAccountDirectory(self, plugin_id, frozenset(permissions))


class OAuthAccountResolver:
    """Resolve metadata only for OAuth-consented Superadmin account IDs.

    This host-only adapter is not exposed through ``plugin_ports``. It avoids
    relying on the browser-session identity used by ``list_active`` and never
    returns account metadata outside the already-consented ID set. Core's
    current Superadmin policy is global; account isolation here comes from the
    OAuth consent set, active-account check, and current Superadmin session.
    """

    def __init__(self, authorization, resolve_active_account, account_is_active):
        if (not callable(resolve_active_account)
                or not callable(account_is_active)):
            raise ValueError("oauth_account_resolver_dependencies_required")
        self._authorization = authorization
        self._resolve_active_account = resolve_active_account
        self._account_is_active = account_is_active

    def list_consented_accounts(self, identity, session_version, account_ids):
        """Return current names for consented IDs under a live admin session."""
        from .contracts import Identity

        if (not isinstance(identity, Identity) or identity.authenticated is not True
                or identity.role != "superadmin" or identity.account_id is not None
                or not isinstance(identity.subject_id, str) or not identity.subject_id
                or type(session_version) is not int):
            raise PermissionError("mcp_admin_permission_denied")
        if (not isinstance(account_ids, (tuple, list)) or len(account_ids) > 128
                or any(not isinstance(item, str) or not item or len(item) > 64
                       for item in account_ids)):
            raise PermissionError("mcp_account_directory_unavailable")

        from .contracts import AuthorizationRequest, ClientContext

        results = []
        for account_id in dict.fromkeys(account_ids):
            try:
                authorize = getattr(self._authorization,
                                    "authorize_admin_subject", None)
                if not callable(authorize):
                    raise RuntimeError("oauth_admin_authorization_unavailable")
                context = ClientContext(account_id, account_id, True)
                request = AuthorizationRequest(
                    identity=identity, permission="admin:accounts:view",
                    client=context, resource_id=account_id,
                    resource_type="account")
                decision = authorize(identity.subject_id, session_version, request)
                if getattr(decision, "allowed", False) is not True:
                    continue
                row = self._resolve_active_account(account_id)
                if (not isinstance(row, dict)
                        or row.get("id", row.get("account_id")) != account_id
                        or not isinstance(row.get("name"), str)
                        or self._account_is_active(account_id) is not True):
                    continue
                decision = authorize(identity.subject_id, session_version, request)
            except Exception:
                raise PermissionError("mcp_account_directory_unavailable") from None
            if getattr(decision, "allowed", False) is True:
                results.append({"account_id": account_id, "name": row["name"]})
        if account_ids and not results:
            raise PermissionError("mcp_admin_permission_denied")
        return tuple(results)


class _PluginAccountDirectory:
    def __init__(self, directory, plugin_id, permissions):
        self._directory = directory
        self._plugin_id = plugin_id
        self._permissions = permissions

    def list_active(self):
        """Return a minimal account list only to an authorized Superadmin."""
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
        result = tuple({"id": row["id"], "name": row["name"]} for row in rows)
        self._audit_read(identity, "account_directory.list", len(result))
        return result

    def selected(self, *, permission: str) -> ClientContext | None:
        """Resolve only the account selected in the current authenticated session."""
        directory = self._directory
        identity = directory._identity_service.current_identity()
        if identity is None or identity.authenticated is not True:
            return None
        if identity.role == "superadmin":
            return None
        if permission not in self._permissions:
            raise PermissionError("permission_not_declared")
        context = directory._client_context()
        if (not isinstance(context, ClientContext)
                or directory._account_is_active(context.access_account_id) is not True):
            return None
        decision = directory._authorization.authorize(AuthorizationRequest(
            identity=identity, permission=permission, client=context,
            resource_id=context.access_account_id, resource_type="account"))
        if getattr(decision, "allowed", False) is not True:
            return None
        return context

    def resolve(self, account_id: str, *, permission: str | None = None,
                context: ClientContext | None = None) -> ClientContext | None:
        """Resolve an account without enumeration and recheck current authority.

        Superadmins use the host resolver, which requires live
        ``admin:accounts:view``. Clients may resolve only their current selected
        account and must name a permission declared by this plugin.
        """
        directory = self._directory
        if not isinstance(account_id, str) or not account_id:
            return None
        identity = directory._identity_service.current_identity()
        if identity is None or identity.authenticated is not True:
            return None
        if identity.role == "superadmin":
            resolved = directory._resolve_admin_context(account_id)
            if not isinstance(resolved, ClientContext):
                return None
            if context is not None and context != resolved:
                return None
            return resolved
        if permission not in self._permissions:
            raise PermissionError("permission_not_declared")
        current = self.selected(permission=permission)
        if (current is None or current.access_account_id != account_id
                or context is not None and context != current):
            return None
        return current

    def exists(self, account_id: str, *, permission: str | None = None,
               context: ClientContext | None = None) -> bool:
        """Check one account only; clients cannot enumerate account IDs."""
        return self.resolve(account_id, permission=permission, context=context) is not None

    def _audit_read(self, identity, event, count):
        if self._directory._audit is None:
            return
        try:
            self._directory._audit.emit(event, {
                "plugin": self._plugin_id, "actor": identity.subject_id,
                "result_count": count,
            })
        except Exception:
            pass
