"""Transitional read model for the current Dashboard catalog.

This adapter delegates identity-scoped reads to ``clients.py`` and ``support``.
It owns no SQL, handlers, or authorization policy and is intentionally not
imported by the Dashboard shell. Hosts may inject another implementation of
the public ``DashboardReadModel`` contract.
"""
from __future__ import annotations

from flask import abort, current_app
from werkzeug.exceptions import HTTPException

from core.contracts import DashboardReadData, Identity


def _path_available(path):
    if not isinstance(path, str) or not path.startswith("/dashboard/"):
        return False
    try:
        current_app.url_map.bind("localhost").match(path, method="GET")
        return True
    except HTTPException:
        return False


class LegacyDashboardReadModel:
    """Request-scoped adapter over the existing transitional authorities."""

    def __init__(self, *, identity_service=None):
        # Hosts may inject the same authority used to issue the request
        # identity. The Core Plugin Manager is preferred when available.
        self._identity_service = identity_service

    def _current_identity(self):
        if self._identity_service is not None:
            service = self._identity_service
        else:
            manager = current_app.extensions.get("47flare.plugin_manager")
            service = (manager.services.identity if manager is not None else None)
        if service is None:
            from core.legacy_adapters import LegacySessionIdentity

            service = LegacySessionIdentity()
        getter = getattr(service, "current_identity", None)
        if not callable(getter):
            return None
        try:
            return getter()
        except Exception:
            return None

    def read(self, identity: Identity) -> DashboardReadData:
        if not isinstance(identity, Identity) or identity.authenticated is not True:
            abort(403)
        current_identity = self._current_identity()
        if (not isinstance(current_identity, Identity)
                or current_identity.authenticated is not True
                or current_identity.subject_id != identity.subject_id
                or current_identity.role != identity.role
                or current_identity.account_id != identity.account_id):
            abort(403)
        admin = identity.role == "superadmin"
        client_links = []
        client_context = None
        ticket_access = False
        ticket_manage = False
        unread = 0
        context_count = 0

        if identity.role == "client":
            import clients

            user = clients.current_user()
            if not user or not user["id"]:
                abort(403)
            # These APIs re-evaluate active memberships, grants and selected
            # account context on every request; no account ID is trusted here.
            client_context = clients.current_account_context(required=False)
            context_count = len(clients.user_contexts(user["id"]))
            if client_context:
                client_id = client_context["client"]["id"]
                client_links = [
                    (label, path)
                    for label, path in clients.client_module_links(client_id)
                    if _path_available(path)]
                import support

                ticket_access = bool(
                    _path_available("/dashboard/tickets")
                    and support.context_permission(client_context, "view"))
                ticket_manage = bool(
                    ticket_access
                    and support.context_permission(client_context, "manage"))
                if ticket_access:
                    client_links.append(("Tickets", "/dashboard/tickets"))
                    unread = support.unread_count(context=client_context)
        elif not admin:
            abort(403)

        from tool_catalog import visible_tools

        client_paths = {path for _label, path in client_links}
        tools = visible_tools(
            admin, client_paths, path_available=_path_available)
        return DashboardReadData(
            tools=tuple(tools), client_links=tuple(client_links),
            client_context=client_context, ticket_access=ticket_access,
            ticket_manage=ticket_manage, unread=unread,
            context_count=context_count, admin=admin)
