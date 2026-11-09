"""Compatibility façade for the Dashboard's account-scoped pin preferences.

Persistence lives in ``core.legacy_modules.dashboard_preferences_store``.
These functions retain the historic call shape for legacy shell callers.
"""
from __future__ import annotations

from hashlib import sha256

from core.contracts import DashboardPreferenceScope
from core.legacy_modules.dashboard_preferences_store import (
    SQLiteDashboardPreferencesStore, flask_clients_connection_factory)


def _default_store():
    return SQLiteDashboardPreferencesStore(flask_clients_connection_factory)


def _scope(identity):
    if identity.role == "superadmin":
        principal = "admin:" + sha256(identity.subject_id.encode("utf-8")).hexdigest()
        return DashboardPreferenceScope(principal, "admin", "admin")
    import clients

    user = clients.current_user()
    context = clients.current_account_context(required=True)
    return DashboardPreferenceScope(
        str(user["id"]), str(context["client"]["id"]),
        str(context["access_client_id"]))


def _paths(tools):
    return tuple(tool["path"] for tool in tools)


def read_pins(identity, tools):
    import clients

    if identity.role != "superadmin" and not clients.current_account_context(required=False):
        return []
    scope = _scope(identity)
    visible = _paths(tools)
    state = _default_store().read(scope)
    if state is None:
        return []
    saved = state.pinned_paths if state.configured else visible[:4]
    visible_set = set(visible)
    return [path for path in saved if path in visible_set]


def update_pin(identity, path, action, tools):
    if action not in ("pin", "unpin"):
        raise ValueError("invalid_pin_action")
    visible = _paths(tools)
    if not isinstance(path, str) or path not in set(visible):
        raise PermissionError("tool_not_authorized")
    scope = _scope(identity)
    _default_store().update(
        scope, path, action, visible_paths=visible, default_paths=visible[:4])


def enabled():
    return _default_store().available()
