"""Transitional host adapter for account-scoped Dashboard pin preferences.

The existing ``core.dashboard_preferences`` module remains the repository
adapter until preference storage moves behind a host-owned implementation.
This module adds identity and account-context checks for the Core port.
"""
from __future__ import annotations

from hashlib import sha256
from collections.abc import Mapping, Sequence
from typing import Literal

from flask import abort, current_app

from core.contracts import (DashboardPreferenceScope, DashboardPreferenceState,
                             DashboardPreferencesSnapshot, DashboardPreferencesStore,
                             Identity)
from core.legacy_modules.dashboard_preferences_store import (
    SQLiteDashboardPreferencesStore, flask_clients_connection_factory)


class LegacyDashboardPreferences:
    """Validate Core identity and delegate pin storage to the current adapter."""

    def __init__(self, *, store: DashboardPreferencesStore | None = None):
        self.store = (store if store is not None else
                      SQLiteDashboardPreferencesStore(flask_clients_connection_factory))

    @staticmethod
    def _current_identity():
        manager = current_app.extensions.get("47flare.plugin_manager")
        service = getattr(getattr(manager, "services", None), "identity", None)
        getter = getattr(service, "current_identity", None)
        if not callable(getter):
            abort(403)
        try:
            identity = getter()
        except Exception:
            abort(403)
        if not isinstance(identity, Identity) or identity.authenticated is not True:
            abort(403)
        return identity

    def _validated_identity(self, supplied: Identity) -> DashboardPreferenceScope | None:
        if not isinstance(supplied, Identity) or supplied.authenticated is not True:
            abort(403)
        current = self._current_identity()
        if (current.subject_id != supplied.subject_id
                or current.role != supplied.role
                or current.account_id != supplied.account_id
                or current.authenticated is not supplied.authenticated):
            abort(403)
        if supplied.role == "superadmin":
            principal = "admin:" + sha256(supplied.subject_id.encode("utf-8")).hexdigest()
            return DashboardPreferenceScope(principal, "admin", "admin")
        if supplied.role != "client":
            abort(403)

        import clients

        try:
            user = clients.current_user()
            context = clients.current_account_context(required=False)
        except Exception:
            abort(403)
        if context is None:
            if supplied.account_id is not None:
                abort(403)
            return None
        if (not user or str(context["user_id"]) != str(user["id"])
                or supplied.account_id != str(context["client"]["id"])):
            abort(403)
        return DashboardPreferenceScope(
            str(user["id"]), str(context["client"]["id"]),
            str(context["access_client_id"]))

    @staticmethod
    def _validate_tools(visible_tools):
        if (isinstance(visible_tools, (str, bytes))
                or not isinstance(visible_tools, Sequence)
                or any(not isinstance(tool, Mapping)
                       or not isinstance(tool.get("path"), str)
                       for tool in visible_tools)):
            raise ValueError("invalid_visible_tools")

    def read(self, identity: Identity,
             visible_tools: Sequence[Mapping]) -> DashboardPreferencesSnapshot:
        scope = self._validated_identity(identity)
        self._validate_tools(visible_tools)
        if scope is None:
            return DashboardPreferencesSnapshot(self.store.available(), ())
        try:
            state = self.store.read(scope)
        except Exception:
            return DashboardPreferencesSnapshot(False, ())
        return self._snapshot(state, visible_tools)

    def update(self, identity: Identity, path: str, action: Literal["pin", "unpin"],
               visible_tools: Sequence[Mapping]) -> DashboardPreferencesSnapshot:
        scope = self._validated_identity(identity)
        self._validate_tools(visible_tools)
        if scope is None:
            abort(403)
        if not isinstance(action, str) or action not in ("pin", "unpin"):
            raise ValueError("invalid_pin_action")
        if not isinstance(path, str):
            raise PermissionError("tool_not_authorized")
        allowed = {tool["path"] for tool in visible_tools}
        if path not in allowed:
            raise PermissionError("tool_not_authorized")
        visible_paths = tuple(tool["path"] for tool in visible_tools)
        state = self.store.update(
            scope, path, action, visible_paths=visible_paths,
            default_paths=visible_paths[:4])
        return self._snapshot(state, visible_tools)

    @staticmethod
    def _snapshot(state: DashboardPreferenceState | None,
                  visible_tools: Sequence[Mapping]) -> DashboardPreferencesSnapshot:
        if state is None:
            return DashboardPreferencesSnapshot(False, ())
        visible = {tool["path"] for tool in visible_tools}
        saved = (state.pinned_paths if state.configured else
                 tuple(tool["path"] for tool in visible_tools[:4]))
        return DashboardPreferencesSnapshot(
            True, tuple(path for path in saved if path in visible))
