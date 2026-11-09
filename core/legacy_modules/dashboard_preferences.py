"""Transitional host adapter for account-scoped Dashboard pin preferences.

The existing ``core.dashboard_preferences`` module remains the repository
adapter until preference storage moves behind a host-owned implementation.
This module adds identity and account-context checks for the Core port.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Literal

from flask import abort, current_app

from core.contracts import (DashboardPreferencesSnapshot, Identity)


class LegacyDashboardPreferences:
    """Validate Core identity and delegate pin storage to the current adapter."""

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

    def _validated_identity(self, supplied: Identity) -> bool:
        if not isinstance(supplied, Identity) or supplied.authenticated is not True:
            abort(403)
        current = self._current_identity()
        if (current.subject_id != supplied.subject_id
                or current.role != supplied.role
                or current.account_id != supplied.account_id
                or current.authenticated is not supplied.authenticated):
            abort(403)
        if supplied.role == "superadmin":
            return True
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
            return False
        if (not user or str(context["user_id"]) != str(user["id"])
                or supplied.account_id != str(context["client"]["id"])):
            abort(403)
        return True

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
        has_context = self._validated_identity(identity)
        self._validate_tools(visible_tools)
        import core.dashboard_preferences as repository

        if not repository.enabled():
            return DashboardPreferencesSnapshot(False, ())
        if not has_context and identity.role == "client":
            return DashboardPreferencesSnapshot(True, ())
        try:
            paths = repository.read_pins(identity, visible_tools)
        except Exception:
            return DashboardPreferencesSnapshot(False, ())
        return DashboardPreferencesSnapshot(True, tuple(paths))

    def update(self, identity: Identity, path: str, action: Literal["pin", "unpin"],
               visible_tools: Sequence[Mapping]) -> DashboardPreferencesSnapshot:
        has_context = self._validated_identity(identity)
        self._validate_tools(visible_tools)
        if not has_context and identity.role == "client":
            abort(403)
        if not isinstance(action, str) or action not in ("pin", "unpin"):
            raise ValueError("invalid_pin_action")
        if not isinstance(path, str):
            raise PermissionError("tool_not_authorized")
        allowed = {tool["path"] for tool in visible_tools}
        if path not in allowed:
            raise PermissionError("tool_not_authorized")
        import core.dashboard_preferences as repository

        if not repository.enabled():
            raise RuntimeError("dashboard_preferences_unavailable")
        try:
            repository.update_pin(identity, path, action, visible_tools)
        except Exception as error:
            if not repository.enabled():
                raise RuntimeError("dashboard_preferences_unavailable") from error
            raise
        return self.read(identity, visible_tools)
