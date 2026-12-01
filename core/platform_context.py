"""Host-owned, service-bound context for platform-internal plugin data.

Only the private host catalog may bind a plugin service to a dedicated account.
The caller cannot provide an account ID. Each lookup rechecks the live
Superadmin session, account isolation, Core account-view permission, and active
service association before returning a delegated Core context.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from types import MappingProxyType

from .contracts import AuthorizationRequest, ClientContext


_PLUGIN = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_SERVICE = re.compile(r"[a-z][a-z0-9-]{0,62}\.[a-z][a-z0-9_.-]{0,63}\Z")
_ACCOUNT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")


class PlatformContextProvider:
    """Global host provider. Plugins receive only an exact service-scoped view."""

    def __init__(self, *, bindings, identity, authorization, account_is_active,
                 account_has_memberships, service_id_resolver,
                 service_is_active, audit):
        if (not isinstance(bindings, Mapping)
                or not callable(getattr(identity, "current_identity", None))
                or not callable(getattr(authorization, "authorize", None))
                or not all(callable(value) for value in (
                    account_is_active, account_has_memberships,
                    service_id_resolver, service_is_active, audit))):
            raise ValueError("platform_context_dependencies_required")
        clean = {}
        for plugin_id, values in bindings.items():
            if (not isinstance(plugin_id, str) or not _PLUGIN.fullmatch(plugin_id)
                    or not isinstance(values, Mapping) or len(values) > 16):
                raise ValueError("platform_context_configuration_invalid")
            plugin_values = {}
            for service_key, account_id in values.items():
                if (not isinstance(service_key, str) or not _SERVICE.fullmatch(service_key)
                        or not isinstance(account_id, str) or not _ACCOUNT.fullmatch(account_id)):
                    raise ValueError("platform_context_configuration_invalid")
                plugin_values[service_key] = account_id
            clean[plugin_id] = MappingProxyType(plugin_values)
        self._bindings = MappingProxyType(clean)
        self._identity = identity
        self._authorization = authorization
        self._account_is_active = account_is_active
        self._account_has_memberships = account_has_memberships
        self._service_id_resolver = service_id_resolver
        self._service_is_active = service_is_active
        self._audit = audit

    def for_plugin(self, plugin_id, declared_services, host_contexts):
        if (not isinstance(plugin_id, str) or not _PLUGIN.fullmatch(plugin_id)
                or not isinstance(declared_services, (tuple, list))
                or not isinstance(host_contexts, Mapping)):
            raise ValueError("platform_context_scope_invalid")
        approved = self._bindings.get(plugin_id, {})
        if dict(host_contexts) != dict(approved):
            raise ValueError("platform_context_host_binding_mismatch")
        if not set(approved).issubset(set(declared_services)):
            raise ValueError("platform_context_service_not_declared")
        return _PluginPlatformContext(self, plugin_id, approved)

    def _resolve(self, plugin_id, bindings, service_key):
        identity = self._identity.current_identity()
        actor_hash = hashlib.sha256(
            str(getattr(identity, "subject_id", "anonymous")).encode(
                "utf-8", "replace")).hexdigest()
        reason = "denied"
        result = None
        try:
            if (not isinstance(service_key, str) or service_key not in bindings
                    or not _SERVICE.fullmatch(service_key)):
                reason = "service_not_approved"
            elif identity is None or identity.authenticated is not True:
                reason = "identity_inactive"
            elif identity.role != "superadmin":
                reason = "superadmin_required"
            else:
                account_id = bindings[service_key]
                if self._account_is_active(account_id) is not True:
                    reason = "account_inactive"
                elif self._account_has_memberships(account_id) is not False:
                    # The internal account must not have a client or user
                    # membership, including suspended memberships.
                    reason = "account_not_isolated"
                else:
                    context = ClientContext(account_id, account_id, delegated=True)
                    decision = self._authorization.authorize(AuthorizationRequest(
                        identity=identity, permission="admin:accounts:view",
                        client=context, resource_id=account_id,
                        resource_type="account"))
                    if getattr(decision, "allowed", False) is not True:
                        reason = "admin_permission_denied"
                    else:
                        service_id = self._service_id_resolver(
                            account_id, service_key, plugin_id)
                        if (not isinstance(service_id, str) or not service_id
                                or self._service_is_active(
                                    account_id, service_id, plugin_id) is not True):
                            reason = "service_inactive"
                        else:
                            result = context
                            reason = "allowed"
        except Exception:
            # Operational uncertainty is fail-closed and produces only a
            # fixed reason code; no exception text or caller data is recorded.
            result = None
            reason = "host_state_unavailable"
        try:
            self._audit("platform_context.resolve", {
                "actor_hash": actor_hash,
                "result": reason,
                "plugin_id": plugin_id,
                "service_key": service_key if isinstance(service_key, str)
                    and _SERVICE.fullmatch(service_key) else "invalid",
            })
        except Exception:
            return None
        return result


class _PluginPlatformContext:
    __slots__ = ("_host", "_plugin_id", "_bindings")

    def __init__(self, host, plugin_id, bindings):
        self._host = host
        self._plugin_id = plugin_id
        self._bindings = bindings

    def resolve(self, service_key):
        """Return a delegated ClientContext for the exact approved service."""
        return self._host._resolve(self._plugin_id, self._bindings, service_key)
