"""Account- and service-scoped view of generic quantitative package limits."""
from __future__ import annotations

import re
from types import MappingProxyType

from .contracts import AuthorizationRequest, ClientContext

_SERVICE_KEY = re.compile(r"[a-z][a-z0-9-]{0,62}\.[a-z][a-z0-9_.-]{0,63}\Z")
_LIMIT_KEY = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
_UNIT = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")


class ServiceEntitlementsDenied(PermissionError):
    pass


def normalize_service_limits(value):
    """Validate generic, immutable package limits keyed by declared service key."""
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > 100:
        raise ValueError("service_limits_invalid")
    normalized = {}
    for service_key, limits in value.items():
        if (not isinstance(service_key, str)
                or _SERVICE_KEY.fullmatch(service_key) is None
                or not isinstance(limits, dict) or len(limits) > 100):
            raise ValueError("service_limits_invalid")
        normalized_limits = {}
        for key, item in limits.items():
            if (not isinstance(key, str) or _LIMIT_KEY.fullmatch(key) is None
                    or not isinstance(item, dict)
                    or set(item) != {"value", "unit"}
                    or type(item["value"]) is not int
                    or item["value"] < 0 or item["value"] > 2**63 - 1
                    or not isinstance(item["unit"], str)
                    or _UNIT.fullmatch(item["unit"]) is None):
                raise ValueError("service_limits_invalid")
            normalized_limits[key] = {"unit": item["unit"], "value": item["value"]}
        normalized[service_key] = dict(sorted(normalized_limits.items()))
    return dict(sorted(normalized.items()))


class AccountServiceEntitlements:
    """Host-owned adapter. Plugins receive only a plugin-scoped instance."""

    def __init__(self, store, identity, authorization, client_context,
                 account_context_resolver, service_id_resolver, audit=None):
        self._store = store
        self._identity = identity
        self._authorization = authorization
        self._client_context = client_context
        self._account_context_resolver = account_context_resolver
        self._service_id_resolver = service_id_resolver
        self._audit = audit

    def for_plugin(self, plugin_id, permissions=()):
        if not isinstance(plugin_id, str) or not plugin_id:
            raise ValueError("plugin_id_invalid")
        return _PluginServiceEntitlements(self, plugin_id, frozenset(permissions))


class _PluginServiceEntitlements:
    def __init__(self, host, plugin_id, permissions):
        self._host = host
        self._plugin_id = plugin_id
        self._permissions = permissions

    def limits_for_service(self, service_key, *, permission, context=None):
        host = self._host
        if (not isinstance(service_key, str) or _SERVICE_KEY.fullmatch(service_key) is None
                or not isinstance(permission, str) or permission not in self._permissions):
            raise ServiceEntitlementsDenied("service_entitlement_not_declared")
        identity = host._identity.current_identity()
        if identity is None or identity.authenticated is not True:
            raise ServiceEntitlementsDenied("authentication_required")

        if identity.role == "superadmin":
            if not isinstance(context, ClientContext):
                raise ServiceEntitlementsDenied("account_context_required")
            resolved = host._account_context_resolver(context.access_account_id)
            if resolved != context:
                raise ServiceEntitlementsDenied("account_context_invalid")
            client = resolved
        else:
            current = host._client_context()
            if current is None or (context is not None and context != current):
                raise ServiceEntitlementsDenied("account_context_invalid")
            client = current

        service_id = host._service_id_resolver(
            client.access_account_id, service_key, self._plugin_id)
        if not service_id:
            raise ServiceEntitlementsDenied("service_not_active")
        decision = host._authorization.authorize(AuthorizationRequest(
            identity=identity, permission=permission, client=client,
            resource_id=service_id, resource_type="service"))
        if getattr(decision, "allowed", False) is not True:
            raise ServiceEntitlementsDenied("permission_denied")
        values = host._store.service_limits_for_account(
            client.access_account_id, service_key)
        if host._audit is not None:
            host._audit.emit("plugin.service_entitlements.read", {
                    "plugin_id": self._plugin_id,
                    "account_id": client.access_account_id,
                    "service_key": service_key,
                    "permission": permission,
                    "result_count": len(values),
                })
        return MappingProxyType({key: MappingProxyType(dict(value))
                                 for key, value in values.items()})

