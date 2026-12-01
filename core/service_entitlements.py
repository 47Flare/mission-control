"""Account- and service-scoped view of generic quantitative package limits."""
from __future__ import annotations

import re
from contextvars import ContextVar
from contextlib import contextmanager
from dataclasses import dataclass
from types import MappingProxyType

from .contracts import AuthorizationRequest, ClientContext

_SERVICE_KEY = re.compile(r"[a-z][a-z0-9-]{0,62}\.[a-z][a-z0-9_.-]{0,63}\Z")
_LIMIT_KEY = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
_UNIT = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")


class ServiceEntitlementsDenied(PermissionError):
    pass


@dataclass(frozen=True)
class _AssistantActionEntitlementContext:
    """Host-minted, request-local authority for an OAuth action handler."""

    plugin_id: str
    action_id: str
    service_key: str | None
    permission: str
    client: ClientContext
    reauthorize: object


_ASSISTANT_ACTION_ENTITLEMENT: ContextVar[
    _AssistantActionEntitlementContext | None
] = ContextVar("47flare_assistant_action_entitlement", default=None)


@contextmanager
def _assistant_action_entitlement_scope(context: _AssistantActionEntitlementContext):
    """Install authority only while Core invokes a registered OAuth action handler."""
    if not isinstance(context, _AssistantActionEntitlementContext):
        raise TypeError("assistant_action_entitlement_context_required")
    token = _ASSISTANT_ACTION_ENTITLEMENT.set(context)
    try:
        yield
    finally:
        _ASSISTANT_ACTION_ENTITLEMENT.reset(token)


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
        action_context = _ASSISTANT_ACTION_ENTITLEMENT.get()
        if action_context is not None:
            return self._limits_for_oauth_action(
                action_context, service_key, permission, context)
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

    def _limits_for_oauth_action(self, action_context, service_key, permission, context):
        """Use the host's live OAuth action authorization, never caller identity data."""
        host = self._host
        if (action_context.plugin_id != self._plugin_id
                or not action_context.action_id.startswith(self._plugin_id + ".")
                or action_context.service_key != service_key
                or action_context.permission != permission
                or not isinstance(action_context.client, ClientContext)
                or (context is not None and context != action_context.client)
                or not callable(action_context.reauthorize)):
            raise ServiceEntitlementsDenied("action_context_mismatch")
        try:
            live = action_context.reauthorize()
        except Exception:
            live = False
        if live is not True:
            raise ServiceEntitlementsDenied("authorization_unavailable")
        client = action_context.client
        service_id = host._service_id_resolver(
            client.access_account_id, service_key, self._plugin_id)
        if not service_id:
            raise ServiceEntitlementsDenied("service_not_active")
        values = host._store.service_limits_for_account(
            client.access_account_id, service_key)
        if host._audit is not None:
            host._audit.emit("plugin.service_entitlements.read", {
                "plugin_id": self._plugin_id,
                "account_id": client.access_account_id,
                "service_key": service_key,
                "permission": permission,
                "result_count": len(values),
                "source": "oauth_assistant_action",
            })
        return MappingProxyType({key: MappingProxyType(dict(value))
                                 for key, value in values.items()})

