"""Host-mediated, protocol-neutral plugin actions for assistant clients.

The broker is composed by Core with live identity, authorization, plugin,
resource, audit, confirmation, and idempotency services. Deployments must keep
the host-owned policy callbacks fail-closed until their contracts are approved.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
import json
import inspect
import re
import secrets
import threading
import time
from typing import Any, Callable, Protocol

from .assistant_action_schema import (
    iter_resource_references, redact_write_only_parameters, resource_reference_types,
    validate_parameters, validate_parameters_schema,
)
from .contracts import (AuthorizationDecision, AuthorizationRequest, ClientContext,
                        Identity)


class AssistantActionError(RuntimeError):
    """Base class for refused action requests."""


class ActionUnavailable(AssistantActionError):
    pass


class ActionDenied(AssistantActionError):
    pass


class ConfirmationRequired(AssistantActionError):
    """The caller must obtain a bound confirmation before executing."""


class InvalidConfirmation(AssistantActionError):
    pass


def _action_correlation_id(value: str | None = None) -> str:
    if value is None:
        return secrets.token_hex(16)
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{32}", value) is None:
        raise ValueError("assistant_action_correlation_invalid")
    return value


def _contains_private_command_id(value, command_id):
    """Reject any occurrence of a host-only command handle in nested data."""
    if not isinstance(command_id, str) or not command_id:
        return False
    if isinstance(value, Mapping):
        for key, child in value.items():
            if isinstance(key, str) and (
                    key.replace("_", "").replace("-", "").lower() in {
                        "commandid", "operationcommandid"}
                    or command_id in key):
                return True
            if _contains_private_command_id(child, command_id):
                return True
        return False
    if isinstance(value, (list, tuple)):
        return any(_contains_private_command_id(item, command_id) for item in value)
    return isinstance(value, str) and command_id in value


@dataclass(frozen=True)
class AssistantAction:
    id: str
    name: Mapping[str, str]
    description: Mapping[str, str]
    result: Mapping[str, str]
    version: str
    parameters: Mapping[str, Any]
    capability: str
    scope: str
    resource_type: str | None
    risk: str
    effect: str
    operation: str
    confirmation_required: bool
    oauth_scope: str = "mcp:read"
    result_schema: Mapping[str, Any] | None = None
    service: str | None = None

    @property
    def qualified_id(self) -> str:
        return self.id


def parse_assistant_action(value: Mapping, *, plugin_id: str,
                           plugin_permissions: tuple[str, ...],
                           plugin_resource_types: tuple[str, ...] = ()) -> AssistantAction:
    """Validate one declared action. Metadata never grants the capability."""
    keys = {"id", "name", "description", "result", "version", "parameters", "capability",
            "scope", "resource_type", "risk", "effect", "confirmation_required"}
    if (not isinstance(value, Mapping) or not keys.issubset(value)
            or set(value) - (keys | {"oauth_scope", "operation", "result_schema", "service"})):
        raise ValueError("assistant action has an invalid shape")
    action_id = value["id"]
    if not isinstance(action_id, str) or re.fullmatch(r"[a-z][a-z0-9_.-]{0,79}", action_id) is None:
        raise ValueError("assistant action ID is invalid")
    if not isinstance(plugin_id, str) or re.fullmatch(r"[a-z][a-z0-9-]{0,62}", plugin_id) is None:
        raise ValueError("plugin ID is invalid")
    capability = value["capability"]
    if (not isinstance(capability, str)
            or re.fullmatch(r"[a-z][a-z0-9_-]*:[a-z][a-z0-9_.-]*", capability) is None
            or capability not in plugin_permissions or capability.startswith(("core:", "admin:"))):
        raise ValueError("assistant action capability must belong to its plugin")
    for key in ("name", "description", "result"):
        label = value[key]
        if (not isinstance(label, Mapping) or set(label) != {"pt", "en"}
                or any(not isinstance(label[language], str) or not label[language].strip()
                       or len(label[language]) > (120 if key == "name" else 500)
                       for language in ("pt", "en"))):
            raise ValueError(f"assistant action {key} requires bounded PT/EN text")
    version = value["version"]
    if not isinstance(version, str) or re.fullmatch(r"\d{1,6}\.\d{1,6}\.\d{1,6}", version) is None:
        raise ValueError("assistant action version is invalid")
    parameters = value["parameters"]
    validate_parameters_schema(parameters, allow_write_only=True)
    referenced_types = set(resource_reference_types(parameters))
    if referenced_types and not referenced_types.issubset(set(plugin_resource_types)):
        raise ValueError("assistant action references an undeclared resource type")
    result_schema = value.get("result_schema")
    if result_schema is not None:
        validate_parameters_schema(result_schema)
    service = value.get("service")
    if (service is not None and (not isinstance(service, str)
            or re.fullmatch(r"[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9_.-]{0,62})*", service) is None)):
        raise ValueError("assistant action service key is invalid")
    reserved = {"account_id", "user_id", "actor_id", "identity", "plugin_id",
                "permission", "role", "owner_account_id", "access_account_id"}
    if reserved.intersection(parameters["properties"]):
        raise ValueError("assistant action parameters cannot select authority or identity")
    scope, resource_type, risk, effect = (value[key] for key in
                                           ("scope", "resource_type", "risk", "effect"))
    if scope not in {"user", "account", "resource"}:
        raise ValueError("assistant action scope is invalid")
    if scope == "resource":
        if not isinstance(resource_type, str) or re.fullmatch(
                r"[a-z][a-z0-9_.-]{0,79}", resource_type) is None:
            raise ValueError("resource-scoped actions need a resource type")
    elif resource_type is not None:
        raise ValueError("only resource-scoped actions may name a resource type")
    if risk not in {"low", "medium", "high", "critical"} or effect not in {"read", "write"}:
        raise ValueError("assistant action risk or effect is invalid")
    operation = value.get("operation", "read" if effect == "read" else "write")
    operation_scopes = {
        "read": "mcp:read", "create": "mcp:write", "update": "mcp:write",
        "write": "mcp:write", "execute": "mcp:execute", "delete": "mcp:delete",
        "admin": "mcp:admin",
    }
    if operation not in operation_scopes:
        raise ValueError("assistant action operation is invalid")
    if ((operation == "read") != (effect == "read")):
        raise ValueError("assistant action operation and effect are inconsistent")
    oauth_scope = value.get("oauth_scope", operation_scopes[operation])
    if oauth_scope != operation_scopes[operation]:
        raise ValueError("assistant action OAuth scope does not match its operation")
    confirmation = value["confirmation_required"]
    if type(confirmation) is not bool or ((effect == "write" or risk in {"high", "critical"})
                                           and confirmation is not True):
        raise ValueError("write and high-risk actions require confirmation")
    return AssistantAction(
        id=f"{plugin_id}.{action_id}", name=dict(value["name"]),
        description=dict(value["description"]), result=dict(value["result"]), version=version,
        parameters=dict(parameters), capability=capability, scope=scope,
        resource_type=resource_type, risk=risk, effect=effect,
        operation=operation, confirmation_required=confirmation, oauth_scope=oauth_scope,
        result_schema=(dict(result_schema) if result_schema is not None else None),
        service=service)


@dataclass(frozen=True)
class ActionPrincipal:
    identity: Identity
    client: ClientContext | None
    client_id: str | None = None
    oauth_scopes: frozenset[str] | None = None
    session_version: int | None = None
    account_ids: tuple[str, ...] = ()
    oauth_family_id: str | None = None


@dataclass(frozen=True)
class ConfirmationBinding:
    actor_id: str
    account_id: str | None
    action_id: str
    action_version: str
    parameters_hash: str
    resource_id: str | None
    idempotency_key: str
    client_id: str | None = None
    session_version: int | None = None
    oauth_scope_hash: str | None = None
    resource_revision: str | None = None
    oauth_family_id: str | None = None
    target_binding_hash: str | None = None
    confirmation_class: str | None = None
    confirmation_policy_revision: str | None = None


@dataclass(frozen=True)
class ConfirmationTicket:
    token: str | None
    expires_at: float
    operation_id: str | None = None
    replayed: bool = False
    result_digest: str | None = None


class ConfirmationStore(Protocol):
    def issue(self, binding: ConfirmationBinding, *, ttl_seconds: int,
              payload: dict | None = None) -> ConfirmationTicket: ...
    def consume(self, token: str, binding: ConfirmationBinding) -> bool: ...


class InMemoryConfirmationStore:
    """Thread-safe synthetic store for tests only; never a production backend."""
    def __init__(self, clock: Callable[[], float] = time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._items: dict[str, tuple[ConfirmationBinding, float]] = {}

    def issue(self, binding: ConfirmationBinding, *, ttl_seconds: int,
              payload: dict | None = None) -> ConfirmationTicket:
        now = self._clock()
        token = secrets.token_urlsafe(32)
        expires = now + ttl_seconds
        with self._lock:
            self._items[sha256(token.encode()).hexdigest()] = (binding, expires)
        return ConfirmationTicket(token, expires)

    def consume(self, token: str, binding: ConfirmationBinding) -> bool:
        if not isinstance(token, str):
            return False
        digest = sha256(token.encode()).hexdigest()
        with self._lock:
            stored = self._items.pop(digest, None)
        return stored is not None and stored[1] > self._clock() and stored[0] == binding


class ActionAuthorization(Protocol):
    def authorize(self, request: AuthorizationRequest) -> AuthorizationDecision: ...


class _ActionContextLease:
    """Mutable host-only lifetime shared with an in-flight plugin action."""

    def __init__(self):
        self._active = True
        self._lock = threading.RLock()

    def active(self):
        with self._lock:
            return self._active

    def invalidate(self):
        with self._lock:
            self._active = False


class _AssistantActionContext:
    """Ephemeral, exact-action view minted by Core for one handler call.

    The context deliberately exposes no authorization service or arbitrary
    permission callback. ``require_current`` re-runs the broker's existing
    policy checks for the action and references already bound to this call.
    Every public read is lease-checked; the broker invalidates the lease before
    leaving the handler scope, including on exceptions.
    """

    __slots__ = ("_lease", "_host_lease", "_revalidate", "_values")
    _PUBLIC_FIELDS = frozenset({
        "plugin_id", "action_id", "action_version", "capability", "scope",
        "client", "service_key", "resource_type", "resource_id", "resource_refs",
        "require_current",
    })

    def __init__(self, *, lease, host_lease, revalidate, values):
        if not isinstance(lease, _ActionContextLease) or not callable(revalidate):
            raise TypeError("assistant_action_context_invalid")
        if not isinstance(values, Mapping):
            raise TypeError("assistant_action_context_invalid")
        object.__setattr__(self, "_lease", lease)
        object.__setattr__(self, "_host_lease", host_lease)
        object.__setattr__(self, "_revalidate", revalidate)
        object.__setattr__(self, "_values", dict(values))

    def __setattr__(self, _name, _value):
        raise AttributeError("assistant action context is read-only")

    def __getattribute__(self, name):
        if name in object.__getattribute__(self, "_PUBLIC_FIELDS"):
            object.__getattribute__(self, "require_current")()
            if name == "require_current":
                return object.__getattribute__(self, name)
            return object.__getattribute__(self, "_values")[name]
        return object.__getattribute__(self, name)

    def _active(self):
        lease = object.__getattribute__(self, "_lease")
        host_lease = object.__getattribute__(self, "_host_lease")
        if not lease.active():
            return False
        # The OAuth host context is itself a mutable lease. Require it to be
        # active when present; test brokers may provide no extra host lease.
        if host_lease is None:
            return True
        return getattr(host_lease, "active", False) is True

    def require_current(self):
        if not self._active():
            raise ActionDenied("assistant action context is no longer active")
        try:
            allowed = object.__getattribute__(self, "_revalidate")() is True
        except Exception:
            allowed = False
        if not allowed or not self._active():
            raise ActionDenied("assistant action context is no longer authorized")
        return True

    def _invalidate(self):
        object.__getattribute__(self, "_lease").invalidate()


class AssistantActionBroker:
    """Experimental broker; the host supplies current identity/context and policies."""
    def __init__(self, *, actions: Mapping[str, AssistantAction], handlers: Mapping[str, Callable],
                 plugin_states: Mapping[str, str], identity: Callable[[], Identity | None],
                 client_context: Callable[[], ClientContext | None],
                 authorization: ActionAuthorization, audit: Any,
                 confirmation_store: ConfirmationStore | None = None,
                 resource_check: Callable[[str, str, ClientContext], bool] | None = None,
                 resources_for_action: Callable[[AssistantAction, ClientContext], Any] | None = None,
                 availability_check: Callable[[AssistantAction, ClientContext | None], bool] | None = None,
                 audit_reference: Callable[[str], str] | None = None,
                 oauth_context: Callable[[], Mapping[str, Any] | None] | None = None,
                 oauth_family_is_active: Callable[[str, str], bool] | None = None,
                 oauth_account_context: Callable[[ActionPrincipal, str], ClientContext | None] | None = None,
                 oauth_active_account: Callable[[ActionPrincipal], str | None] | None = None,
                 superadmin_action_authorizer: Callable[[AssistantAction, ActionPrincipal, ClientContext | None, str | None], bool] | None = None,
                 superadmin_action_preflight: Callable[[AssistantAction, ActionPrincipal, ClientContext | None, str | None], bool] | None = None,
                 superadmin_action_targets_authorizer: Callable | None = None,
                 authorization_claim_policy_revision: Callable | None = None,
                 confirmation_policy: Callable | None = None,
                 receipt_resolvers: Mapping[str, Callable] | None = None,
                 host_receipt_resolvers: Mapping[str, Callable] | None = None,
                 host_command_factories: Mapping[str, Callable] | None = None,
                 handler_context_scope: Callable | None = None,
                 resource_revision: Callable[[AssistantAction, str, ClientContext | None], str | None] | None = None,
                 authorization_coordinator=None,
                 require_durable_ledger: bool = False,
                 core_action_ids=(), core_action_policies=None,
                 clock: Callable[[], float] = time.time):
        self.actions = dict(actions)
        self.handlers = dict(handlers)
        self.plugin_states = plugin_states
        self.identity = identity
        self.client_context = client_context
        self.authorization = authorization
        self.audit = audit
        self.confirmation_store = confirmation_store
        self.resource_check = resource_check
        self.resources_for_action = resources_for_action
        self.availability_check = availability_check
        self.audit_reference = audit_reference
        self.oauth_context = oauth_context
        self.oauth_family_is_active = oauth_family_is_active
        self.oauth_account_context = oauth_account_context
        self.oauth_active_account = oauth_active_account
        self.superadmin_action_authorizer = superadmin_action_authorizer
        self.superadmin_action_preflight = superadmin_action_preflight
        self.superadmin_action_targets_authorizer = superadmin_action_targets_authorizer
        self.authorization_claim_policy_revision = authorization_claim_policy_revision
        self.confirmation_policy = confirmation_policy
        self.receipt_resolvers = dict(receipt_resolvers or {})
        self.host_receipt_resolvers = dict(host_receipt_resolvers or {})
        self.receipt_resolvers.update(self.host_receipt_resolvers)
        self.host_command_factories = dict(host_command_factories or {})
        self.handler_context_scope = handler_context_scope
        self.resource_revision = resource_revision
        self.authorization_coordinator = authorization_coordinator
        self.require_durable_ledger = require_durable_ledger
        self.core_action_ids = frozenset(core_action_ids)
        self.core_action_policies = dict(core_action_policies or {})
        self.clock = clock

    @staticmethod
    def _validated_plugin_receipt(action, resolver, *, command_id, binding_digest):
        """Query a registered plugin receipt; never dispatch or retry a handler."""
        if not callable(resolver):
            raise ActionUnavailable("action outcome requires reconciliation")
        try:
            receipt = resolver(command_id=command_id, binding_digest=binding_digest)
        except Exception:
            raise ActionUnavailable("action outcome requires reconciliation") from None
        if not isinstance(receipt, Mapping):
            raise ActionUnavailable("action outcome requires reconciliation")
        status = receipt.get("status")
        if status == "completed":
            if set(receipt) != {"status", "binding_digest", "result"}:
                raise ActionUnavailable("action outcome requires reconciliation")
            if receipt.get("binding_digest") != binding_digest:
                raise ActionUnavailable("action outcome requires reconciliation")
            result = receipt.get("result")
            try:
                if action.result_schema is None:
                    raise ValueError("result schema is required for receipt reconciliation")
                validate_parameters(action.result_schema, result)
            except Exception:
                raise ActionUnavailable("action outcome requires reconciliation") from None
            if _contains_private_command_id(result, command_id):
                raise ActionUnavailable("action outcome requires reconciliation")
            return status, result
        if status in {"pending", "uncertain", "conflict", "failed"}:
            if set(receipt) != {"status", "binding_digest"}:
                raise ActionUnavailable("action outcome requires reconciliation")
            if receipt.get("binding_digest") != binding_digest:
                raise ActionUnavailable("action outcome requires reconciliation")
            return status, None
        raise ActionUnavailable("action outcome requires reconciliation")

    @staticmethod
    def _handler_declares_action_context(handler):
        """Only an explicit parameter opts a handler into the host context API."""
        try:
            parameter = inspect.signature(handler).parameters.get(
                "assistant_action_context")
        except (TypeError, ValueError):
            return False
        if parameter is None:
            return False
        if parameter.kind not in {inspect.Parameter.POSITIONAL_OR_KEYWORD,
                                  inspect.Parameter.KEYWORD_ONLY}:
            raise ActionUnavailable("handler action context signature is invalid")
        return True

    def _reconcile_command_receipt(self, action, claim, authorization_claim,
                                   authorization_binding_digest, fields, *,
                                   expected_result=None):
        resolver = self.receipt_resolvers.get(action.id)
        status, result = self._validated_plugin_receipt(
            action, resolver, command_id=authorization_claim.command_id,
            binding_digest=authorization_binding_digest)
        if status != "completed":
            try:
                self.authorization_coordinator.mark_uncertain(
                    authorization_claim.command_id, authorization_binding_digest)
                self.audit.emit("assistant_action_outcome_uncertain", {
                    **fields, "reason_code": "plugin_receipt_not_completed"})
            except Exception:
                pass
            raise ActionUnavailable("action outcome requires reconciliation") from None
        if expected_result is not None:
            try:
                expected = self.confirmation_store._canonical(expected_result)
                received = self.confirmation_store._canonical(result)
            except Exception:
                raise ActionUnavailable("action outcome requires reconciliation") from None
            if expected != received:
                try:
                    self.authorization_coordinator.mark_uncertain(
                        authorization_claim.command_id, authorization_binding_digest)
                except Exception:
                    pass
                raise ActionUnavailable("action outcome requires reconciliation") from None
        try:
            result_digest = self.confirmation_store.digest_result(result)
            self.audit.emit("assistant_action_receipt_reconciled", {
                **fields, "result_digest": result_digest,
            })
            self.authorization_coordinator.mark_completed(
                authorization_claim.command_id, authorization_binding_digest,
                result_digest)
            if claim.state == "uncertain":
                self.confirmation_store.complete_reconciled(
                    claim.operation_id, result_digest=result_digest)
            else:
                self.confirmation_store.finish(claim.operation_id, success=True,
                                               result_digest=result_digest)
        except Exception:
            try:
                self.authorization_coordinator.mark_uncertain(
                    authorization_claim.command_id, authorization_binding_digest)
            except Exception:
                pass
            raise ActionUnavailable("action outcome requires reconciliation") from None
        return result

    @classmethod
    def from_manager(cls, manager, **host_services):
        """Build the broker inputs from one composed PluginManager snapshot."""
        actions = {}
        handlers = {}
        catalog = getattr(manager, "assistant_actions", {})
        sources = getattr(manager, "sources", {})
        states = getattr(manager, "states", {})
        registered_handlers = getattr(manager, "assistant_action_handlers", {})
        registered_receipt_resolvers = getattr(
            manager, "assistant_action_receipt_resolvers", {})
        registered_receipt_resolvers = dict(registered_receipt_resolvers or {})
        core_actions = host_services.pop("core_actions", {})
        core_action_policies = {}
        if not isinstance(core_actions, Mapping):
            raise ActionUnavailable("Core action composition is invalid")
        from .assistant_core_actions import CoreAssistantActionRegistration
        for action_id, registration in core_actions.items():
            if (not isinstance(action_id, str) or not action_id.startswith("core.")
                    or not isinstance(registration, CoreAssistantActionRegistration)
                    or registration.action.id != action_id
                    or action_id in actions):
                raise ActionUnavailable("Core action identity is invalid")
            actions[action_id] = registration.action
            handlers[action_id] = registration.handler
            if registration.receipt_resolver is not None:
                registered_receipt_resolvers[action_id] = registration.receipt_resolver
            if registration.confirmation_policy is not None:
                core_action_policies[action_id] = registration.confirmation_policy
        if core_actions:
            states = {**states, "core": "enabled"}
        host_receipt_resolvers = host_services.pop("host_receipt_resolvers", {})
        host_command_factories = host_services.pop("host_command_factories", {})
        for action_id, metadata in catalog.items():
            plugin_id = action_id.split(".", 1)[0]
            source = sources.get(plugin_id)
            if source is None or states.get(plugin_id) != "enabled":
                continue
            if (source.assistant_action_catalog_enabled
                    and metadata.get("result_schema") is None):
                continue
            parsed = parse_assistant_action(
                metadata, plugin_id=plugin_id,
                plugin_permissions=source.manifest.permissions,
                plugin_resource_types=tuple(item.get("id") for item in
                                            source.manifest.resource_types))
            if parsed.id != action_id:
                raise ActionUnavailable("manager action identity is inconsistent")
            if source.assistant_action_catalog_enabled and parsed.service not in source.manifest.services:
                continue
            handler = registered_handlers.get(action_id)
            if handler is None:
                continue
            actions[action_id] = parsed
            handlers[action_id] = handler
        return cls(actions=actions, handlers=handlers,
                   receipt_resolvers={action_id: registered_receipt_resolvers[action_id]
                       for action_id in actions
                       if action_id in registered_receipt_resolvers},
                   host_receipt_resolvers={action_id: resolver
                       for action_id, resolver in host_receipt_resolvers.items()
                       if action_id in actions},
                   host_command_factories={action_id: factory
                       for action_id, factory in host_command_factories.items()
                       if action_id in actions},
                   core_action_ids=core_actions.keys(),
                   core_action_policies=core_action_policies,
                   plugin_states=states, **host_services)

    def _principal(self) -> ActionPrincipal:
        identity = self.identity()
        if identity is None or identity.authenticated is not True:
            raise ActionDenied("authenticated identity required")
        client = self.client_context()
        context = self.oauth_context() if self.oauth_context is not None else None
        if context is None:
            return ActionPrincipal(identity, client)
        allowed_scopes = {"mcp:read", "mcp:write", "mcp:execute", "mcp:delete", "mcp:admin"}
        if not isinstance(context, Mapping):
            raise ActionDenied("OAuth context is unavailable")
        client_id = context.get("client_id")
        scopes = context.get("scopes")
        session_version = context.get("session_version")
        account_ids = context.get("account_ids", ())
        if (not isinstance(client_id, str) or not client_id or len(client_id) > 256
                or not isinstance(scopes, (tuple, list, set, frozenset))
                or any(not isinstance(scope, str) or scope not in allowed_scopes
                       for scope in scopes)
                or type(session_version) is not int or session_version < 0
                or not isinstance(account_ids, (tuple, list))
                or len(account_ids) > 100
                or any(not isinstance(item, str) or not item or len(item) > 256
                       for item in account_ids)
                or len(set(account_ids)) != len(account_ids)):
            raise ActionDenied("OAuth context is invalid")
        family_id = context.get("family_id")
        if not isinstance(family_id, str) or not family_id or len(family_id) > 256:
            raise ActionDenied("OAuth family context is invalid")
        if (self.oauth_family_is_active is None
                or self.oauth_family_is_active(family_id, client_id) is not True):
            raise ActionDenied("OAuth authorization is no longer active")
        return ActionPrincipal(identity, client, client_id, frozenset(scopes),
                               session_version, tuple(account_ids), family_id)

    def _is_live(self, action: AssistantAction) -> bool:
        if action.id in self.core_action_ids:
            return self.handlers.get(action.id) is not None
        plugin_id = action.id.split(".", 1)[0]
        return self.plugin_states.get(plugin_id) == "enabled" and action.id in self.handlers

    def _confirmation_policy(self, action: AssistantAction):
        """Resolve security-sensitive classification from host policy, never plugin metadata."""
        is_privileged_edge = (action.operation == "admin" and action.scope == "resource"
            and action.effect == "write" and action.risk == "critical"
            and action.confirmation_required is True)
        is_privileged_core = (action.id in self.core_action_ids
            and action.operation == "admin" and action.scope == "user"
            and action.effect == "write" and action.risk == "critical"
            and action.confirmation_required is True)
        if is_privileged_core:
            value = self.core_action_policies.get(action.id)
            if (not isinstance(value, tuple) or len(value) != 2
                    or value[0] != "privileged"
                    or not isinstance(value[1], str) or not value[1]
                    or not callable(self.receipt_resolvers.get(action.id))):
                raise ActionUnavailable("host confirmation policy is unavailable")
            return value
        if self.confirmation_policy is None:
            if is_privileged_edge:
                raise ActionUnavailable("host confirmation policy is unavailable")
            return None, None
        try:
            value = self.confirmation_policy(action)
        except Exception:
            value = ("invalid", "invalid") if is_privileged_edge else None
        if value is None and not is_privileged_edge:
            return None, None
        if (not is_privileged_edge
                or action.id not in self.host_command_factories
                or action.id not in self.host_receipt_resolvers):
            raise ActionUnavailable("host confirmation policy is unavailable")
        if (not isinstance(value, tuple) or len(value) != 2
                or value[0] != "privileged"
                or not isinstance(value[1], str) or not value[1]):
            raise ActionUnavailable("host confirmation policy is unavailable")
        return value

    def _context_for_action(self, action: AssistantAction, principal: ActionPrincipal,
                            ) -> ClientContext | None:
        if action.scope == "user":
            return self.client_context()
        if principal.oauth_scopes is None:
            return self.client_context()
        account_id = (self.oauth_active_account(principal)
                      if self.oauth_active_account is not None else None)
        if (account_id is None and principal.identity.role == "client"
                and len(principal.account_ids) == 1):
            account_id = principal.account_ids[0]
        if (not isinstance(account_id, str) or account_id not in principal.account_ids
                or self.oauth_account_context is None
                or (principal.identity.account_id is not None
                    and principal.identity.account_id != account_id)):
            raise ActionDenied("target account is not consented or unavailable")
        context = self.oauth_account_context(principal, account_id)
        if (not isinstance(account_id, str) or account_id not in principal.account_ids
                or not isinstance(context, ClientContext)
                or context.access_account_id != account_id):
            raise ActionDenied("target account context is unavailable")
        return context

    def _authorize(self, action: AssistantAction, principal: ActionPrincipal,
                   resource_id: str | None, client: ClientContext | None = None,
                   *, check_resource: bool = True,
                   require_superadmin_grant: bool = True,
                   authorized_targets=None, request_digest=None,
                   idempotency_key=None) -> None:
        if action.scope != "resource" and resource_id is not None:
            raise ActionDenied("action does not accept a target resource")
        if action.operation == "admin" and principal.identity.role != "superadmin":
            raise ActionDenied("administrator identity is required")
        if action.id in self.core_action_ids and principal.identity.role != "superadmin":
            raise ActionDenied("Core administration action requires Superadmin")
        if client is None and principal.oauth_scopes is None:
            client = principal.client
        if (principal.oauth_scopes is not None
                and action.oauth_scope not in principal.oauth_scopes):
            raise ActionDenied("action OAuth scope is not granted")
        if not self._is_live(action):
            raise ActionUnavailable("action is not active")
        if (self.availability_check is None
                or self.availability_check(action, client) is not True):
            raise ActionUnavailable("action service or package is unavailable")
        if action.scope in {"account", "resource"} and client is None:
            raise ActionDenied("active account is required")
        if action.scope == "resource" and check_resource:
            if (not resource_id or self.resource_check is None
                    or self.resource_check(action, action.resource_type,
                                           resource_id, client) is not True):
                raise ActionDenied("resource is unavailable in the active account")
        authorization_identity = principal.identity
        if principal.identity.role == "client" and client is not None:
            authorization_identity = Identity(
                principal.identity.subject_id, client.access_account_id, "client", True)
        decision = self.authorization.authorize(AuthorizationRequest(
            identity=authorization_identity, permission=action.capability,
            client=client,
            resource_id=resource_id, resource_type=action.resource_type))
        if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
            raise ActionDenied("action is not authorized")
        if (action.id not in self.core_action_ids
                and principal.identity.role == "superadmin"
                and (action.scope in {"account", "resource"}
                     or action.operation == "admin")):
            grant_required = (require_superadmin_grant
                              and (action.effect != "read"
                                   or action.operation == "admin"))
            if authorized_targets is not None:
                checker = self.superadmin_action_targets_authorizer
                if (not grant_required or checker is None or checker(
                        action, principal, client, resource_id, authorized_targets,
                        request_digest, idempotency_key) is not True):
                    raise ActionDenied("superadmin action target grant is unavailable")
            else:
                checker = (self.superadmin_action_authorizer if grant_required
                           else self.superadmin_action_preflight)
                if checker is None or checker(action, principal, client, resource_id) is not True:
                    raise ActionDenied("superadmin action delegation is unavailable")

    def _authorize_parameter_references(self, action: AssistantAction,
                                        parameters: Mapping[str, Any],
                                        client: ClientContext | None) -> None:
        references = tuple(iter_resource_references(action.parameters, parameters))
        if not references:
            return
        if (action.scope == "user" or client is None or self.resource_check is None):
            raise ActionDenied("resource reference is outside an authorized account")
        for resource_type, resource_id in references:
            if self.resource_check(action, resource_type, resource_id, client) is not True:
                raise ActionDenied("resource reference is unavailable in the active account")

    def discover(self, *, correlation_id: str | None = None) -> tuple[Mapping[str, Any], ...]:
        correlation_id = _action_correlation_id(correlation_id)
        principal = self._principal()
        rows = []
        for action_id, action in sorted(self.actions.items()):
            if not self._is_live(action):
                continue
            try:
                confirmation_class, confirmation_policy_revision = self._confirmation_policy(action)
                if action.scope == "user":
                    account_ids = (None,)
                elif principal.oauth_scopes is None:
                    account_ids = (None,)
                else:
                    selected_account = (self.oauth_active_account(principal)
                        if self.oauth_active_account is not None else None)
                    if (selected_account is None
                            and principal.identity.role == "client"
                            and len(principal.account_ids) == 1):
                        selected_account = principal.account_ids[0]
                    account_ids = ((selected_account,)
                        if selected_account in principal.account_ids else ())
                if not account_ids:
                    continue
                for account_id in account_ids:
                    client = self._context_for_action(action, principal)
                    # Catalog disclosure checks the action capability and
                    # active context, but never enumerates account/resource IDs.
                    # Resource ownership is revalidated at call time.
                    self._authorize(action, principal, None, client,
                                    check_resource=False,
                                    require_superadmin_grant=False)
            except Exception:
                # Discovery is advisory; any unavailable policy/provider fails closed.
                continue
            row = {"id": action.id, "plugin": action.id.split(".", 1)[0],
                         "name": dict(action.name),
                         "description": dict(action.description), "result": dict(action.result),
                         "version": action.version,
                         "scope": action.scope, "resource_type": action.resource_type,
                         "risk": action.risk, "effect": action.effect,
                         "operation": action.operation,
                         "service": action.service,
                         "oauth_scope": action.oauth_scope,
                         "confirmation_required": action.confirmation_required,
                         "parameters": dict(action.parameters)}
            if confirmation_class is not None:
                row["confirmation_class"] = confirmation_class
            if action.result_schema is not None:
                row["result_schema"] = dict(action.result_schema)
            rows.append(row)
        try:
            self.audit.emit("assistant_action_catalog_discovered", {
                "actor_ref": (self.audit_reference(principal.identity.subject_id)
                              if self.audit_reference else None),
                "correlation_id": correlation_id,
                "action_count": len(rows),
            })
        except Exception:
            raise ActionUnavailable("durable audit is unavailable") from None
        return tuple(rows)

    def _binding(self, action: AssistantAction, principal: ActionPrincipal,
                 parameters: Mapping[str, Any], resource_id: str | None,
                 idempotency_key: str, client: ClientContext | None = None,
                 target_binding_hash: str | None = None) -> ConfirmationBinding:
        confirmation_class, confirmation_policy_revision = self._confirmation_policy(action)
        canonical = json.dumps(parameters, ensure_ascii=False, sort_keys=True,
                               separators=(",", ":"), allow_nan=False)
        revision = None
        references = list(iter_resource_references(action.parameters, parameters))
        if action.scope == "resource" and resource_id is not None:
            references.append((action.resource_type, resource_id))
        if references:
            if self.resource_revision is None:
                if self.require_durable_ledger and action.effect == "write":
                    raise ActionUnavailable("resource revision is unavailable")
            else:
                revisions = []
                for resource_type, referenced_id in sorted(set(references)):
                    value = self.resource_revision(action, referenced_id, client)
                    if (not isinstance(value, str) or not value or len(value) > 256):
                        if self.require_durable_ledger and action.effect == "write":
                            raise ActionUnavailable("resource revision is unavailable")
                        continue
                    revisions.append((resource_type, referenced_id, value))
                if revisions:
                    revision = sha256(json.dumps(
                        revisions, ensure_ascii=False, separators=(",", ":")
                    ).encode("utf-8", "strict")).hexdigest()
        return ConfirmationBinding(
            actor_id=principal.identity.subject_id,
            account_id=client.access_account_id if client else principal.client.access_account_id
            if principal.client else None,
            action_id=action.id, action_version=action.version,
            parameters_hash=sha256(canonical.encode()).hexdigest(),
            resource_id=resource_id, idempotency_key=idempotency_key,
            client_id=principal.client_id, session_version=principal.session_version,
            oauth_scope_hash=(sha256(" ".join(sorted(principal.oauth_scopes)).encode()).hexdigest()
                              if principal.oauth_scopes is not None else None),
            oauth_family_id=principal.oauth_family_id,
            resource_revision=revision,
            target_binding_hash=target_binding_hash,
            confirmation_class=confirmation_class,
            confirmation_policy_revision=confirmation_policy_revision)

    def request_confirmation(self, action_id: str, parameters: Mapping[str, Any], *,
                             resource_id: str | None = None,
                             idempotency_key: str,
                             correlation_id: str | None = None) -> ConfirmationTicket:
        correlation_id = _action_correlation_id(correlation_id)
        action = self.actions.get(action_id)
        if action is None or action_id not in self.handlers:
            raise ActionUnavailable("unknown action")
        self._confirmation_policy(action)
        validate_parameters(action.parameters, parameters, allow_write_only=True)
        principal = self._principal()
        client = self._context_for_action(action, principal)
        self._authorize_parameter_references(action, parameters, client)
        self._authorize(action, principal, resource_id, client,
                        require_superadmin_grant=False)
        if not action.confirmation_required:
            raise ActionUnavailable("this action does not use confirmation tickets")
        if (not isinstance(idempotency_key, str)
                or re.fullmatch(r"[A-Za-z0-9_-]{16,128}", idempotency_key) is None):
            raise AssistantActionError("a bounded idempotency key is required")
        if self.confirmation_store is None:
            raise ActionUnavailable("confirmation store is not configured")
        if (self.require_durable_ledger
                and (not callable(getattr(self.confirmation_store, "claim", None))
                     or not callable(getattr(self.confirmation_store, "approve_pending", None))
                     or not callable(getattr(self.confirmation_store, "pending_for_approval", None)))):
            raise ActionUnavailable("durable human confirmation is required")
        if self.audit_reference is None:
            raise ActionUnavailable("host audit pseudonymizer is not configured")
        binding = self._binding(action, principal, parameters, resource_id, idempotency_key,
                                client)
        fields = {
            "plugin": action.id.split(".", 1)[0], "action": action.id,
            "actor_ref": self.audit_reference(principal.identity.subject_id),
            "account_ref": (self.audit_reference(client.access_account_id)
                            if client else None),
            "effect": action.effect, "risk": action.risk,
            "correlation_id": correlation_id,
        }
        pending_payload = {
            "action_id": action.id, "action_version": action.version,
            "parameters": dict(parameters), "resource_id": resource_id,
            "account_id": client.access_account_id if client else None,
            "idempotency_key": idempotency_key,
            "resource_revision": binding.resource_revision,
            "actor_id": principal.identity.subject_id,
            "client_id": principal.client_id,
            "session_version": principal.session_version,
            "family_id": principal.oauth_family_id,
            "oauth_scopes": sorted(principal.oauth_scopes)
                if principal.oauth_scopes is not None else None,
            "correlation_id": correlation_id,
            "confirmation_class": binding.confirmation_class,
            "confirmation_policy_revision": binding.confirmation_policy_revision,
        }
        ticket = None
        try:
            def replay_ticket(replay):
                self.audit.emit("assistant_action_replayed", {
                    **fields,
                    "operation_ref": self.audit_reference(replay.operation_id),
                    "result_digest": replay.result_digest,
                })
                return replay

            receipt = getattr(self.confirmation_store, "receipt", None)
            if callable(receipt):
                previous = receipt(binding)
                if previous is not None and previous.state == "completed":
                    return replay_ticket(ConfirmationTicket(
                        None, self.clock(), previous.operation_id, replayed=True,
                        result_digest=previous.result_digest))
            try:
                ticket = self.confirmation_store.issue(
                    binding, ttl_seconds=300, payload=pending_payload)
            except TypeError:
                # Compatibility with third-party synthetic stores implementing v1.
                if self.require_durable_ledger:
                    raise
                ticket = self.confirmation_store.issue(binding, ttl_seconds=300)
            if ticket.replayed:
                return replay_ticket(ticket)
            fields["operation_ref"] = self.audit_reference(ticket.operation_id or "")
            self.audit.emit("assistant_action_confirmation_requested", fields)
            return ticket
        except Exception:
            if ticket is not None and ticket.operation_id:
                invalidate = getattr(self.confirmation_store, "invalidate_pending", None)
                if callable(invalidate):
                    try:
                        invalidate(ticket.operation_id, error_code="audit_unavailable")
                    except Exception:
                        pass
            raise ActionUnavailable("confirmation request could not be durably recorded") from None

    def invoke(self, action_id: str, parameters: Mapping[str, Any], *,
               resource_id: str | None = None,
               idempotency_key: str,
               confirmation_token: str | None = None,
               correlation_id: str | None = None,
               authorized_targets=None) -> Any:
        correlation_id = _action_correlation_id(correlation_id)
        action = self.actions.get(action_id)
        if action is None or action_id not in self.handlers:
            raise ActionUnavailable("unknown action")
        self._confirmation_policy(action)
        validate_parameters(action.parameters, parameters, allow_write_only=True)
        principal = self._principal()
        client = self._context_for_action(action, principal)
        self._authorize_parameter_references(action, parameters, client)
        # Re-evaluate current identity, account, resource and grants on every call.
        target_digest = getattr(authorized_targets, "binding_digest", None)
        plugin_receipt_action = (
            principal.oauth_scopes is not None
            and action.effect == "write"
            and action_id in self.receipt_resolvers
            and action_id not in self.host_receipt_resolvers)
        if authorized_targets is not None:
            from .resource_authorization import AuthorizedActionTargets
            if not isinstance(authorized_targets, AuthorizedActionTargets):
                raise ActionDenied("authorized action targets are invalid")
            if (self.authorization_coordinator is None
                    or not callable(self.receipt_resolvers.get(action_id))):
                raise ActionUnavailable(
                    "multi-target action receipt reconciliation is unavailable")
        if plugin_receipt_action and self.authorization_coordinator is None:
            raise ActionUnavailable(
                "Core action receipt coordination is unavailable")
        request_digest = sha256(json.dumps(
            parameters, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        self._authorize(action, principal, resource_id, client,
                        authorized_targets=authorized_targets,
                        request_digest=request_digest, idempotency_key=idempotency_key)
        if not isinstance(idempotency_key, str) or re.fullmatch(
                r"[A-Za-z0-9_-]{16,128}", idempotency_key) is None:
            raise AssistantActionError("a bounded idempotency key is required")
        if self.audit_reference is None:
            raise ActionUnavailable("host audit pseudonymizer is not configured")
        claim_method = getattr(self.confirmation_store, "claim", None)
        if (self.require_durable_ledger
                and (not callable(claim_method)
                     or not callable(getattr(self.confirmation_store, "approve_pending", None))
                     or not callable(getattr(self.confirmation_store, "pending_for_approval", None)))):
            raise ActionUnavailable("durable human confirmation is required")
        if (action.confirmation_required and not confirmation_token
                and not callable(claim_method)):
            raise ConfirmationRequired("explicit confirmation is required")
        binding = self._binding(action, principal, parameters, resource_id, idempotency_key,
                                client, target_binding_hash=target_digest)
        claim = None
        authorization_claim = None
        authorization_binding_digest = None
        if callable(claim_method):
            try:
                claim = claim_method(binding, confirmation_token=None,
                                     confirmation_required=action.confirmation_required)
            except Exception as exc:
                from .assistant_action_store import (
                    ActionAlreadyRunning, ActionClaim, ActionLedgerError, ActionOutcomeUncertain,
                    ActionPreviouslyFailed, IdempotencyConflict,
                )
                if isinstance(exc, IdempotencyConflict):
                    raise AssistantActionError("idempotency key conflicts with an earlier request") from None
                if isinstance(exc, ActionAlreadyRunning):
                    raise AssistantActionError("operation is already in progress") from None
                if isinstance(exc, ActionOutcomeUncertain):
                    if getattr(exc, "transitioned", False):
                        try:
                            self.audit.emit("assistant_action_outcome_uncertain", {
                                "actor_ref": self.audit_reference(principal.identity.subject_id),
                                "account_ref": (self.audit_reference(client.access_account_id)
                                                if client else None),
                                "action": action.id,
                                "correlation_id": correlation_id,
                                "reason_code": "execution_lease_expired",
                            })
                        except Exception:
                            raise ActionUnavailable("durable audit is unavailable") from None
                    if (self.authorization_coordinator is None
                            or action_id not in self.receipt_resolvers):
                        raise AssistantActionError(
                            "operation outcome requires reconciliation") from None
                    try:
                        prior = self.confirmation_store.receipt(binding)
                        if prior is None or prior.state != "uncertain":
                            raise ValueError("uncertain receipt missing")
                        claim = ActionClaim(prior.operation_id, state="uncertain")
                        authorization_claim = self.authorization_coordinator.claim_for_request(
                            prior.operation_id)
                        if authorization_claim is None:
                            raise ValueError("authorization claim missing")
                        authorization_binding_digest = authorization_claim.binding_digest
                    except Exception:
                        raise ActionUnavailable(
                            "action outcome requires reconciliation") from None
                if isinstance(exc, ActionPreviouslyFailed):
                    raise AssistantActionError("operation cannot be retried automatically") from None
                if (isinstance(exc, ActionLedgerError)
                        and not isinstance(exc, ActionOutcomeUncertain)):
                    if action.confirmation_required:
                        raise InvalidConfirmation("confirmation is invalid, expired, or already used") from None
                    raise ActionUnavailable("durable action ledger refused the request") from None
                if not isinstance(exc, ActionOutcomeUncertain):
                    raise ActionUnavailable("durable action ledger is unavailable") from None
            if claim.replayed:
                return {"operation_id": claim.operation_id, "status": claim.state,
                        "replayed": True, "result_digest": claim.result_digest}
            # Consume/claim is atomic; re-check current authority immediately before work.
            try:
                current = self._principal()
                current_client = self._context_for_action(action, current)
                self._authorize_parameter_references(action, parameters, current_client)
                self._authorize(action, current, resource_id, current_client,
                    authorized_targets=authorized_targets,
                    request_digest=request_digest, idempotency_key=idempotency_key)
            except Exception:
                try:
                    self.confirmation_store.finish(claim.operation_id, success=False,
                                                   error_code="authorization_changed")
                except Exception:
                    pass
                raise
        if authorized_targets is not None or plugin_receipt_action:
            coordinator = self.authorization_coordinator
            if coordinator is None:
                try:
                    self.confirmation_store.finish(claim.operation_id, success=False,
                        error_code="authorization_coordinator_unavailable")
                except Exception:
                    pass
                raise ActionUnavailable(
                    "Core action receipt coordination is unavailable") from None
            policy_revision_resolver = self.authorization_claim_policy_revision
            try:
                policy_revision = (
                    policy_revision_resolver(action)
                    if authorized_targets is not None
                    and callable(policy_revision_resolver) else None)
            except Exception:
                policy_revision = None
            if (authorized_targets is not None
                    and (not isinstance(policy_revision, str) or not policy_revision
                         or len(policy_revision) > 64)):
                try:
                    self.confirmation_store.finish(claim.operation_id, success=False,
                        error_code="authorization_policy_revision_unavailable")
                except Exception:
                    pass
                raise ActionUnavailable(
                    "host action policy revision is unavailable") from None
            from .authorization_coordinator import (
                AuthorizationClaimConflict, AuthorizationClaimUnavailable)
            coordinator_binding = {
                "actor_ref": self.audit_reference(current.identity.subject_id),
                "client_ref": self.audit_reference(current.client_id or ""),
                "family_ref": self.audit_reference(current.oauth_family_id or ""),
                "account_ref": (self.audit_reference(current_client.access_account_id)
                                if current_client is not None else None),
                "action_id": action.id, "action_version": action.version,
                "policy_target_digest": target_digest,
                "policy_revision": policy_revision,
                "operation": action.operation,
                "payload_digest": binding.parameters_hash,
                "idempotency_key_ref": self.audit_reference(idempotency_key),
                "resource_revision": binding.resource_revision,
                "scope_digest": binding.oauth_scope_hash,
            }
            if plugin_receipt_action:
                # Plugin-owned write receipts use the same Core claim/ledger
                # but bind the complete action semantics. Host Registry edge
                # receipts have their own canonical binding function and must
                # retain that exact field set for the handoff digest.
                coordinator_binding.update({
                    "plugin_id": action.id.split(".", 1)[0],
                    "service_key": action.service,
                    "capability": action.capability,
                    "oauth_scope": action.oauth_scope,
                    "scope": action.scope,
                    "resource_type": action.resource_type,
                    "resource_ref": (self.audit_reference(resource_id)
                                     if resource_id is not None else None),
                    "effect": action.effect, "risk": action.risk,
                    "confirmation_required": action.confirmation_required,
                })

            def validate_at_linearization():
                try:
                    live = self._principal()
                    live_client = self._context_for_action(action, live)
                    if (live.identity.subject_id != current.identity.subject_id
                            or live.client_id != current.client_id
                            or live.oauth_family_id != current.oauth_family_id
                            or live.session_version != current.session_version
                            or live_client != current_client):
                        return False
                    self._authorize_parameter_references(action, parameters, live_client)
                    self._authorize(action, live, resource_id, live_client,
                        authorized_targets=authorized_targets,
                        request_digest=request_digest,
                        idempotency_key=idempotency_key)
                    return True
                except Exception:
                    return False

            try:
                authorization_claim = coordinator.claim(
                    claim.operation_id, coordinator_binding,
                    validate_at_linearization)
                authorization_binding_digest = authorization_claim.binding_digest
                if not authorization_claim.created:
                    if authorization_claim.state == "completed":
                        if claim.state == "uncertain":
                            digest = authorization_claim.outcome_digest
                            if (not isinstance(digest, str) or len(digest) != 64
                                    or not callable(getattr(
                                        self.confirmation_store,
                                        "complete_reconciled", None))):
                                raise ActionUnavailable(
                                    "operation requires receipt reconciliation")
                            try:
                                self.confirmation_store.complete_reconciled(
                                    claim.operation_id, result_digest=digest)
                            except Exception:
                                raise ActionUnavailable(
                                    "operation requires receipt reconciliation") from None
                        return {"operation_id": claim.operation_id,
                                "status": "completed", "replayed": True,
                                "result_digest": authorization_claim.outcome_digest}
                    if authorization_claim.state not in {"dispatched", "uncertain"}:
                        raise ActionUnavailable(
                            "operation requires receipt reconciliation")
                    result = self._reconcile_command_receipt(
                        action, claim, authorization_claim,
                        authorization_binding_digest, {
                            "plugin": action_id.split(".", 1)[0],
                            "action": action.id,
                            "actor_ref": self.audit_reference(current.identity.subject_id),
                            "account_ref": (self.audit_reference(
                                current_client.access_account_id)
                                if current_client is not None else None),
                            "correlation_id": correlation_id,
                        })
                    if plugin_receipt_action and authorized_targets is None:
                        # The resolver has already validated the result schema
                        # and immutable command binding. Return the original
                        # action result so response-loss recovery is
                        # observationally idempotent.
                        return result
                    return {"status": "completed", "replayed": True,
                            "result_digest": self.confirmation_store.digest_result(result)}
            except AuthorizationClaimConflict:
                raise AssistantActionError(
                    "operation binding conflicts with an earlier claim") from None
            except AuthorizationClaimUnavailable as exc:
                try:
                    self.confirmation_store.finish(claim.operation_id, success=False,
                        error_code="authorization_claim_denied")
                except Exception:
                    pass
                raise ActionUnavailable(
                    "authorization changed before the operation was claimed") from exc
        if action.confirmation_required:
            if self.confirmation_store is None:
                raise ActionUnavailable("confirmation store is not configured")
            if claim is None:
                if not confirmation_token:
                    raise ConfirmationRequired("explicit confirmation is required")
                if not self.confirmation_store.consume(confirmation_token, binding):
                    raise InvalidConfirmation("confirmation is invalid, expired, mismatched, or already used")
                current = self._principal()
                current_client = self._context_for_action(action, current)
                self._authorize_parameter_references(action, parameters, current_client)
                self._authorize(action, current, resource_id, current_client,
                    authorized_targets=authorized_targets,
                    request_digest=request_digest, idempotency_key=idempotency_key)
        handler = self.handlers[action_id]
        # Write a sanitized attempt marker before allowing a side effect.
        fields = {
            "plugin": action_id.split(".", 1)[0], "action": action_id,
            "actor_ref": (self.audit_reference(principal.identity.subject_id)
                          if self.audit_reference else None),
            "account_ref": (self.audit_reference(client.access_account_id)
                            if self.audit_reference and client else None),
            "effect": action.effect, "risk": action.risk,
            "correlation_id": correlation_id,
        }
        if claim is not None:
            fields["operation_ref"] = self.audit_reference(claim.operation_id)
        try:
            if authorization_claim is not None:
                self.authorization_coordinator.mark_dispatched(
                    authorization_claim.command_id, authorization_binding_digest)
            self.audit.emit("assistant_action_started", fields)
        except Exception:
            if authorization_claim is not None:
                try:
                    self.authorization_coordinator.mark_uncertain(
                        authorization_claim.command_id, authorization_binding_digest)
                except Exception:
                    pass
            if claim is not None:
                try:
                    self.confirmation_store.finish(claim.operation_id, success=False,
                                                   error_code="audit_unavailable")
                except Exception:
                    pass
            raise ActionUnavailable("durable audit is unavailable") from None
        heartbeat_stop = None
        heartbeat_thread = None
        renew_execution_lease = (getattr(self.confirmation_store, "renew_execution_lease", None)
                                 if claim is not None else None)
        if callable(renew_execution_lease):
            from .assistant_action_store import EXECUTION_LEASE_SECONDS
            heartbeat_stop = threading.Event()

            def renew_lease_while_running():
                interval = max(1, EXECUTION_LEASE_SECONDS // 3)
                while not heartbeat_stop.wait(interval):
                    try:
                        if renew_execution_lease(claim.operation_id) is not True:
                            return
                    except Exception:
                        return

            heartbeat_thread = threading.Thread(target=renew_lease_while_running,
                                                name="assistant-action-lease", daemon=True)
            heartbeat_thread.start()
        edge_command = None
        try:
            is_host_edge_action = (
                authorized_targets is not None
                and action_id in self.host_receipt_resolvers)
            handler = self.handlers[action_id]
            handler_uses_action_context = self._handler_declares_action_context(handler)
            if handler_uses_action_context and is_host_edge_action:
                raise ActionUnavailable(
                    "edge handlers use the dedicated no-argument capability")
            if handler_uses_action_context and not callable(self.handler_context_scope):
                raise ActionUnavailable("host action context is unavailable")
            # Registry edge commands are Core-owned. Their private command ID
            # and binding digest stay in the Core capability/resolver closure;
            # the plugin receives only the short-lived no-argument capability.
            target_command = ({} if is_host_edge_action else
                ({"command_id": authorization_claim.command_id,
                  "binding_digest": authorization_binding_digest}
                 if authorization_claim is not None and claim is not None else {}))
            if is_host_edge_action:
                factory = self.host_command_factories.get(action_id)
                if not callable(factory) or authorization_claim is None:
                    raise ActionUnavailable("host action command is unavailable")
                try:
                    edge_command = factory(
                        action=action, parameters=dict(parameters), principal=current,
                        client=current_client, resource_id=resource_id,
                        authorized_targets=authorized_targets,
                        command_id=authorization_claim.command_id,
                        binding_digest=authorization_binding_digest,
                        confirmation_resource_revision=binding.resource_revision,
                        policy_revision=policy_revision,
                        request_digest=request_digest, idempotency_key=idempotency_key,
                        correlation_id=correlation_id)
                except Exception:
                    raise ActionUnavailable("host action command is unavailable") from None
                if not callable(getattr(edge_command, "apply", None)):
                    raise ActionUnavailable("host action command is unavailable")
                target_command["resource_account_edge_command"] = edge_command
            from contextlib import ExitStack
            with ExitStack() as scopes:
                host_lease = None
                if (callable(self.handler_context_scope)
                        and action_id not in self.core_action_ids):
                    host_lease = scopes.enter_context(self.handler_context_scope(
                        action, principal, client))
                handler_kwargs = {
                    "parameters": dict(parameters), "principal": principal,
                    "client": client, "resource_id": resource_id,
                    "idempotency_key": idempotency_key, **target_command,
                    **({"authorized_targets": authorized_targets}
                       if authorized_targets is not None
                       and not is_host_edge_action else {}),
                }
                action_context = None
                if handler_uses_action_context:
                    if host_lease is None:
                        raise ActionUnavailable("host action context is unavailable")
                    context_lease = _ActionContextLease()

                    def revalidate_bound_action():
                        try:
                            if (not context_lease.active()
                                    or getattr(host_lease, "active", False) is not True):
                                return False
                            live = self._principal()
                            live_client = self._context_for_action(action, live)
                            bound_identity = principal.identity
                            live_identity = live.identity
                            same_identity = (
                                live_identity.subject_id == bound_identity.subject_id
                                and live_identity.role == bound_identity.role
                                and live_identity.authenticated is True
                                and bound_identity.authenticated is True
                                and live_identity.account_id in {
                                    None, client.access_account_id}
                                and bound_identity.account_id in {
                                    None, client.access_account_id})
                            same_oauth_binding = (
                                live.client_id == principal.client_id
                                and live.oauth_scopes == principal.oauth_scopes
                                and live.session_version == principal.session_version
                                and live.account_ids == principal.account_ids
                                and live.oauth_family_id == principal.oauth_family_id)
                            if (not same_identity or not same_oauth_binding
                                    or live_client != client):
                                return False
                            self._authorize_parameter_references(
                                action, parameters, live_client)
                            self._authorize(action, live, resource_id, live_client,
                                request_digest=request_digest,
                                idempotency_key=idempotency_key)
                            if self._confirmation_policy(action) != (
                                    binding.confirmation_class,
                                    binding.confirmation_policy_revision):
                                return False
                            return (context_lease.active()
                                    and getattr(host_lease, "active", False) is True)
                        except Exception:
                            return False

                    refs = list(iter_resource_references(action.parameters, parameters))
                    if resource_id is not None and action.resource_type is not None:
                        refs.append((action.resource_type, resource_id))
                    action_context = _AssistantActionContext(
                        lease=context_lease, host_lease=host_lease,
                        revalidate=revalidate_bound_action,
                        values={
                            "plugin_id": action.id.split(".", 1)[0],
                            "action_id": action.id,
                            "action_version": action.version,
                            "capability": action.capability,
                            "scope": action.scope,
                            "client": client,
                            "service_key": action.service,
                            "resource_type": action.resource_type,
                            "resource_id": resource_id,
                            "resource_refs": tuple(dict.fromkeys(refs)),
                        })
                    handler_kwargs["assistant_action_context"] = action_context
                try:
                    if action_context is not None:
                        action_context.require_current()
                    result = handler(**handler_kwargs)
                finally:
                    if action_context is not None:
                        action_context._invalidate()
            if action.result_schema is not None:
                validate_parameters(action.result_schema, result)
            if (authorization_claim is not None
                    and _contains_private_command_id(result,
                        authorization_claim.command_id)):
                raise ActionUnavailable("plugin result exposed a private command handle")
            if authorization_claim is not None:
                status, receipt_result = self._validated_plugin_receipt(
                    action, self.receipt_resolvers.get(action_id),
                    command_id=authorization_claim.command_id,
                    binding_digest=authorization_binding_digest)
                same_result = json.dumps(receipt_result, ensure_ascii=False,
                    sort_keys=True, separators=(",", ":"), allow_nan=False) == json.dumps(
                    result, ensure_ascii=False, sort_keys=True,
                    separators=(",", ":"), allow_nan=False)
                if status != "completed" or not same_result:
                    raise ActionUnavailable(
                        "action outcome requires reconciliation")
        except Exception:
            if authorization_claim is not None:
                try:
                    self.authorization_coordinator.mark_uncertain(
                        authorization_claim.command_id, authorization_binding_digest)
                except Exception:
                    pass
            try:
                self.audit.emit("assistant_action_failed", {
                    **fields, "reason_code": "handler_error",
                })
            finally:
                if claim is not None:
                    try:
                        self.confirmation_store.finish(claim.operation_id, success=False,
                            error_code="handler_exception", uncertain=True)
                    except Exception:
                        pass
            # Plugin exception messages are untrusted and may contain private
            # host command handles or business data for multi-target commands.
            if authorization_claim is not None:
                raise ActionUnavailable(
                    "action outcome requires reconciliation") from None
            raise
        finally:
            if edge_command is not None:
                try:
                    edge_command.close()
                except Exception:
                    pass
            if heartbeat_stop is not None:
                heartbeat_stop.set()
            if heartbeat_thread is not None:
                heartbeat_thread.join(timeout=1)
        try:
            self.audit.emit("assistant_action_executed", fields)
        except Exception:
            if authorization_claim is not None:
                try:
                    self.authorization_coordinator.mark_uncertain(
                        authorization_claim.command_id, authorization_binding_digest)
                except Exception:
                    pass
            if claim is not None:
                try:
                    self.confirmation_store.finish(claim.operation_id, success=False,
                        error_code="audit_outcome_unavailable", uncertain=True)
                except Exception:
                    pass
            raise ActionUnavailable("action outcome could not be durably audited") from None
        if claim is not None:
            try:
                result_digest = self.confirmation_store.digest_result(result)
                if authorization_claim is not None:
                    self.authorization_coordinator.mark_completed(
                        authorization_claim.command_id, authorization_binding_digest,
                        result_digest)
                self.confirmation_store.finish(claim.operation_id, success=True,
                                               result_digest=result_digest)
            except Exception:
                raise ActionUnavailable("action outcome receipt is unavailable") from None
        return result

    def execute_approved(self, operation_id: str) -> Any:
        """Resume a confirmed operation without accepting new model parameters."""
        principal = self._principal()
        load_approved = getattr(self.confirmation_store, "approved_pending_for_execution", None)
        if (not self.require_durable_ledger or not callable(load_approved)
                or principal.oauth_scopes is None or principal.client_id is None
                or principal.session_version is None or principal.oauth_family_id is None):
            raise ActionUnavailable("approved action execution is unavailable")
        payload = load_approved(operation_id, actor_id=principal.identity.subject_id,
                                 session_version=principal.session_version)
        if (not isinstance(payload, dict) or payload.get("client_id") != principal.client_id
                or payload.get("family_id") != principal.oauth_family_id
                or payload.get("session_version") != principal.session_version
                or set(payload.get("oauth_scopes") or ()) != set(principal.oauth_scopes)):
            raise InvalidConfirmation("approved operation does not match this live OAuth grant")
        action_id = payload.get("action_id")
        action = self.actions.get(action_id)
        parameters = payload.get("parameters")
        idempotency_key = payload.get("idempotency_key")
        if (action is None or action.version != payload.get("action_version")
                or not isinstance(parameters, dict)
                or not isinstance(idempotency_key, str)):
            raise ActionUnavailable("approved action has changed or is unavailable")
        authorized_targets = None
        if payload.get("authorized_targets") is not None:
            from .resource_authorization import (
                AssistantActionTargetBinding, AuthorizedActionTargets)
            rows = payload["authorized_targets"]
            if not isinstance(rows, list) or len(rows) != 2:
                raise InvalidConfirmation("approved target binding is invalid")
            try:
                authorized_targets = AuthorizedActionTargets(tuple(
                    AssistantActionTargetBinding(**row) for row in rows))
            except Exception:
                raise InvalidConfirmation("approved target binding is invalid") from None
            if (authorized_targets.binding_digest
                    != payload.get("target_binding_hash")):
                raise InvalidConfirmation("approved target binding changed")
        return self.invoke(action_id, parameters,
            resource_id=payload.get("resource_id"),
            idempotency_key=idempotency_key,
            correlation_id=payload.get("correlation_id"),
            authorized_targets=authorized_targets)
