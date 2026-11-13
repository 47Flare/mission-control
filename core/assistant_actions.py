"""Experimental, host-mediated plugin actions for optional assistants.

This module defines contracts and a fail-closed broker. It is not wired to an
HTTP endpoint or a production confirmation store; callers must provide those
host-owned components before enabling action execution.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
import json
import re
import secrets
import threading
import time
from typing import Any, Callable, Protocol

from .assistant_action_schema import validate_parameters, validate_parameters_schema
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
    confirmation_required: bool

    @property
    def qualified_id(self) -> str:
        return self.id


def parse_assistant_action(value: Mapping, *, plugin_id: str,
                           plugin_permissions: tuple[str, ...]) -> AssistantAction:
    """Validate one declared action. Metadata never grants the capability."""
    keys = {"id", "name", "description", "result", "version", "parameters", "capability",
            "scope", "resource_type", "risk", "effect", "confirmation_required"}
    if not isinstance(value, Mapping) or set(value) != keys:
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
    validate_parameters_schema(parameters)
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
    confirmation = value["confirmation_required"]
    if type(confirmation) is not bool or ((effect == "write" or risk in {"high", "critical"})
                                           and confirmation is not True):
        raise ValueError("write and high-risk actions require confirmation")
    return AssistantAction(
        id=f"{plugin_id}.{action_id}", name=dict(value["name"]),
        description=dict(value["description"]), result=dict(value["result"]), version=version,
        parameters=dict(parameters), capability=capability, scope=scope,
        resource_type=resource_type, risk=risk, effect=effect,
        confirmation_required=confirmation)


@dataclass(frozen=True)
class ActionPrincipal:
    identity: Identity
    client: ClientContext | None


@dataclass(frozen=True)
class ConfirmationBinding:
    actor_id: str
    account_id: str | None
    action_id: str
    action_version: str
    parameters_hash: str
    resource_id: str | None
    idempotency_key: str


@dataclass(frozen=True)
class ConfirmationTicket:
    token: str
    expires_at: float


class ConfirmationStore(Protocol):
    def issue(self, binding: ConfirmationBinding, *, ttl_seconds: int) -> ConfirmationTicket: ...
    def consume(self, token: str, binding: ConfirmationBinding) -> bool: ...


class InMemoryConfirmationStore:
    """Thread-safe synthetic store for tests only; never a production backend."""
    def __init__(self, clock: Callable[[], float] = time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._items: dict[str, tuple[ConfirmationBinding, float]] = {}

    def issue(self, binding: ConfirmationBinding, *, ttl_seconds: int) -> ConfirmationTicket:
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
        self.clock = clock

    @classmethod
    def from_manager(cls, manager, **host_services):
        """Build the broker inputs from one composed PluginManager snapshot."""
        actions = {}
        handlers = {}
        for action_id, metadata in manager.assistant_actions.items():
            plugin_id = action_id.split(".", 1)[0]
            source = manager.sources.get(plugin_id)
            if source is None or manager.states.get(plugin_id) != "enabled":
                continue
            parsed = parse_assistant_action(
                metadata, plugin_id=plugin_id,
                plugin_permissions=source.manifest.permissions)
            if parsed.id != action_id:
                raise ActionUnavailable("manager action identity is inconsistent")
            handler = manager.assistant_action_handlers.get(action_id)
            if handler is None:
                continue
            actions[action_id] = parsed
            handlers[action_id] = handler
        return cls(actions=actions, handlers=handlers,
                   plugin_states=manager.states, **host_services)

    def _principal(self) -> ActionPrincipal:
        identity = self.identity()
        if identity is None or identity.authenticated is not True:
            raise ActionDenied("authenticated identity required")
        client = self.client_context()
        return ActionPrincipal(identity, client)

    def _is_live(self, action: AssistantAction) -> bool:
        plugin_id = action.id.split(".", 1)[0]
        return self.plugin_states.get(plugin_id) == "enabled" and action.id in self.handlers

    def _authorize(self, action: AssistantAction, principal: ActionPrincipal,
                   resource_id: str | None) -> None:
        if not self._is_live(action):
            raise ActionUnavailable("action is not active")
        if (self.availability_check is None
                or self.availability_check(action, principal.client) is not True):
            raise ActionUnavailable("action service or package is unavailable")
        if action.scope in {"account", "resource"} and principal.client is None:
            raise ActionDenied("active account is required")
        if action.scope == "resource":
            if (not resource_id or self.resource_check is None
                    or self.resource_check(action.resource_type, resource_id, principal.client) is not True):
                raise ActionDenied("resource is unavailable in the active account")
        decision = self.authorization.authorize(AuthorizationRequest(
            identity=principal.identity, permission=action.capability,
            client=principal.client,
            resource_id=resource_id, resource_type=action.resource_type))
        if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
            raise ActionDenied("action is not authorized")

    def discover(self) -> tuple[Mapping[str, Any], ...]:
        principal = self._principal()
        rows = []
        for action_id, action in sorted(self.actions.items()):
            if not self._is_live(action):
                continue
            resource_ids = (None,)
            if action.scope == "resource":
                if principal.client is None or self.resources_for_action is None:
                    continue
                resource_ids = tuple(self.resources_for_action(action, principal.client))
                if not resource_ids:
                    continue
            try:
                authorized_resources = []
                for resource_id in resource_ids:
                    try:
                        self._authorize(action, principal, resource_id)
                    except ActionDenied:
                        if action.scope != "resource":
                            raise
                        continue
                    if resource_id is not None:
                        authorized_resources.append(resource_id)
                if action.scope == "resource" and not authorized_resources:
                    continue
            except (ActionDenied, ActionUnavailable):
                continue
            row = {"id": action.id, "plugin": action.id.split(".", 1)[0],
                         "name": dict(action.name),
                         "description": dict(action.description), "result": dict(action.result),
                         "version": action.version,
                         "scope": action.scope, "resource_type": action.resource_type,
                         "risk": action.risk, "effect": action.effect,
                         "confirmation_required": action.confirmation_required,
                         "parameters": dict(action.parameters)}
            if action.scope == "resource":
                row["available_resources"] = tuple(authorized_resources)
            rows.append(row)
        return tuple(rows)

    @staticmethod
    def _binding(action: AssistantAction, principal: ActionPrincipal,
                 parameters: Mapping[str, Any], resource_id: str | None,
                 idempotency_key: str) -> ConfirmationBinding:
        canonical = json.dumps(parameters, ensure_ascii=False, sort_keys=True,
                               separators=(",", ":"), allow_nan=False)
        return ConfirmationBinding(
            actor_id=principal.identity.subject_id,
            account_id=principal.client.access_account_id if principal.client else None,
            action_id=action.id, action_version=action.version,
            parameters_hash=sha256(canonical.encode()).hexdigest(),
            resource_id=resource_id, idempotency_key=idempotency_key)

    def request_confirmation(self, action_id: str, parameters: Mapping[str, Any], *,
                             resource_id: str | None = None,
                             idempotency_key: str) -> ConfirmationTicket:
        action = self.actions.get(action_id)
        if action is None or action_id not in self.handlers:
            raise ActionUnavailable("unknown action")
        validate_parameters(action.parameters, parameters)
        principal = self._principal()
        self._authorize(action, principal, resource_id)
        if not action.confirmation_required:
            raise ActionUnavailable("this action does not use confirmation tickets")
        if (not isinstance(idempotency_key, str)
                or re.fullmatch(r"[A-Za-z0-9_-]{16,128}", idempotency_key) is None):
            raise AssistantActionError("a bounded idempotency key is required")
        if self.confirmation_store is None:
            raise ActionUnavailable("confirmation store is not configured")
        binding = self._binding(action, principal, parameters, resource_id, idempotency_key)
        return self.confirmation_store.issue(binding, ttl_seconds=300)

    def invoke(self, action_id: str, parameters: Mapping[str, Any], *,
               resource_id: str | None = None, idempotency_key: str,
               confirmation_token: str | None = None) -> Any:
        action = self.actions.get(action_id)
        if action is None or action_id not in self.handlers:
            raise ActionUnavailable("unknown action")
        validate_parameters(action.parameters, parameters)
        principal = self._principal()
        # Re-evaluate current identity, account, resource and grants on every call.
        self._authorize(action, principal, resource_id)
        if not isinstance(idempotency_key, str) or re.fullmatch(
                r"[A-Za-z0-9_-]{16,128}", idempotency_key) is None:
            raise AssistantActionError("a bounded idempotency key is required")
        if action.confirmation_required:
            if self.confirmation_store is None:
                raise ActionUnavailable("confirmation store is not configured")
            if not confirmation_token:
                raise ConfirmationRequired("explicit confirmation is required")
            binding = self._binding(action, principal, parameters, resource_id, idempotency_key)
            if not self.confirmation_store.consume(confirmation_token, binding):
                raise InvalidConfirmation("confirmation is invalid, expired, mismatched, or already used")
            # Reauthorize after consuming confirmation, immediately before execution.
            self._authorize(action, self._principal(), resource_id)
        handler = self.handlers[action_id]
        # Write a sanitized attempt marker before allowing a side effect.
        fields = {
            "plugin": action_id.split(".", 1)[0], "action": action_id,
            "actor_ref": (self.audit_reference(principal.identity.subject_id)
                          if self.audit_reference else None),
            "account_ref": (self.audit_reference(principal.client.access_account_id)
                            if self.audit_reference and principal.client else None),
            "effect": action.effect, "risk": action.risk,
        }
        if self.audit_reference is None:
            raise ActionUnavailable("host audit pseudonymizer is not configured")
        self.audit.emit("assistant_action_started", fields)
        try:
            result = handler(parameters=dict(parameters), principal=principal,
                             resource_id=resource_id, idempotency_key=idempotency_key)
        except Exception as exc:
            self.audit.emit("assistant_action_failed", {
                **fields, "error_type": type(exc).__name__,
            })
            raise
        self.audit.emit("assistant_action_executed", fields)
        return result
