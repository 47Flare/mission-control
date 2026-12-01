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

from .assistant_action_schema import (
    iter_resource_references, resource_reference_types,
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
    validate_parameters_schema(parameters)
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


@dataclass(frozen=True)
class ConfirmationTicket:
    token: str | None
    expires_at: float
    operation_id: str | None = None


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
                 resource_revision: Callable[[AssistantAction, str, ClientContext | None], str | None] | None = None,
                 require_durable_ledger: bool = False,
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
        self.resource_revision = resource_revision
        self.require_durable_ledger = require_durable_ledger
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
        plugin_id = action.id.split(".", 1)[0]
        return self.plugin_states.get(plugin_id) == "enabled" and action.id in self.handlers

    def _context_for_action(self, action: AssistantAction, principal: ActionPrincipal,
                            target_account_id: str | None) -> ClientContext | None:
        if action.scope == "user":
            if target_account_id is not None:
                raise ActionDenied("user-scoped action cannot select an account")
            return self.client_context()
        if principal.oauth_scopes is None:
            if target_account_id is not None:
                raise ActionDenied("account selection is unavailable")
            return self.client_context()
        account_id = target_account_id
        if account_id is None and len(principal.account_ids) == 1:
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
                   resource_id: str | None, client: ClientContext | None = None) -> None:
        if action.scope != "resource" and resource_id is not None:
            raise ActionDenied("action does not accept a target resource")
        if action.operation == "admin" and principal.identity.role != "superadmin":
            raise ActionDenied("administrator identity is required")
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
        if action.scope == "resource":
            if (not resource_id or self.resource_check is None
                    or self.resource_check(action.resource_type, resource_id, client) is not True):
                raise ActionDenied("resource is unavailable in the active account")
        decision = self.authorization.authorize(AuthorizationRequest(
            identity=principal.identity, permission=action.capability,
            client=client,
            resource_id=resource_id, resource_type=action.resource_type))
        if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
            raise ActionDenied("action is not authorized")

    def _authorize_parameter_references(self, action: AssistantAction,
                                        parameters: Mapping[str, Any],
                                        client: ClientContext | None) -> None:
        references = tuple(iter_resource_references(action.parameters, parameters))
        if not references:
            return
        if (action.scope == "user" or client is None or self.resource_check is None):
            raise ActionDenied("resource reference is outside an authorized account")
        for resource_type, resource_id in references:
            if self.resource_check(resource_type, resource_id, client) is not True:
                raise ActionDenied("resource reference is unavailable in the active account")

    def discover(self) -> tuple[Mapping[str, Any], ...]:
        principal = self._principal()
        rows = []
        for action_id, action in sorted(self.actions.items()):
            if not self._is_live(action):
                continue
            try:
                authorized_resources = []
                authorized_accounts = []
                if action.scope == "user":
                    account_ids = (None,)
                elif principal.oauth_scopes is None:
                    account_ids = (None,)
                else:
                    account_ids = principal.account_ids
                for account_id in account_ids:
                    client = self._context_for_action(action, principal, account_id)
                    resource_ids = (None,)
                    if action.scope == "resource":
                        if client is None or self.resources_for_action is None:
                            continue
                        resource_ids = tuple(self.resources_for_action(action, client))
                        if (len(resource_ids) > 500
                                or any(not isinstance(item, str) or not item or len(item) > 256
                                       for item in resource_ids)):
                            continue
                    account_allowed = False
                    for resource_id in resource_ids:
                        try:
                            self._authorize(action, principal, resource_id, client)
                        except ActionDenied:
                            if action.scope != "resource":
                                raise
                            continue
                        account_allowed = True
                        if resource_id is not None:
                            authorized_resources.append(resource_id)
                    if account_allowed and client is not None:
                        authorized_accounts.append(client.access_account_id)
                if (action.scope == "resource" and not authorized_resources
                        or action.scope == "account" and not authorized_accounts):
                    continue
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
            if action.result_schema is not None:
                row["result_schema"] = dict(action.result_schema)
            if action.scope == "resource":
                row["available_resources"] = tuple(authorized_resources)
            if action.scope in {"account", "resource"} and principal.oauth_scopes is not None:
                row["available_accounts"] = tuple(authorized_accounts)
            rows.append(row)
        return tuple(rows)

    def _binding(self, action: AssistantAction, principal: ActionPrincipal,
                 parameters: Mapping[str, Any], resource_id: str | None,
                 idempotency_key: str, client: ClientContext | None = None) -> ConfirmationBinding:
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
            resource_revision=revision)

    def request_confirmation(self, action_id: str, parameters: Mapping[str, Any], *,
                             resource_id: str | None = None,
                             target_account_id: str | None = None,
                             idempotency_key: str) -> ConfirmationTicket:
        action = self.actions.get(action_id)
        if action is None or action_id not in self.handlers:
            raise ActionUnavailable("unknown action")
        validate_parameters(action.parameters, parameters)
        principal = self._principal()
        client = self._context_for_action(action, principal, target_account_id)
        self._authorize_parameter_references(action, parameters, client)
        self._authorize(action, principal, resource_id, client)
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
        }
        pending_payload = {
            "action_id": action.id, "action_version": action.version,
            "parameters": dict(parameters), "resource_id": resource_id,
            "target_account_id": client.access_account_id if client else None,
            "idempotency_key": idempotency_key,
            "resource_revision": binding.resource_revision,
            "actor_id": principal.identity.subject_id,
            "client_id": principal.client_id,
            "session_version": principal.session_version,
            "family_id": principal.oauth_family_id,
            "oauth_scopes": sorted(principal.oauth_scopes)
                if principal.oauth_scopes is not None else None,
        }
        ticket = None
        try:
            try:
                ticket = self.confirmation_store.issue(
                    binding, ttl_seconds=300, payload=pending_payload)
            except TypeError:
                # Compatibility with third-party synthetic stores implementing v1.
                if self.require_durable_ledger:
                    raise
                ticket = self.confirmation_store.issue(binding, ttl_seconds=300)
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
               resource_id: str | None = None, target_account_id: str | None = None,
               idempotency_key: str,
               confirmation_token: str | None = None) -> Any:
        action = self.actions.get(action_id)
        if action is None or action_id not in self.handlers:
            raise ActionUnavailable("unknown action")
        validate_parameters(action.parameters, parameters)
        principal = self._principal()
        client = self._context_for_action(action, principal, target_account_id)
        self._authorize_parameter_references(action, parameters, client)
        # Re-evaluate current identity, account, resource and grants on every call.
        self._authorize(action, principal, resource_id, client)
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
                                client)
        claim = None
        if callable(claim_method):
            try:
                claim = claim_method(binding, confirmation_token=None,
                                     confirmation_required=action.confirmation_required)
            except Exception as exc:
                from .assistant_action_store import (
                    ActionAlreadyRunning, ActionLedgerError, ActionOutcomeUncertain,
                    ActionPreviouslyFailed, IdempotencyConflict,
                )
                if isinstance(exc, IdempotencyConflict):
                    raise AssistantActionError("idempotency key conflicts with an earlier request") from None
                if isinstance(exc, ActionAlreadyRunning):
                    raise AssistantActionError("operation is already in progress") from None
                if isinstance(exc, ActionOutcomeUncertain):
                    raise AssistantActionError("operation outcome requires reconciliation") from None
                if isinstance(exc, ActionPreviouslyFailed):
                    raise AssistantActionError("operation cannot be retried automatically") from None
                if isinstance(exc, ActionLedgerError):
                    if action.confirmation_required:
                        raise InvalidConfirmation("confirmation is invalid, expired, or already used") from None
                    raise ActionUnavailable("durable action ledger refused the request") from None
                raise ActionUnavailable("durable action ledger is unavailable") from None
            if claim.replayed:
                return {"operation_id": claim.operation_id, "status": claim.state,
                        "result_digest": claim.result_digest}
            # Consume/claim is atomic; re-check current authority immediately before work.
            try:
                current = self._principal()
                current_client = self._context_for_action(action, current, target_account_id)
                self._authorize_parameter_references(action, parameters, current_client)
                self._authorize(action, current, resource_id, current_client)
            except Exception:
                try:
                    self.confirmation_store.finish(claim.operation_id, success=False,
                                                   error_code="authorization_changed")
                except Exception:
                    pass
                raise
        elif self.require_durable_ledger:
            raise ActionUnavailable("durable action ledger is required")
        if action.confirmation_required:
            if self.confirmation_store is None:
                raise ActionUnavailable("confirmation store is not configured")
            if claim is None:
                if not confirmation_token:
                    raise ConfirmationRequired("explicit confirmation is required")
                if not self.confirmation_store.consume(confirmation_token, binding):
                    raise InvalidConfirmation("confirmation is invalid, expired, mismatched, or already used")
                current = self._principal()
                current_client = self._context_for_action(action, current, target_account_id)
                self._authorize_parameter_references(action, parameters, current_client)
                self._authorize(action, current, resource_id, current_client)
        handler = self.handlers[action_id]
        # Write a sanitized attempt marker before allowing a side effect.
        fields = {
            "plugin": action_id.split(".", 1)[0], "action": action_id,
            "actor_ref": (self.audit_reference(principal.identity.subject_id)
                          if self.audit_reference else None),
            "account_ref": (self.audit_reference(client.access_account_id)
                            if self.audit_reference and client else None),
            "effect": action.effect, "risk": action.risk,
        }
        if claim is not None:
            fields["operation_ref"] = self.audit_reference(claim.operation_id)
        try:
            self.audit.emit("assistant_action_started", fields)
        except Exception:
            if claim is not None:
                try:
                    self.confirmation_store.finish(claim.operation_id, success=False,
                                                   error_code="audit_unavailable")
                except Exception:
                    pass
            raise ActionUnavailable("durable audit is unavailable") from None
        try:
            result = handler(parameters=dict(parameters), principal=principal,
                             client=client, resource_id=resource_id,
                             idempotency_key=idempotency_key)
            if action.result_schema is not None:
                validate_parameters(action.result_schema, result)
        except Exception:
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
            raise
        try:
            self.audit.emit("assistant_action_executed", fields)
        except Exception:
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
        return self.invoke(action_id, parameters,
            resource_id=payload.get("resource_id"),
            target_account_id=payload.get("target_account_id"),
            idempotency_key=idempotency_key)
