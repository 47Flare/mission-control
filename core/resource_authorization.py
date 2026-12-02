"""Host-owned, operation-scoped authorization for Superadmin resource actions.

This capability does not create a client identity or session. It records an
explicit Superadmin action against one active account, service, resource and
declared operation. The opaque reference is short-lived, session-bound and
revalidated against live Core state before every use.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from types import SimpleNamespace
from types import MappingProxyType
from typing import Callable, Mapping

from flask import has_request_context, request, session

from .contracts import ClientContext, Identity, ResourceAuthorizationGrant


_ID = re.compile(r"^[a-z][a-z0-9_.:-]{0,127}$")
_OPAQUE = re.compile(r"^[A-Za-z0-9_-]{40,128}$")
_PERMISSION = re.compile(r"^[a-z][a-z0-9_-]*:[a-z][a-z0-9_.-]*$")
_UTC = timezone.utc


@dataclass(frozen=True)
class AssistantActionTargetPolicy:
    """Host-owned binding between a command action and its target provider."""

    command_plugin_id: str
    command_service_key: str
    capability: str
    oauth_scope: str
    target_provider_id: str
    target_resource_type: str
    target_service_key: str
    relation_type: str
    confirmation_class: str
    slots: tuple[str, ...] = ("source", "destination")

    def __post_init__(self):
        if (any(not _valid_id(value) for value in (
                    self.command_plugin_id, self.command_service_key,
                    self.target_provider_id, self.target_resource_type,
                    self.target_service_key, self.relation_type))
                or not isinstance(self.capability, str)
                or _PERMISSION.fullmatch(self.capability) is None
                or self.oauth_scope not in {
                    "mcp:read", "mcp:write", "mcp:execute", "mcp:delete", "mcp:admin"}
                or self.confirmation_class != "privileged"
                or self.slots != ("source", "destination")):
            raise ValueError("assistant_action_target_policy_invalid")


def _now():
    return datetime.now(_UTC)


def _iso(value):
    return value.astimezone(_UTC).isoformat(timespec="seconds")


def _valid_id(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


@dataclass(frozen=True)
class ResourceOperationPolicy:
    """One host-approved plugin operation and its Core permission boundary."""

    permission: str
    required_permissions: tuple[str, ...]
    methods: tuple[str, ...]
    gateway_methods: tuple[str, ...] = ()
    max_ttl_seconds: int = 300
    gateway_targets: tuple[str, ...] = ()
    # Exact host allowlist for OAuth-bound assistant operations. A manifest
    # declaration alone never populates this mapping.
    assistant_action_versions: Mapping[str, str] = field(default_factory=dict)
    # Exact, host-owned target shape for multi-target assistant actions. Values
    # are ordered slots; plugin manifests cannot add or broaden these bindings.
    assistant_action_target_slots: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    assistant_action_policy_revisions: Mapping[str, str] = field(default_factory=dict)
    assistant_action_target_bindings: Mapping[str, AssistantActionTargetPolicy] = field(
        default_factory=dict)

    def __post_init__(self):
        if (not isinstance(self.permission, str)
                or _PERMISSION.fullmatch(self.permission) is None
                or not isinstance(self.required_permissions, tuple)
                or not self.required_permissions
                or any(_PERMISSION.fullmatch(value) is None
                       for value in self.required_permissions)
                or self.permission not in self.required_permissions
                or len(set(self.required_permissions)) != len(self.required_permissions)
                or not isinstance(self.methods, tuple) or not self.methods
                or any(method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
                       for method in self.methods)
                or not isinstance(self.gateway_methods, tuple)
                or any(method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
                       for method in self.gateway_methods)
                or type(self.max_ttl_seconds) is not int
                or not 1 <= self.max_ttl_seconds <= 3600
                or not isinstance(self.gateway_targets, tuple)
                or any(not _valid_id(target) for target in self.gateway_targets)
                or not isinstance(self.assistant_action_versions, Mapping)
                or len(self.assistant_action_versions) > 256
                or any(not isinstance(action_id, str)
                       or re.fullmatch(r"[a-z][a-z0-9-]{0,62}\.[a-z][a-z0-9_.-]{0,79}",
                                       action_id) is None
                       or not isinstance(version, str)
                       or re.fullmatch(r"\d{1,6}\.\d{1,6}\.\d{1,6}", version) is None
                       for action_id, version in self.assistant_action_versions.items())
                or not isinstance(self.assistant_action_target_slots, Mapping)
                or set(self.assistant_action_target_slots) - set(self.assistant_action_versions)
                or any(not isinstance(slots, tuple) or len(slots) != 2
                       or slots != ("source", "destination")
                       for slots in self.assistant_action_target_slots.values())
                or not isinstance(self.assistant_action_policy_revisions, Mapping)
                or set(self.assistant_action_policy_revisions)
                   != set(self.assistant_action_target_slots)
                or not isinstance(self.assistant_action_target_bindings, Mapping)
                or set(self.assistant_action_target_bindings)
                   != set(self.assistant_action_target_slots)
                or any(not isinstance(value, AssistantActionTargetPolicy)
                       for value in self.assistant_action_target_bindings.values())
                or any(not isinstance(revision, str)
                       or re.fullmatch(r"[A-Za-z0-9._-]{1,64}", revision) is None
                       for revision in self.assistant_action_policy_revisions.values())):
            raise ValueError("resource_authorization_policy_invalid")
        object.__setattr__(self, "assistant_action_versions",
                           MappingProxyType(dict(self.assistant_action_versions)))
        object.__setattr__(self, "assistant_action_target_slots",
                           MappingProxyType(dict(self.assistant_action_target_slots)))
        object.__setattr__(self, "assistant_action_policy_revisions",
                           MappingProxyType(dict(self.assistant_action_policy_revisions)))
        object.__setattr__(self, "assistant_action_target_bindings",
                           MappingProxyType(dict(self.assistant_action_target_bindings)))


@dataclass(frozen=True)
class AssistantActionTargetBinding:
    """Canonical target resolved by Core, never supplied as authority by a plugin."""

    slot: str
    kind: str
    resource_type: str
    resource_id: str
    account_id: str
    service_id: str | None
    revision: str

    def __post_init__(self):
        if (self.slot not in {"source", "destination"}
                or self.kind not in {"resource", "account"}
                or not _valid_id(self.resource_type)
                or not isinstance(self.resource_id, str) or not self.resource_id
                or len(self.resource_id) > 256
                or not isinstance(self.account_id, str) or not self.account_id
                or len(self.account_id) > 128
                or (self.kind == "resource" and
                    (not isinstance(self.service_id, str) or not self.service_id))
                or (self.kind == "account" and
                    (not isinstance(self.service_id, str) or not self.service_id))
                or not isinstance(self.revision, str) or not self.revision
                or len(self.revision) > 256):
            raise ValueError("assistant_action_target_binding_invalid")
        if self.kind == "account" and (
                self.slot != "destination" or self.resource_type != "account"
                or self.resource_id != self.account_id
                or self.service_id is None):
            raise ValueError("assistant_action_target_binding_invalid")


@dataclass(frozen=True)
class AuthorizedActionTargets:
    """Read-only host-minted projection for an approved multi-target handler."""

    bindings: tuple[AssistantActionTargetBinding, ...]

    def __post_init__(self):
        if (not isinstance(self.bindings, tuple) or len(self.bindings) != 2
                or tuple(item.slot for item in self.bindings)
                != ("source", "destination")
                or any(not isinstance(item, AssistantActionTargetBinding)
                       for item in self.bindings)):
            raise ValueError("assistant_action_targets_invalid")

    def for_slot(self, slot: str) -> AssistantActionTargetBinding:
        for binding in self.bindings:
            if binding.slot == slot:
                return binding
        raise KeyError(slot)

    @property
    def binding_digest(self) -> str:
        canonical = [
            {"slot": item.slot, "kind": item.kind,
             "resource_type": item.resource_type, "resource_id": item.resource_id,
             "account_id": item.account_id, "service_id": item.service_id,
             "revision": item.revision}
            for item in self.bindings
        ]
        return hashlib.sha256(json.dumps(
            canonical, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class PluginResourceAuthorizationPolicy:
    plugin_id: str
    service_key: str
    resource_type: str
    operations: Mapping[str, ResourceOperationPolicy]

    def __post_init__(self):
        if (not _valid_id(self.plugin_id) or not _valid_id(self.service_key)
                or not _valid_id(self.resource_type)
                or not isinstance(self.operations, Mapping) or not self.operations
                or any(not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", key)
                       or not isinstance(value, ResourceOperationPolicy)
                       for key, value in self.operations.items())):
            raise ValueError("resource_authorization_policy_invalid")
        if any(not action_id.startswith(self.plugin_id + ".")
               for operation in self.operations.values()
               for action_id in operation.assistant_action_versions):
            raise ValueError("resource_authorization_policy_invalid")
        object.__setattr__(self, "operations", MappingProxyType(dict(self.operations)))

    def validate_gateway_policy(self, policy):
        operation_name = getattr(policy, "admin_operation", None)
        operation = self.operations.get(operation_name) if operation_name else None
        return bool(operation is not None
                    and self.plugin_id == getattr(policy, "plugin_id", None)
                    and self.service_key == getattr(policy, "service_key", None)
                    and self.resource_type == getattr(policy, "resource_type", None)
                    and operation.permission == getattr(policy, "permission", None)
                    and tuple(operation.required_permissions)
                    == tuple(getattr(policy, "required_permissions", ()))
                    and bool(operation.gateway_methods)
                    and set(getattr(policy, "methods", ())).issubset(
                        set(operation.gateway_methods))
                    and getattr(policy, "target_id", None) in operation.gateway_targets)


def standalone_sql_manager_authorization_policy():
    """Return the host-owned SQL operation map shared by runtime and preflight."""
    sql_admin_operations = {
        "view": ResourceOperationPolicy(
            permission="sql-manager:view",
            required_permissions=("sql-manager:view",),
            methods=("POST",), gateway_methods=("GET", "HEAD"),
            max_ttl_seconds=900,
            gateway_targets=("sql-manager.database",)),
        "manage": ResourceOperationPolicy(
            permission="sql-manager:manage",
            required_permissions=("sql-manager:manage",), methods=("POST",)),
        "delete": ResourceOperationPolicy(
            permission="sql-manager:delete",
            required_permissions=("sql-manager:delete",), methods=("POST",)),
        "sql-write": ResourceOperationPolicy(
            permission="sql-manager:sql-write",
            required_permissions=("sql-manager:view", "sql-manager:sql-write"),
            methods=("POST",), gateway_methods=("GET", "HEAD", "POST"),
            max_ttl_seconds=900,
            gateway_targets=("sql-manager.database.write",)),
    }
    return PluginResourceAuthorizationPolicy(
        plugin_id="sql-manager", service_key="sql-manager.sql",
        resource_type="database", operations=sql_admin_operations)


def merge_sql_manager_assistant_action_extension(base, extensions):
    """Merge only the reviewed database edge action into the Core SQL policy.

    SQL authorization remains Core-owned. Distribution configuration may add
    this one exact assistant-action binding, but cannot replace or widen any
    existing SQL operation.
    """
    action_id = "sql-manager.database.associate"
    if (not isinstance(base, PluginResourceAuthorizationPolicy)
            or base.plugin_id != "sql-manager"
            or base.service_key != "sql-manager.sql"
            or base.resource_type != "database"
            or not isinstance(extensions, (tuple, list))
            or len(extensions) != 1):
        raise ValueError("sql_assistant_action_extension_invalid")
    extension = extensions[0]
    if (not isinstance(extension, PluginResourceAuthorizationPolicy)
            or extension.plugin_id != "sql-manager"
            or extension.service_key != "sql-manager.sql"
            or extension.resource_type != "database"
            or set(extension.operations) != {"admin"}):
        raise ValueError("sql_assistant_action_extension_invalid")
    operation = extension.operations["admin"]
    target = operation.assistant_action_target_bindings.get(action_id)
    if (operation.permission != "sql-manager:manage"
            or operation.required_permissions != ("sql-manager:manage",)
            or operation.methods != ("POST",)
            or operation.max_ttl_seconds != 300
            or operation.gateway_methods or operation.gateway_targets
            or operation.assistant_action_versions != {action_id: "1.0.0"}
            or operation.assistant_action_target_slots != {
                action_id: ("source", "destination")}
            or operation.assistant_action_policy_revisions != {
                action_id: "patricia-sql-database-assoc-v1"}
            or set(operation.assistant_action_target_bindings) != {action_id}
            or target is None
            or target.command_plugin_id != "sql-manager"
            or target.command_service_key != "sql-manager.sql"
            or target.capability != "sql-manager:manage"
            or target.oauth_scope != "mcp:admin"
            or target.target_provider_id != "sql-manager"
            or target.target_resource_type != "database"
            or target.target_service_key != "sql-manager.sql"
            or target.relation_type != "sql-manager.database-account-association.v1"
            or target.confirmation_class != "privileged"
            or target.slots != ("source", "destination")):
        raise ValueError("sql_assistant_action_extension_not_approved")
    if "admin" in base.operations:
        raise ValueError("sql_assistant_action_extension_conflicts")
    operations = dict(base.operations)
    operations["admin"] = operation
    return PluginResourceAuthorizationPolicy(
        plugin_id=base.plugin_id, service_key=base.service_key,
        resource_type=base.resource_type, operations=operations)


class ResourceAuthorizationDenied(PermissionError):
    """Sanitized fail-closed authorization error."""


class SQLiteResourceAuthorizationProvider:
    """Host provider scoped to approved plugin operations.

    All supplied callbacks are host-owned. Plugin-facing calls derive actor,
    role and session binding from the live Core request; callers cannot pass
    identity, role, permissions, service IDs or session bindings.
    """

    def __init__(self, database_path, *, policies: Mapping[
            str, PluginResourceAuthorizationPolicy
            | tuple[PluginResourceAuthorizationPolicy, ...]
            | list[PluginResourceAuthorizationPolicy]],
                 identity, account_context_resolver: Callable,
                 account_is_active: Callable, services_for_account: Callable,
                 service_is_active: Callable, plugin_is_active: Callable,
                 resource_is_active: Callable, admin_authorize: Callable,
                 admin_authorization_is_live: Callable,
                 assistant_action_admin_authorization_is_live: Callable | None = None,
                 assistant_action_targets_are_live: Callable | None = None,
                 plugin_permission_is_declared: Callable, audit: Callable,
                 oauth_family_is_active: Callable | None = None,
                 authorization_coordinator=None,
                 clock: Callable = _now):
        self.path = Path(database_path)
        # A legacy value is one policy. New compositions may provide a tuple of
        # policies for the same plugin; each policy remains independently
        # host-approved and is indexed by its exact service/resource boundary.
        self.policies = {}
        for plugin_id, configured in dict(policies).items():
            values = ((configured,) if isinstance(
                configured, PluginResourceAuthorizationPolicy) else configured)
            if (not isinstance(values, (tuple, list)) or not values
                    or any(not isinstance(value, PluginResourceAuthorizationPolicy)
                           or value.plugin_id != plugin_id for value in values)):
                raise ValueError("resource_authorization_host_configuration_invalid")
            for value in values:
                key = (plugin_id, value.service_key, value.resource_type)
                if key in self.policies:
                    raise ValueError("resource_authorization_host_configuration_invalid")
                self.policies[key] = value
        self._identity = identity
        self._account_context = account_context_resolver
        self._account_is_active = account_is_active
        self._services_for_account = services_for_account
        self._service_is_active = service_is_active
        self._plugin_is_active = plugin_is_active
        self._resource_is_active = resource_is_active
        self._admin_authorize = admin_authorize
        self._admin_authorization_is_live = admin_authorization_is_live
        self._assistant_action_admin_authorization_is_live = (
            assistant_action_admin_authorization_is_live)
        self._assistant_action_targets_are_live = assistant_action_targets_are_live
        self._plugin_permission_is_declared = plugin_permission_is_declared
        self._audit = audit
        self._oauth_family_is_active = oauth_family_is_active
        self.authorization_coordinator = authorization_coordinator
        self.clock = clock
        if (not self.policies
                or any(not callable(callback) for callback in (
                    account_context_resolver, account_is_active, services_for_account,
                    service_is_active, plugin_is_active, resource_is_active,
                    admin_authorize, admin_authorization_is_live,
                    plugin_permission_is_declared, audit))):
            raise ValueError("resource_authorization_host_configuration_invalid")
        self.initialize()

    def _connect(self):
        if self.path.is_symlink():
            raise ResourceAuthorizationDenied("authorization_store_unavailable")
        if self.path.exists() and os.name != "nt":
            info = self.path.stat()
            if stat.S_IMODE(info.st_mode) & 0o077 or info.st_uid != os.geteuid():
                raise ResourceAuthorizationDenied("authorization_store_unavailable")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        old_umask = os.umask(0o077)
        try:
            if self.authorization_coordinator is not None:
                from .authorization_coordinator import coordinated_sqlite_connect
                db = coordinated_sqlite_connect(
                    self.path, coordinator=self.authorization_coordinator,
                    timeout=5, isolation_level=None)
            else:
                db = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
        finally:
            os.umask(old_umask)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def initialize(self):
        db = self._connect()
        try:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS resource_authorizations (
                    ref_hash TEXT PRIMARY KEY, actor_id TEXT NOT NULL,
                    session_binding TEXT NOT NULL, session_version INTEGER NOT NULL,
                    account_id TEXT NOT NULL, plugin_id TEXT NOT NULL,
                    service_key TEXT NOT NULL, service_id TEXT NOT NULL,
                    resource_type TEXT NOT NULL, resource_id TEXT NOT NULL,
                    operation TEXT NOT NULL, permission TEXT NOT NULL,
                    required_permissions TEXT NOT NULL, gateway_target TEXT,
                    issued_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                    revoked_at TEXT, consumed_at TEXT
                );
                CREATE INDEX IF NOT EXISTS resource_authorizations_binding
                    ON resource_authorizations(session_binding, revoked_at, expires_at);
                CREATE TABLE IF NOT EXISTS assistant_action_resource_authorizations (
                    ref_hash TEXT PRIMARY KEY, actor_id TEXT NOT NULL,
                    session_version INTEGER NOT NULL, account_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL, action_id TEXT NOT NULL,
                    action_version TEXT NOT NULL, capability TEXT NOT NULL,
                    service_key TEXT NOT NULL, service_id TEXT NOT NULL,
                    resource_type TEXT NOT NULL, resource_id TEXT NOT NULL,
                    operation TEXT NOT NULL, client_hash TEXT NOT NULL,
                    family_hash TEXT NOT NULL, oauth_scope TEXT NOT NULL,
                    issued_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                    revoked_at TEXT
                );
                CREATE INDEX IF NOT EXISTS assistant_action_resource_binding
                    ON assistant_action_resource_authorizations(
                        family_hash, client_hash, actor_id, revoked_at, expires_at);
                CREATE TABLE IF NOT EXISTS assistant_action_target_authorizations (
                    ref_hash TEXT PRIMARY KEY, actor_id TEXT NOT NULL,
                    session_version INTEGER NOT NULL, plugin_id TEXT NOT NULL,
                    action_id TEXT NOT NULL, action_version TEXT NOT NULL,
                    capability TEXT NOT NULL, service_key TEXT NOT NULL,
                    operation TEXT NOT NULL, client_hash TEXT NOT NULL,
                    family_hash TEXT NOT NULL, oauth_scope TEXT NOT NULL,
                    policy_revision TEXT NOT NULL, target_binding_hash TEXT NOT NULL,
                    request_digest TEXT NOT NULL, idempotency_hash TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL, revoked_at TEXT
                );
                CREATE INDEX IF NOT EXISTS assistant_action_target_binding
                    ON assistant_action_target_authorizations(
                        family_hash, client_hash, actor_id, revoked_at, expires_at);
                CREATE UNIQUE INDEX IF NOT EXISTS assistant_action_target_idempotency
                    ON assistant_action_target_authorizations(
                        actor_id, family_hash, client_hash, action_id, idempotency_hash);
                CREATE TABLE IF NOT EXISTS resource_authorization_audit (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred_at TEXT NOT NULL, actor_hash TEXT NOT NULL,
                    account_hash TEXT NOT NULL, plugin_id TEXT NOT NULL,
                    service_key TEXT NOT NULL, resource_type TEXT NOT NULL,
                    resource_hash TEXT NOT NULL, operation TEXT NOT NULL,
                    permission TEXT NOT NULL, result TEXT NOT NULL, reason TEXT NOT NULL
                );
            """)
            db.execute("DELETE FROM resource_authorizations "
                       "WHERE revoked_at IS NOT NULL OR expires_at<=?",
                       (_iso(self.clock()),))
            db.execute("DELETE FROM assistant_action_resource_authorizations "
                       "WHERE revoked_at IS NOT NULL OR expires_at<=?",
                       (_iso(self.clock()),))
            db.execute("DELETE FROM assistant_action_target_authorizations "
                       "WHERE revoked_at IS NOT NULL OR expires_at<=?",
                       (_iso(self.clock()),))
        finally:
            db.close()
        if os.name != "nt":
            os.chmod(self.path, 0o600)

    def for_plugin(self, plugin_id, permissions=(), services=(), resource_types=()):
        """Return an immutable plugin-bound view only when host policy matches."""
        policies = tuple(value for (configured_plugin, _service, _resource), value
                         in self.policies.items() if configured_plugin == plugin_id)
        if (not policies or not isinstance(permissions, (tuple, list, set, frozenset))
                or not isinstance(services, (tuple, list, set, frozenset))
                or not isinstance(resource_types, (tuple, list, set, frozenset))
                or any(policy.service_key not in services or policy.resource_type not in resource_types
                       or any(operation.permission not in permissions
                              or not set(operation.required_permissions).issubset(set(permissions))
                              for operation in policy.operations.values())
                       for policy in policies)):
            raise ResourceAuthorizationDenied("authorization_capability_not_approved")
        return _PluginResourceAuthorization(self, policies, frozenset(permissions))

    def validate_gateway_policy(self, policy):
        configured = self.policies.get((getattr(policy, "plugin_id", None),
                                        getattr(policy, "service_key", None),
                                        getattr(policy, "resource_type", None)))
        return bool(configured and configured.validate_gateway_policy(policy))

    def _assistant_action_policy(self, action):
        plugin_id = action.id.split(".", 1)[0] if isinstance(
            getattr(action, "id", None), str) else None
        service_key = getattr(action, "service", None)
        resource_type = (getattr(action, "resource_type", None)
                         if getattr(action, "scope", None) == "resource" else "account")
        policy = self.policies.get((plugin_id, service_key, resource_type))
        operation = (policy.operations.get(getattr(action, "operation", None))
                     if policy is not None else None)
        allowed_version = (operation.assistant_action_versions.get(action.id)
                           if operation is not None else None)
        target_policy = (operation.assistant_action_target_bindings.get(action.id)
                         if operation is not None else None)
        if (policy is None or operation is None
                or allowed_version != getattr(action, "version", None)
                or operation.permission != getattr(action, "capability", None)
                or getattr(action, "oauth_scope", None) not in {
                    "mcp:read", "mcp:write", "mcp:execute", "mcp:delete", "mcp:admin"}
                or getattr(action, "scope", None) not in {"account", "resource"}
                or not isinstance(service_key, str)):
            return None, None
        if operation.assistant_action_target_slots.get(action.id) is not None:
            if (target_policy is None
                    or target_policy.command_plugin_id != plugin_id
                    or target_policy.command_service_key != service_key
                    or target_policy.capability != operation.permission
                    or target_policy.oauth_scope != getattr(action, "oauth_scope", None)):
                return None, None
        return policy, operation

    @staticmethod
    def _assistant_action_target_policy(action, operation):
        slots = operation.assistant_action_target_slots.get(action.id)
        return (slots if slots == ("source", "destination")
                and action.id in operation.assistant_action_target_bindings
                and getattr(action, "operation", None) == "admin"
                and getattr(action, "scope", None) == "resource"
                and getattr(action, "effect", None) == "write"
                and getattr(action, "risk", None) == "critical"
                and getattr(action, "confirmation_required", False) is True
                else None)

    def assistant_action_uses_targets(self, action) -> bool:
        policy, operation = self._assistant_action_policy(action)
        return bool(policy is not None and self._assistant_action_target_policy(
            action, operation) is not None)

    def assistant_action_policy_revision(self, action) -> str | None:
        """Return the exact host-owned target-action policy revision, if approved."""
        policy, operation = self._assistant_action_policy(action)
        if (policy is None or self._assistant_action_target_policy(action, operation) is None):
            return None
        revision = operation.assistant_action_policy_revisions.get(action.id)
        return revision if isinstance(revision, str) and revision else None

    def assistant_action_confirmation_policy(self, action):
        """Return host-owned confirmation class and revision for an exact edge action."""
        policy, operation = self._assistant_action_policy(action)
        if policy is None or operation is None:
            configured = [(candidate, operation_policy)
                for candidate in self.policies.values()
                for operation_policy in candidate.operations.values()
                if action.id in operation_policy.assistant_action_target_bindings]
            return ("invalid", "invalid") if configured else None
        if action.id not in operation.assistant_action_target_bindings:
            return None
        target_policy = operation.assistant_action_target_bindings.get(action.id)
        revision = operation.assistant_action_policy_revisions.get(action.id)
        if (self._assistant_action_target_policy(action, operation) is None
                or target_policy is None or target_policy.confirmation_class != "privileged"
                or not isinstance(revision, str) or not revision):
            return ("invalid", "invalid")
        return (target_policy.confirmation_class, revision)

    def assistant_action_target_binding(self, action):
        """Return the immutable host target tuple for one exact action, if approved."""
        policy, operation = self._assistant_action_policy(action)
        if (policy is None
                or self._assistant_action_target_policy(action, operation) is None):
            return None
        return operation.assistant_action_target_bindings.get(action.id)

    def _validate_assistant_action_targets(self, *, identity, action, policy,
                                           operation_policy, targets, account_ids,
                                           session_version):
        """Revalidate the Core-canonical source and destination as one binding."""
        slots = self._assistant_action_target_policy(action, operation_policy)
        if (slots is None or self._assistant_action_targets_are_live is None
                or not isinstance(targets, AuthorizedActionTargets)
                or not isinstance(account_ids, (tuple, list, set, frozenset))):
            raise ResourceAuthorizationDenied("assistant_action_targets_not_approved")
        source, destination = targets.bindings
        target_policy = operation_policy.assistant_action_target_bindings.get(action.id)
        if (source.kind != "resource" or destination.kind != "account"
                or target_policy is None
                or source.resource_type != target_policy.target_resource_type
                or source.service_id is None
                or source.account_id not in account_ids
                or destination.account_id not in account_ids
                or destination.resource_id != destination.account_id):
            raise ResourceAuthorizationDenied("assistant_action_target_binding_invalid")
        if (self._plugin_is_active(policy.plugin_id) is not True
                or self._plugin_is_active(target_policy.target_provider_id) is not True
                or any(self._plugin_permission_is_declared(
                    policy.plugin_id, permission) is not True
                    for permission in operation_policy.required_permissions)):
            raise ResourceAuthorizationDenied("assistant_action_policy_unavailable")
        services = [row for row in self._services_for_account(source.account_id)
                    if row.get("plugin_id") == target_policy.target_provider_id
                    and row.get("service_key") == target_policy.target_service_key
                    and row.get("status") == "active"
                    and row.get("catalog_status") == "active"]
        if len(services) != 1 or services[0].get("id") != source.service_id:
            raise ResourceAuthorizationDenied("assistant_action_source_service_changed")
        destination_services = [row for row in self._services_for_account(destination.account_id)
                    if row.get("plugin_id") == target_policy.target_provider_id
                    and row.get("service_key") == target_policy.target_service_key
                    and row.get("status") == "active"
                    and row.get("catalog_status") == "active"]
        if (len(destination_services) != 1
                or destination_services[0].get("id") != destination.service_id
                or self._service_is_active(destination.account_id,
                    destination.service_id, target_policy.target_provider_id) is not True):
            raise ResourceAuthorizationDenied("assistant_action_destination_service_changed")
        for target in targets.bindings:
            if self._account_is_active(target.account_id) is not True:
                raise ResourceAuthorizationDenied("assistant_action_target_account_inactive")
            if target.kind == "resource":
                if (self._service_is_active(target.account_id, target.service_id,
                                             target_policy.target_provider_id) is not True
                        or self._resource_is_active(
                            account_id=target.account_id,
                            plugin_id=target_policy.target_provider_id,
                            service_id=target.service_id,
                            resource_type=target.resource_type,
                            resource_id=target.resource_id) is not True):
                    raise ResourceAuthorizationDenied("assistant_action_source_unavailable")
            if (self._assistant_action_admin_authorization_is_live is None
                    or self._assistant_action_admin_authorization_is_live(
                        actor_id=identity.subject_id,
                        session_version=session_version,
                        account_id=target.account_id,
                        plugin_policy=policy,
                        operation_policy=operation_policy,
                        target_kind=target.kind,
                        target_resource_type=target.resource_type,
                        resource_id=target.resource_id) is not True):
                raise ResourceAuthorizationDenied("assistant_action_target_permission_denied")
        if self._assistant_action_targets_are_live(
                action=action, policy=policy, operation_policy=operation_policy,
                target_policy=target_policy, targets=targets) is not True:
            raise ResourceAuthorizationDenied("assistant_action_target_relation_changed")
        return targets.binding_digest

    def preflight_assistant_action_targets(self, *, principal, action,
                                           client_context, targets):
        """Read-only preflight for a Core confirmation page; never issues authority."""
        policy, operation_policy = self._assistant_action_policy(action)
        if policy is None:
            return False
        identity = getattr(principal, "identity", None)
        family_id = getattr(principal, "oauth_family_id", None)
        client_id = getattr(principal, "client_id", None)
        account_ids = getattr(principal, "account_ids", None)
        session_version = getattr(principal, "session_version", None)
        account_id = getattr(client_context, "access_account_id", None)
        digest = (targets.binding_digest if isinstance(
            targets, AuthorizedActionTargets) else "invalid")
        allowed, reason = False, "authorization_state_unavailable"
        try:
            if (not isinstance(identity, Identity) or identity.authenticated is not True
                    or identity.role != "superadmin" or type(session_version) is not int
                    or not isinstance(family_id, str) or not isinstance(client_id, str)
                    or not isinstance(account_ids, (tuple, list, set, frozenset))
                    or account_id not in account_ids
                    or not self._assistant_action_oauth_scopes(
                        action, getattr(principal, "oauth_scopes", None))
                    or self._oauth_family_is_active is None
                    or self._oauth_family_is_active(family_id, client_id) is not True
                    or not isinstance(client_context, ClientContext)):
                raise ResourceAuthorizationDenied("oauth_context_invalid")
            digest = self._validate_assistant_action_targets(
                identity=identity, action=action, policy=policy,
                operation_policy=operation_policy, targets=targets,
                account_ids=account_ids, session_version=session_version)
            allowed, reason = True, "assistant_action_targets_preflight_allowed"
        except ResourceAuthorizationDenied as exc:
            reason = str(exc)
        except Exception:
            reason = "authorization_state_unavailable"
        try:
            self._audit_assistant_action_decision(
                identity.subject_id if isinstance(identity, Identity) else None,
                account_id, policy, action, digest,
                "allowed" if allowed else "denied", reason)
        except Exception:
            return False
        return allowed

    def issue_assistant_action_target_grant(self, *, action, targets, client_id,
                                            family_id, account_ids, oauth_scopes,
                                            session_version, request_digest,
                                            idempotency_key, ttl_seconds=300):
        """Issue one family-bound grant for the complete two-target binding."""
        policy, operation_policy = self._assistant_action_policy(action)
        if policy is None or self._assistant_action_target_policy(
                action, operation_policy) is None:
            raise ResourceAuthorizationDenied("assistant_action_targets_not_approved")
        try:
            identity = self._identity.current_identity()
            binding = session.get("standalone_gateway_binding") if has_request_context() else None
            live_version = session.get("standalone_session_version") if has_request_context() else None
            if (not has_request_context() or request.method != "POST"
                    or not isinstance(identity, Identity) or identity.authenticated is not True
                    or identity.role != "superadmin" or type(live_version) is not int
                    or session_version != live_version or not isinstance(binding, str)
                    or not binding or type(ttl_seconds) is not int
                    or not 1 <= ttl_seconds <= min(300, operation_policy.max_ttl_seconds)
                    or not isinstance(request_digest, str)
                    or re.fullmatch(r"[a-f0-9]{64}", request_digest) is None
                    or not isinstance(idempotency_key, str)
                    or re.fullmatch(r"[A-Za-z0-9_-]{16,128}", idempotency_key) is None
                    or not isinstance(client_id, str) or not isinstance(family_id, str)
                    or self._oauth_family_is_active is None
                    or self._oauth_family_is_active(family_id, client_id) is not True
                    or not self._assistant_action_oauth_scopes(action, oauth_scopes)):
                raise ResourceAuthorizationDenied("superadmin_session_required")
            principal = SimpleNamespace(
                identity=identity, oauth_family_id=family_id, client_id=client_id,
                account_ids=tuple(account_ids), oauth_scopes=frozenset(oauth_scopes),
                session_version=live_version)
            client_context = ClientContext(targets.for_slot("source").account_id,
                                           targets.for_slot("source").account_id, True)
            if self.preflight_assistant_action_targets(
                    principal=principal, action=action, client_context=client_context,
                    targets=targets) is not True:
                raise ResourceAuthorizationDenied("assistant_action_targets_denied")
            digest = self._validate_assistant_action_targets(
                identity=identity, action=action, policy=policy,
                operation_policy=operation_policy, targets=targets,
                account_ids=account_ids, session_version=live_version)
            reference = secrets.token_urlsafe(40)
            now = self.clock()
            expires = now + timedelta(seconds=ttl_seconds)
            db = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("""INSERT INTO assistant_action_target_authorizations
                    (ref_hash,actor_id,session_version,plugin_id,action_id,action_version,
                     capability,service_key,operation,client_hash,family_hash,oauth_scope,
                     policy_revision,target_binding_hash,request_digest,idempotency_hash,
                     issued_at,expires_at,revoked_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)""",
                    (self._hash(reference), identity.subject_id, live_version,
                     policy.plugin_id, action.id, action.version, action.capability,
                     policy.service_key, action.operation, self._hash(client_id),
                     self._hash(family_id), self._assistant_action_bound_scope(action),
                     operation_policy.assistant_action_policy_revisions[action.id],
                     digest, request_digest, self._hash(idempotency_key),
                     _iso(now), _iso(expires)))
                self._audit_db(db, identity.subject_id,
                    targets.for_slot("source").account_id, policy.plugin_id,
                    policy.service_key, policy.resource_type, digest,
                    action.operation, action.capability, "allowed",
                    "assistant_action_targets_grant_issued")
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()
            return ResourceAuthorizationGrant(reference, _iso(expires),
                                               action.operation, action.capability)
        except ResourceAuthorizationDenied as exc:
            try:
                targets_digest = (targets.binding_digest if isinstance(
                    targets, AuthorizedActionTargets) else "invalid")
                self._audit_assistant_action_decision(
                    getattr(locals().get("identity"), "subject_id", None),
                    targets.for_slot("source").account_id
                        if isinstance(targets, AuthorizedActionTargets) else None,
                    policy, action, targets_digest, "denied", str(exc))
            except Exception:
                pass
            raise
        except Exception as exc:
            raise ResourceAuthorizationDenied("authorization_unavailable") from exc

    def revalidate_assistant_action_target_grant(self, *, principal, action,
                                                 client_context, targets,
                                                 request_digest, idempotency_key):
        """Recheck the whole target set, policy, family and durable grant per call."""
        policy, operation_policy = self._assistant_action_policy(action)
        if (policy is None or self._assistant_action_target_policy(
                action, operation_policy) is None):
            return False
        identity = getattr(principal, "identity", None)
        try:
            digest = self._validate_assistant_action_targets(
                identity=identity, action=action, policy=policy,
                operation_policy=operation_policy, targets=targets,
                account_ids=getattr(principal, "account_ids", ()),
                session_version=getattr(principal, "session_version", None))
            if (not isinstance(client_context, ClientContext)
                    or client_context.access_account_id
                       != targets.for_slot("source").account_id
                    or not self._assistant_action_oauth_scopes(
                        action, getattr(principal, "oauth_scopes", None))
                    or self._oauth_family_is_active is None
                    or self._oauth_family_is_active(
                        getattr(principal, "oauth_family_id", None),
                        getattr(principal, "client_id", None)) is not True):
                return False
            db = self._connect()
            try:
                row = db.execute("""SELECT 1 FROM assistant_action_target_authorizations
                    WHERE actor_id=? AND session_version=? AND plugin_id=? AND action_id=?
                      AND action_version=? AND capability=? AND service_key=?
                      AND operation=? AND client_hash=? AND family_hash=? AND oauth_scope=?
                      AND policy_revision=? AND target_binding_hash=? AND request_digest=?
                      AND idempotency_hash=? AND revoked_at IS NULL AND expires_at>?
                    LIMIT 1""", (identity.subject_id, principal.session_version, policy.plugin_id,
                     action.id, action.version, action.capability, policy.service_key,
                     action.operation, self._hash(principal.client_id),
                     self._hash(principal.oauth_family_id),
                     self._assistant_action_bound_scope(action),
                     operation_policy.assistant_action_policy_revisions[action.id], digest,
                     request_digest, self._hash(idempotency_key),
                     _iso(self.clock()))).fetchone()
            finally:
                db.close()
            allowed = row is not None
            reason = "assistant_action_targets_revalidated" if allowed else "assistant_action_targets_grant_missing"
        except Exception:
            allowed, reason = False, "authorization_state_unavailable"
            digest = "invalid"
        try:
            self._audit_assistant_action_decision(
                getattr(identity, "subject_id", None),
                getattr(client_context, "access_account_id", None),
                policy, action, digest, "allowed" if allowed else "denied", reason)
        except Exception:
            return False
        return allowed

    @staticmethod
    def _assistant_action_oauth_scopes(action, scopes):
        if not isinstance(scopes, (tuple, list, set, frozenset)):
            return False
        required = {"mcp:read", action.oauth_scope}
        if action.operation == "admin":
            required.add("mcp:admin")
        return required.issubset(set(scopes))

    @staticmethod
    def _assistant_action_bound_scope(action):
        required = {"mcp:read", action.oauth_scope}
        if action.operation == "admin":
            required.add("mcp:admin")
        return " ".join(sorted(required))

    def preflight_assistant_action_grant(self, *, identity, client_context,
                                        action, account_id, resource_id,
                                        client_id, family_id, account_ids,
                                        oauth_scopes, session_version):
        """Check OAuth/account/action eligibility without issuing execution authority.

        Identity and context are resolved by the Core OAuth adapter from the live
        family and its server-held selected account; this path must work without
        a browser cookie. The separate issue method still requires the live web
        session and CSRF-protected POST.
        """
        policy, operation_policy = self._assistant_action_policy(action)
        if policy is None:
            return False
        reason = "authorization_state_unavailable"
        allowed = False
        try:
            if (not isinstance(identity, Identity)
                    or identity.authenticated is not True or identity.role != "superadmin"
                    or type(session_version) is not int
                    or not isinstance(account_ids, (tuple, list))
                    or account_id not in account_ids
                    or not isinstance(client_context, ClientContext)
                    or client_context.access_account_id != account_id
                    or not isinstance(client_id, str) or not client_id
                    or not isinstance(family_id, str) or not family_id
                    or not self._assistant_action_oauth_scopes(action, oauth_scopes)
                    or self._oauth_family_is_active is None
                    or self._oauth_family_is_active(family_id, client_id) is not True):
                raise ResourceAuthorizationDenied("superadmin_or_family_context_invalid")
            context = client_context
            if (self._account_is_active(account_id) is not True
                    or self._assistant_action_admin_authorization_is_live is None
                    or self._assistant_action_admin_authorization_is_live(
                        actor_id=identity.subject_id, session_version=session_version,
                        account_id=account_id, plugin_policy=policy,
                        operation_policy=operation_policy,
                        resource_id=resource_id or account_id) is not True):
                raise ResourceAuthorizationDenied("account_context_invalid")
            target_resource = resource_id or account_id
            if self._admin_authorize(identity, context, policy, operation_policy,
                                     target_resource) is not True:
                raise ResourceAuthorizationDenied("admin_authorization_denied")
            if self._plugin_is_active(policy.plugin_id) is not True:
                raise ResourceAuthorizationDenied("plugin_unavailable")
            if any(self._plugin_permission_is_declared(policy.plugin_id, permission) is not True
                   for permission in operation_policy.required_permissions):
                raise ResourceAuthorizationDenied("permission_not_declared")
            services = [row for row in self._services_for_account(account_id)
                        if row.get("plugin_id") == policy.plugin_id
                        and row.get("service_key") == policy.service_key
                        and row.get("status") == "active"
                        and row.get("catalog_status") == "active"]
            if len(services) != 1:
                raise ResourceAuthorizationDenied("service_association_unavailable")
            service_id = services[0].get("id")
            if (not isinstance(service_id, str)
                    or self._service_is_active(account_id, service_id,
                                               policy.plugin_id) is not True):
                raise ResourceAuthorizationDenied("service_unavailable")
            if action.scope == "resource" and resource_id is not None and (
                    not isinstance(resource_id, str) or not resource_id
                    or self._resource_is_active(
                        account_id=account_id, plugin_id=policy.plugin_id,
                        service_id=service_id, resource_type=policy.resource_type,
                        resource_id=resource_id) is not True):
                raise ResourceAuthorizationDenied("resource_unavailable")
            allowed = True
            reason = "grant_preflight_allowed"
        except ResourceAuthorizationDenied as exc:
            reason = str(exc)
        except Exception:
            reason = "authorization_state_unavailable"
        try:
            self._audit_assistant_action_decision(
                getattr(identity, "subject_id", None), account_id, policy, action,
                resource_id or account_id,
                "allowed" if allowed else "denied", reason)
        except Exception:
            return False
        return allowed

    def issue_assistant_action_grant(self, *, action, account_id, resource_id,
                                     client_id, family_id, account_ids, oauth_scopes,
                                     session_version, ttl_seconds=300):
        """Issue an exact OAuth-family grant from a Core Superadmin POST.

        CSRF is checked by the registering Core route before calling this
        provider. This method independently binds the live web identity/session,
        the active OAuth family and the host-approved action policy.
        """
        policy, operation_policy = self._assistant_action_policy(action)
        if policy is None:
            raise ResourceAuthorizationDenied("assistant_action_not_approved")
        try:
            identity = self._identity.current_identity()
            binding = session.get("standalone_gateway_binding") if has_request_context() else None
            live_version = session.get("standalone_session_version") if has_request_context() else None
            if (not has_request_context() or request.method != "POST"
                    or not isinstance(identity, Identity) or identity.authenticated is not True
                    or identity.role != "superadmin"
                    or type(session_version) is not int or session_version != live_version
                    or type(live_version) is not int or not isinstance(binding, str)
                    or not binding
                    or not isinstance(client_id, str) or not client_id
                    or not isinstance(family_id, str) or not family_id
                    or not isinstance(account_ids, (tuple, list))
                    or account_id not in account_ids
                    or not self._assistant_action_oauth_scopes(action, oauth_scopes)
                    or self._oauth_family_is_active is None
                    or self._oauth_family_is_active(family_id, client_id) is not True
                    or type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 300
                    or ttl_seconds > operation_policy.max_ttl_seconds):
                raise ResourceAuthorizationDenied("superadmin_session_required")
            context = ClientContext(account_id, account_id, True)
            if self.preflight_assistant_action_grant(
                    identity=identity, client_context=context, action=action,
                    account_id=account_id, resource_id=resource_id,
                    client_id=client_id, family_id=family_id, account_ids=account_ids,
                    oauth_scopes=oauth_scopes, session_version=session_version) is not True:
                raise ResourceAuthorizationDenied("assistant_action_grant_denied")
            if (self._account_is_active(account_id) is not True
                    or self._assistant_action_admin_authorization_is_live is None
                    or self._assistant_action_admin_authorization_is_live(
                        actor_id=identity.subject_id, session_version=live_version,
                        account_id=account_id, plugin_policy=policy,
                        operation_policy=operation_policy,
                        target_kind="resource",
                        target_resource_type=policy.resource_type,
                        resource_id=resource_id or account_id) is not True):
                raise ResourceAuthorizationDenied("account_context_invalid")
            if self._admin_authorize(identity, context, policy, operation_policy,
                                     resource_id or account_id) is not True:
                raise ResourceAuthorizationDenied("admin_authorization_denied")
            if self._plugin_is_active(policy.plugin_id) is not True:
                raise ResourceAuthorizationDenied("plugin_unavailable")
            if (operation_policy.permission not in operation_policy.required_permissions
                    or any(self._plugin_permission_is_declared(policy.plugin_id, permission)
                           is not True for permission in operation_policy.required_permissions)):
                raise ResourceAuthorizationDenied("permission_not_declared")
            services = [row for row in self._services_for_account(account_id)
                        if row.get("plugin_id") == policy.plugin_id
                        and row.get("service_key") == policy.service_key
                        and row.get("status") == "active"
                        and row.get("catalog_status") == "active"]
            if len(services) != 1:
                raise ResourceAuthorizationDenied("service_association_unavailable")
            service_id = services[0].get("id")
            if (not isinstance(service_id, str) or not service_id
                    or self._service_is_active(account_id, service_id,
                                               policy.plugin_id) is not True):
                raise ResourceAuthorizationDenied("service_unavailable")
            target_resource = resource_id or account_id
            if (action.scope == "resource"
                    and (not isinstance(resource_id, str) or not resource_id
                         or self._resource_is_active(
                             account_id=account_id, plugin_id=policy.plugin_id,
                             service_id=service_id, resource_type=policy.resource_type,
                             resource_id=resource_id) is not True)):
                raise ResourceAuthorizationDenied("resource_unavailable")
            reference = secrets.token_urlsafe(40)
            now = self.clock()
            expires = now + timedelta(seconds=min(ttl_seconds, 300))
            db = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("""INSERT INTO assistant_action_resource_authorizations
                    (ref_hash,actor_id,session_version,account_id,plugin_id,action_id,
                     action_version,capability,service_key,service_id,resource_type,
                     resource_id,operation,client_hash,family_hash,oauth_scope,
                     issued_at,expires_at,revoked_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)""",
                    (self._hash(reference), identity.subject_id, live_version, account_id,
                     policy.plugin_id, action.id, action.version, action.capability,
                     policy.service_key, service_id, policy.resource_type, target_resource,
                     action.operation, self._hash(client_id), self._hash(family_id),
                     self._assistant_action_bound_scope(action), _iso(now), _iso(expires)))
                self._audit_db(db, identity.subject_id, account_id, policy.plugin_id,
                    policy.service_key, policy.resource_type, target_resource,
                    action.operation, action.capability, "allowed", "assistant_grant_issued")
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()
            return ResourceAuthorizationGrant(reference, _iso(expires),
                                               action.operation, action.capability)
        except ResourceAuthorizationDenied as exc:
            self._audit_denied(getattr(locals().get("identity"), "subject_id", None),
                account_id if isinstance(account_id, str) else None, policy.plugin_id,
                policy.service_key, policy.resource_type,
                resource_id if isinstance(resource_id, str) else None,
                action.operation, action.capability, str(exc))
            raise
        except Exception as exc:
            self._audit_denied(None, account_id if isinstance(account_id, str) else None,
                policy.plugin_id, policy.service_key, policy.resource_type,
                resource_id if isinstance(resource_id, str) else None,
                action.operation, action.capability, "authorization_unavailable")
            raise ResourceAuthorizationDenied("authorization_unavailable") from exc

    def revalidate_assistant_action_grant(self, *, principal, action, client_context,
                                          resource_id=None):
        """Revalidate the exact host grant for each OAuth catalog/call check."""
        policy, operation_policy = self._assistant_action_policy(action)
        if policy is None:
            return False
        identity = getattr(principal, "identity", None)
        account_id = getattr(client_context, "access_account_id", None)
        family_id = getattr(principal, "oauth_family_id", None)
        client_id = getattr(principal, "client_id", None)
        version = getattr(principal, "session_version", None)
        scope_set = getattr(principal, "oauth_scopes", None)
        consented_accounts = getattr(principal, "account_ids", None)
        target_resource = resource_id or account_id
        reason = "authorization_state_unavailable"
        allowed = False
        try:
            if (not isinstance(identity, Identity) or identity.authenticated is not True
                    or identity.role != "superadmin" or not isinstance(account_id, str)
                    or not isinstance(consented_accounts, (tuple, list, set, frozenset))
                    or account_id not in consented_accounts
                    or not isinstance(family_id, str) or not isinstance(client_id, str)
                    or type(version) is not int or not self._assistant_action_oauth_scopes(
                        action, scope_set)
                    or self._oauth_family_is_active is None
                    or self._oauth_family_is_active(family_id, client_id) is not True):
                raise ResourceAuthorizationDenied("oauth_family_inactive_or_scope_missing")
            if self._account_is_active(account_id) is not True:
                raise ResourceAuthorizationDenied("account_inactive")
            context = client_context
            if (not isinstance(context, ClientContext)
                    or context.access_account_id != account_id
                    or self._account_is_active(account_id) is not True):
                raise ResourceAuthorizationDenied("account_context_invalid")
            if self._plugin_is_active(policy.plugin_id) is not True:
                raise ResourceAuthorizationDenied("plugin_inactive")
            if any(self._plugin_permission_is_declared(
                    policy.plugin_id, permission) is not True
                   for permission in operation_policy.required_permissions):
                raise ResourceAuthorizationDenied("permission_not_declared")
            rows = [item for item in self._services_for_account(account_id)
                    if item.get("plugin_id") == policy.plugin_id
                    and item.get("service_key") == policy.service_key
                    and item.get("status") == "active"
                    and item.get("catalog_status") == "active"]
            if len(rows) != 1:
                raise ResourceAuthorizationDenied("service_association_changed")
            service_id = rows[0].get("id")
            if (not isinstance(service_id, str)
                    or self._service_is_active(account_id, service_id,
                                               policy.plugin_id) is not True):
                raise ResourceAuthorizationDenied("service_inactive")
            if action.scope == "resource" and (
                    not isinstance(resource_id, str) or not resource_id
                    or self._resource_is_active(
                        account_id=account_id, plugin_id=policy.plugin_id,
                        service_id=service_id, resource_type=policy.resource_type,
                        resource_id=resource_id) is not True):
                raise ResourceAuthorizationDenied("resource_inactive_or_unowned")
            if (self._assistant_action_admin_authorization_is_live is None
                    or self._assistant_action_admin_authorization_is_live(
                    actor_id=identity.subject_id, session_version=version,
                    account_id=account_id, plugin_policy=policy,
                    operation_policy=operation_policy,
                    target_kind="resource",
                    target_resource_type=policy.resource_type,
                    resource_id=target_resource) is not True):
                raise ResourceAuthorizationDenied("admin_authorization_revoked")
            db = self._connect()
            try:
                row = db.execute("""SELECT * FROM assistant_action_resource_authorizations
                    WHERE actor_id=? AND session_version=? AND account_id=?
                      AND plugin_id=? AND action_id=? AND action_version=?
                      AND capability=? AND service_key=? AND service_id=?
                      AND resource_type=? AND resource_id=? AND operation=?
                      AND client_hash=? AND family_hash=? AND oauth_scope=?
                      AND revoked_at IS NULL AND expires_at>? LIMIT 1""",
                    (identity.subject_id, version, account_id, policy.plugin_id,
                     action.id, action.version, action.capability, policy.service_key,
                     service_id, policy.resource_type, target_resource, action.operation,
                     self._hash(client_id), self._hash(family_id),
                     self._assistant_action_bound_scope(action),
                     _iso(self.clock()))).fetchone()
            finally:
                db.close()
            if row is None:
                raise ResourceAuthorizationDenied("assistant_grant_missing_or_expired")
            reason = "revalidated"
            allowed = True
        except ResourceAuthorizationDenied as exc:
            reason = str(exc)
        except Exception:
            reason = "authorization_state_unavailable"
        try:
            self._audit_assistant_action_decision(
                getattr(identity, "subject_id", None), account_id, policy,
                action, target_resource, "allowed" if allowed else "denied", reason)
        except Exception:
            return False
        return allowed

    def revoke_assistant_action_family(self, *, actor_id, session_version,
                                       client_id, family_id):
        """Revoke every exact action grant for one live admin-selected family."""
        if (not isinstance(actor_id, str) or type(session_version) is not int
                or not isinstance(client_id, str) or not isinstance(family_id, str)):
            raise ResourceAuthorizationDenied("authorization_revoke_denied")
        identity = self._identity.current_identity() if has_request_context() else None
        if (not isinstance(identity, Identity) or identity.authenticated is not True
                or identity.role != "superadmin" or identity.subject_id != actor_id
                or session.get("standalone_session_version") != session_version
                or self._oauth_family_is_active is None
                or self._oauth_family_is_active(family_id, client_id) is not True):
            raise ResourceAuthorizationDenied("authorization_revoke_denied")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            now = _iso(self.clock())
            rows = db.execute("""SELECT * FROM assistant_action_resource_authorizations
                WHERE actor_id=? AND session_version=? AND client_hash=? AND family_hash=?
                  AND revoked_at IS NULL""",
                (actor_id, session_version, self._hash(client_id),
                 self._hash(family_id))).fetchall()
            target_rows = db.execute("""SELECT * FROM assistant_action_target_authorizations
                WHERE actor_id=? AND session_version=? AND client_hash=? AND family_hash=?
                  AND revoked_at IS NULL""",
                (actor_id, session_version, self._hash(client_id),
                 self._hash(family_id))).fetchall()
            db.execute("""UPDATE assistant_action_resource_authorizations SET revoked_at=?
                WHERE actor_id=? AND session_version=? AND client_hash=? AND family_hash=?
                  AND revoked_at IS NULL""",
                (now, actor_id, session_version, self._hash(client_id),
                 self._hash(family_id)))
            db.execute("""UPDATE assistant_action_target_authorizations SET revoked_at=?
                WHERE actor_id=? AND session_version=? AND client_hash=? AND family_hash=?
                  AND revoked_at IS NULL""",
                (now, actor_id, session_version, self._hash(client_id),
                 self._hash(family_id)))
            for row in rows:
                self._audit_db(db, actor_id, row["account_id"], row["plugin_id"],
                    row["service_key"], row["resource_type"], row["resource_id"],
                    row["operation"], row["capability"], "denied", "family_grants_revoked")
            db.commit()
            for row in target_rows:
                self._audit_db(db, actor_id, "multi-target", row["plugin_id"],
                    row["service_key"], "assistant_action_targets",
                    row["target_binding_hash"], row["operation"], row["capability"],
                    "denied", "family_grants_revoked")
            return len(rows) + len(target_rows)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def revoke_assistant_action_family_internal(self, family_id, client_id):
        """Persist OAuth-family revocation after the Core OAuth store revokes it."""
        if not isinstance(family_id, str) or not family_id or not isinstance(client_id, str) or not client_id:
            return 0
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            now = _iso(self.clock())
            rows = db.execute("""SELECT * FROM assistant_action_resource_authorizations
                WHERE client_hash=? AND family_hash=? AND revoked_at IS NULL""",
                (self._hash(client_id), self._hash(family_id))).fetchall()
            target_rows = db.execute("""SELECT * FROM assistant_action_target_authorizations
                WHERE client_hash=? AND family_hash=? AND revoked_at IS NULL""",
                (self._hash(client_id), self._hash(family_id))).fetchall()
            db.execute("""UPDATE assistant_action_resource_authorizations SET revoked_at=?
                WHERE client_hash=? AND family_hash=? AND revoked_at IS NULL""",
                (now, self._hash(client_id), self._hash(family_id)))
            db.execute("""UPDATE assistant_action_target_authorizations SET revoked_at=?
                WHERE client_hash=? AND family_hash=? AND revoked_at IS NULL""",
                (now, self._hash(client_id), self._hash(family_id)))
            for row in rows:
                self._audit_db(db, row["actor_id"], row["account_id"], row["plugin_id"],
                    row["service_key"], row["resource_type"], row["resource_id"],
                    row["operation"], row["capability"], "denied", "family_revoked")
            for row in target_rows:
                self._audit_db(db, row["actor_id"], "multi-target", row["plugin_id"],
                    row["service_key"], "assistant_action_targets",
                    row["target_binding_hash"], row["operation"], row["capability"],
                    "denied", "family_revoked")
            db.commit()
            return len(rows) + len(target_rows)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def issue_gateway(self, *, context, policy, operation, session_binding,
                      session_version, request_method="POST"):
        """Issue a scoped grant from the host's CSRF-protected Gateway launch."""
        if (not isinstance(context, Mapping)
                or context.get("role") != "superadmin"
                or not isinstance(session_binding, str) or not session_binding
                or type(session_version) is not int):
            raise ResourceAuthorizationDenied("superadmin_session_required")
        plugin_policy = self.policies.get((policy.plugin_id, policy.service_key,
                                           policy.resource_type))
        op = plugin_policy.operations.get(operation) if plugin_policy else None
        if (op is None or policy.service_key != plugin_policy.service_key
                or policy.resource_type != plugin_policy.resource_type
                or policy.permission != op.permission
                or policy.target_id not in op.gateway_targets
                or request_method not in op.methods):
            self._audit_denied(None, None, policy.plugin_id, policy.service_key,
                               policy.resource_type, None, operation, policy.permission,
                               "gateway_operation_not_approved")
            raise ResourceAuthorizationDenied("gateway_operation_not_approved")
        return self._issue(
            actor_id=context["subject_id"], session_binding=session_binding,
            session_version=session_version, account_id=context["account_id"],
            plugin_policy=plugin_policy, operation=operation, operation_policy=op,
            resource_id=context["resource_id"], gateway_target=policy.target_id,
            ttl_seconds=min(op.max_ttl_seconds, policy.session_ttl_seconds),
            request_method=request_method, gateway=True)

    def _issue(self, *, actor_id, session_binding, session_version, account_id,
               plugin_policy, operation, operation_policy, resource_id,
               gateway_target=None, ttl_seconds=60, request_method=None,
               gateway=False):
        try:
            identity = self._identity.current_identity()
            if (not has_request_context() or not isinstance(identity, Identity)
                    or identity.authenticated is not True or identity.role != "superadmin"
                    or identity.subject_id != actor_id
                    or request.method != request_method
                    or request.method not in operation_policy.methods
                    or session.get("standalone_gateway_binding") != session_binding
                    or session.get("standalone_session_version") != session_version
                    or type(ttl_seconds) is not int or ttl_seconds < 1
                    or ttl_seconds > operation_policy.max_ttl_seconds
                    or not isinstance(account_id, str) or not account_id
                    or not isinstance(resource_id, str) or not resource_id):
                raise ResourceAuthorizationDenied("superadmin_session_required")
            context = self._account_context(account_id)
            if (not isinstance(context, ClientContext)
                    or context.access_account_id != account_id
                    or self._account_is_active(account_id) is not True):
                raise ResourceAuthorizationDenied("account_context_invalid")
            if self._admin_authorize(identity, context, plugin_policy, operation_policy,
                                     resource_id) is not True:
                raise ResourceAuthorizationDenied("admin_authorization_denied")
            if self._plugin_is_active(plugin_policy.plugin_id) is not True:
                raise ResourceAuthorizationDenied("plugin_unavailable")
            if any(self._plugin_permission_is_declared(plugin_policy.plugin_id, permission)
                   is not True for permission in operation_policy.required_permissions):
                raise ResourceAuthorizationDenied("permission_not_declared")
            services = [row for row in self._services_for_account(account_id)
                        if row.get("plugin_id") == plugin_policy.plugin_id
                        and row.get("service_key") == plugin_policy.service_key
                        and row.get("status") == "active"
                        and row.get("catalog_status") == "active"]
            if len(services) != 1:
                raise ResourceAuthorizationDenied("service_association_unavailable")
            service_id = services[0].get("id")
            if (not isinstance(service_id, str) or not service_id
                    or self._service_is_active(account_id, service_id,
                                               plugin_policy.plugin_id) is not True):
                raise ResourceAuthorizationDenied("service_unavailable")
            if self._resource_is_active(
                    account_id=account_id, plugin_id=plugin_policy.plugin_id,
                    service_id=service_id, resource_type=plugin_policy.resource_type,
                    resource_id=resource_id) is not True:
                raise ResourceAuthorizationDenied("resource_unavailable")
            reference = secrets.token_urlsafe(40)
            now = self.clock()
            expires = now + timedelta(seconds=ttl_seconds)
            db = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("INSERT INTO resource_authorizations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL)",
                           (self._hash(reference), actor_id, session_binding,
                            session_version, account_id, plugin_policy.plugin_id,
                            plugin_policy.service_key, service_id,
                            plugin_policy.resource_type, resource_id, operation,
                            operation_policy.permission,
                            json.dumps(operation_policy.required_permissions,
                                       separators=(",", ":")),
                            gateway_target, _iso(now), _iso(expires)))
                self._audit_db(db, actor_id, account_id, plugin_policy.plugin_id,
                               plugin_policy.service_key, plugin_policy.resource_type,
                               resource_id, operation, operation_policy.permission,
                               "allowed", "issued")
                db.commit()
            finally:
                db.close()
            return ResourceAuthorizationGrant(reference, _iso(expires), operation,
                                              operation_policy.permission)
        except ResourceAuthorizationDenied as exc:
            self._audit_denied(actor_id, account_id, plugin_policy.plugin_id,
                               plugin_policy.service_key, plugin_policy.resource_type,
                               resource_id, operation, operation_policy.permission,
                               str(exc))
            raise
        except Exception as exc:
            self._audit_denied(actor_id, account_id, plugin_policy.plugin_id,
                               plugin_policy.service_key, plugin_policy.resource_type,
                               resource_id, operation, operation_policy.permission,
                               "authorization_unavailable")
            raise ResourceAuthorizationDenied("authorization_unavailable") from exc

    def revalidate_gateway(self, *, authorization_ref, context, policy,
                           request_method=None):
        """Revalidate a Gateway Superadmin grant against live host records."""
        try:
            if (not isinstance(authorization_ref, str)
                    or not _OPAQUE.fullmatch(authorization_ref)
                    or not isinstance(context, Mapping)
                    or context.get("role") != "superadmin"):
                return False
            row = self._grant_row(authorization_ref)
            plugin_policy, operation_policy = self._operation(
                row["plugin_id"], row["service_key"], row["resource_type"],
                row["operation"])
            expected = (row["actor_id"] == context.get("subject_id")
                        and row["session_binding"] == context.get("session_binding")
                        and row["session_version"] == context.get("session_version")
                        and row["account_id"] == context.get("account_id")
                        and row["resource_id"] == context.get("resource_id")
                        and row["plugin_id"] == policy.plugin_id
                        and row["service_key"] == policy.service_key
                        and row["resource_type"] == policy.resource_type
                        and row["permission"] == policy.permission
                        and row["gateway_target"] == policy.target_id
                        # Handoff redemption is a control-plane check, not an
                        # upstream request. The actual Gateway request passes
                        # its HTTP method and is checked against this allowlist.
                        and (request_method is None
                             or request_method in operation_policy.gateway_methods)
                        and policy.target_id in operation_policy.gateway_targets
                        and plugin_policy.validate_gateway_policy(policy))
            if not expected or not self._row_live(row, plugin_policy, operation_policy):
                return False
            return True
        except Exception:
            return False

    def revoke_binding(self, session_binding, reason="session_revoked"):
        if not isinstance(session_binding, str) or not session_binding:
            return 0
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            now = _iso(self.clock())
            rows = db.execute("SELECT * FROM resource_authorizations WHERE session_binding=? "
                              "AND revoked_at IS NULL", (session_binding,)).fetchall()
            db.execute("UPDATE resource_authorizations SET revoked_at=? WHERE session_binding=? "
                       "AND revoked_at IS NULL", (now, session_binding))
            for row in rows:
                self._audit_db(db, row["actor_id"], row["account_id"], row["plugin_id"],
                               row["service_key"], row["resource_type"], row["resource_id"],
                               row["operation"], row["permission"], "denied", reason)
            db.commit()
            return len(rows)
        finally:
            db.close()

    def revoke(self, authorization_ref):
        try:
            identity = self._identity.current_identity()
            binding = session.get("standalone_gateway_binding") if has_request_context() else None
            if (not has_request_context() or not isinstance(identity, Identity)
                    or identity.authenticated is not True or identity.role != "superadmin"
                    or not isinstance(authorization_ref, str)
                    or not _OPAQUE.fullmatch(authorization_ref)):
                raise ResourceAuthorizationDenied("authorization_revoke_denied")
            db = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT * FROM resource_authorizations WHERE ref_hash=?",
                                 (self._hash(authorization_ref),)).fetchone()
                if (row is None or row["actor_id"] != identity.subject_id
                        or identity.authenticated is not True
                        or row["session_binding"] != binding
                        or row["session_version"] != session.get("standalone_session_version")
                        or row["revoked_at"] is not None):
                    raise ResourceAuthorizationDenied("authorization_revoke_denied")
                now = _iso(self.clock())
                db.execute("UPDATE resource_authorizations SET revoked_at=? WHERE ref_hash=? "
                           "AND revoked_at IS NULL", (now, self._hash(authorization_ref)))
                self._audit_db(db, row["actor_id"], row["account_id"], row["plugin_id"],
                               row["service_key"], row["resource_type"], row["resource_id"],
                               row["operation"], row["permission"], "revoked", "explicit")
                db.commit()
                return True
            finally:
                db.close()
        except ResourceAuthorizationDenied:
            raise
        except Exception as exc:
            raise ResourceAuthorizationDenied("authorization_revoke_denied") from exc

    def _row_live(self, row, plugin_policy, operation_policy):
        return self._row_live_reason(row, plugin_policy, operation_policy) is None

    def _row_live_reason(self, row, plugin_policy, operation_policy):
        """Return a sanitized failing condition for an otherwise scoped grant."""
        if row is None:
            return "authorization_not_found"
        try:
            if (plugin_policy is None or operation_policy is None
                    or row["plugin_id"] != plugin_policy.plugin_id
                    or row["service_key"] != plugin_policy.service_key
                    or row["resource_type"] != plugin_policy.resource_type
                    or plugin_policy.operations.get(row["operation"]) != operation_policy):
                return "policy_scope_mismatch"
            if row["revoked_at"] is not None:
                return "authorization_revoked"
            if row["expires_at"] <= _iso(self.clock()):
                return "authorization_expired"
            if (row["permission"] != operation_policy.permission
                    or tuple(json.loads(row["required_permissions"]))
                       != operation_policy.required_permissions):
                return "permission_policy_mismatch"
            if self._account_is_active(row["account_id"]) is not True:
                return "account_inactive"
            account_context = self._account_context(row["account_id"])
            if (not isinstance(account_context, ClientContext)
                    or account_context.access_account_id != row["account_id"]):
                return "account_context_invalid"
            if self._plugin_is_active(row["plugin_id"]) is not True:
                return "plugin_inactive"
            if any(self._plugin_permission_is_declared(row["plugin_id"], permission)
                   is not True for permission in operation_policy.required_permissions):
                return "permission_not_declared"
            if self._admin_authorization_is_live(
                    actor_id=row["actor_id"], session_version=row["session_version"],
                    account_id=row["account_id"], plugin_policy=plugin_policy,
                    operation_policy=operation_policy, resource_id=row["resource_id"]
                    ) is not True:
                return "admin_authorization_revoked"
            services = [item for item in self._services_for_account(row["account_id"])
                        if item.get("plugin_id") == row["plugin_id"]
                        and item.get("service_key") == row["service_key"]
                        and item.get("status") == "active"
                        and item.get("catalog_status") == "active"]
            if len(services) != 1 or services[0].get("id") != row["service_id"]:
                return "service_association_changed"
            if self._service_is_active(row["account_id"], row["service_id"],
                                       row["plugin_id"]) is not True:
                return "service_inactive"
            if self._resource_is_active(
                    account_id=row["account_id"], plugin_id=row["plugin_id"],
                    service_id=row["service_id"], resource_type=row["resource_type"],
                    resource_id=row["resource_id"]) is not True:
                return "resource_inactive_or_unowned"
            return None
        except Exception:
            # Never place exception text, IDs, or provider data in diagnostics.
            return "authorization_state_unavailable"

    def _audit_revalidation(self, *, actor, row, resource_id, operation,
                            plugin_policy, plugin_id=None, operation_policy, reason):
        """Audit one revalidation with hashed scope and fixed reason codes only."""
        if not isinstance(reason, str) or not re.fullmatch(
                r"[a-z][a-z0-9_.-]{0,63}", reason):
            reason = "authorization_state_unavailable"
        actor_id = row["actor_id"] if row is not None else getattr(actor, "subject_id", None)
        account_id = row["account_id"] if row is not None else None
        audited_resource = row["resource_id"] if row is not None else resource_id
        operation_name = row["operation"] if row is not None else (
            operation if isinstance(operation, str) and plugin_policy is not None
            and operation in plugin_policy.operations
            else "unknown")
        permission = row["permission"] if row is not None else (
            operation_policy.permission if operation_policy is not None
            else "admin:resources:authorize")
        audited_plugin = (row["plugin_id"] if row is not None else
                          plugin_policy.plugin_id if plugin_policy is not None else
                          plugin_id or "unknown")
        audited_service = (row["service_key"] if row is not None else
                           plugin_policy.service_key if plugin_policy is not None else
                           "unknown")
        audited_type = (row["resource_type"] if row is not None else
                        plugin_policy.resource_type if plugin_policy is not None else
                        "unknown")
        result = "allowed" if reason == "revalidated" else "denied"
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._audit_db(
                db, actor_id, account_id, audited_plugin,
                audited_service, audited_type,
                audited_resource, operation_name, permission, result, reason)
            db.commit()
        finally:
            db.close()

    def _grant_row(self, reference):
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM resource_authorizations WHERE ref_hash=?",
                             (self._hash(reference),)).fetchone()
            return row
        finally:
            db.close()

    def _operation(self, plugin_id, service_key, resource_type, operation):
        policy = self.policies.get((plugin_id, service_key, resource_type))
        if policy is None or operation not in policy.operations:
            raise ResourceAuthorizationDenied("operation_not_approved")
        return policy, policy.operations[operation]

    def _audit_denied(self, actor, account, plugin, service, resource_type,
                      resource, operation, permission, reason):
        db = self._connect()
        try:
            self._audit_db(db, actor, account, plugin, service, resource_type,
                           resource, operation, permission, "denied",
                           reason if re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", reason)
                           else "authorization_denied")
            db.commit()
        finally:
            db.close()

    def _audit_assistant_action_decision(self, actor, account, policy, action,
                                         resource, result, reason):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._audit_db(db, actor, account, policy.plugin_id,
                policy.service_key, policy.resource_type, resource,
                action.operation, action.capability, result, reason)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _audit_db(self, db, actor, account, plugin, service, resource_type,
                  resource, operation, permission, result, reason):
        digest = lambda value: hashlib.sha256(str(value or "unknown").encode()).hexdigest()[:24]
        actor_hash = digest(actor)
        account_hash = digest(account)
        resource_hash = digest(resource)
        db.execute("INSERT INTO resource_authorization_audit "
                   "(occurred_at,actor_hash,account_hash,plugin_id,service_key,"
                   "resource_type,resource_hash,operation,permission,result,reason) "
                   "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                   (_iso(self.clock()), actor_hash, account_hash, plugin,
                    service, resource_type, resource_hash, operation,
                    permission, result, reason))
        self._audit("resource_authorization." + result, {
            "actor_hash": actor_hash, "account_hash": account_hash,
            "plugin": plugin, "service": service,
            "resource_type": resource_type, "resource_hash": resource_hash,
            "operation": operation, "permission": permission,
            "result": reason if result == "denied" else result,
            "reason": reason,
        })

    @staticmethod
    def _hash(value):
        return hashlib.sha256(value.encode("ascii")).hexdigest()


class _PluginResourceAuthorization:
    """Plugin-bound facade. Identity, service ID and session come from Core."""

    def __init__(self, host, policies, declared_permissions):
        self._host = host
        self._policies = {(policy.service_key, policy.resource_type): policy
                          for policy in policies}
        self._plugin_id = policies[0].plugin_id
        self._permissions = declared_permissions

    def _select_policy(self, service_key, resource_type):
        if service_key is None and resource_type is None and len(self._policies) == 1:
            return next(iter(self._policies.values()))
        if not isinstance(service_key, str) or not isinstance(resource_type, str):
            return None
        return self._policies.get((service_key, resource_type))

    def authorize(self, *, account_id, resource_type, resource_id, operation,
                  service_key, ttl_seconds=60):
        policy = self._select_policy(service_key, resource_type)
        if policy is None:
            raise ResourceAuthorizationDenied("operation_not_approved")
        op = policy.operations.get(operation) if isinstance(operation, str) else None
        if (op is None
                or op.permission not in self._permissions
                or not set(op.required_permissions).issubset(self._permissions)):
            raise ResourceAuthorizationDenied("operation_not_approved")
        try:
            identity = self._host._identity.current_identity()
            if identity is None:
                raise ResourceAuthorizationDenied("authentication_required")
            binding = session.get("standalone_gateway_binding")
            version = session.get("standalone_session_version")
            if (not has_request_context() or identity.authenticated is not True
                    or identity.role != "superadmin" or type(version) is not int
                    or not isinstance(binding, str)):
                raise ResourceAuthorizationDenied("superadmin_session_required")
            return self._host._issue(
                actor_id=identity.subject_id, session_binding=binding,
                session_version=version, account_id=account_id,
                plugin_policy=policy, operation=operation, operation_policy=op,
                resource_id=resource_id, ttl_seconds=ttl_seconds,
                request_method=request.method)
        except ResourceAuthorizationDenied:
            raise
        except Exception as exc:
            raise ResourceAuthorizationDenied("authorization_unavailable") from exc

    def revalidate(self, authorization_ref, *, operation, resource_id,
                   service_key=None, resource_type=None):
        """Revalidate the reference in the same authenticated Superadmin request."""
        identity = None
        row = None
        policy = self._select_policy(service_key, resource_type)
        op = policy.operations.get(operation) if policy and isinstance(operation, str) else None
        reason = "authorization_state_unavailable"
        try:
            if not has_request_context():
                reason = "request_context_missing"
            elif policy is None:
                reason = ("service_scope_required"
                          if service_key is None or resource_type is None
                          else "service_scope_unapproved")
                if isinstance(authorization_ref, str) and _OPAQUE.fullmatch(authorization_ref):
                    row = self._host._grant_row(authorization_ref)
                    if row is not None:
                        policy = self._policies.get((row["service_key"], row["resource_type"]))
            elif op is None:
                reason = "operation_not_approved"
            else:
                identity = self._host._identity.current_identity()
                if not isinstance(identity, Identity) or identity.authenticated is not True:
                    reason = "identity_inactive"
                elif identity.role != "superadmin":
                    reason = "superadmin_session_required"
                elif (not isinstance(authorization_ref, str)
                      or not _OPAQUE.fullmatch(authorization_ref)):
                    reason = "authorization_reference_invalid"
                else:
                    row = self._host._grant_row(authorization_ref)
                    binding = session.get("standalone_gateway_binding")
                    version = session.get("standalone_session_version")
                    if row is None:
                        reason = "authorization_not_found"
                    elif row["actor_id"] != identity.subject_id:
                        reason = "identity_mismatch"
                    elif row["session_binding"] != binding:
                        reason = "session_binding_mismatch"
                    elif row["session_version"] != version:
                        reason = "session_version_mismatch"
                    elif row["plugin_id"] != self._plugin_id:
                        reason = "plugin_mismatch"
                    elif row["service_key"] != policy.service_key:
                        reason = "service_mismatch"
                    elif row["resource_type"] != policy.resource_type:
                        reason = "resource_type_mismatch"
                    elif row["operation"] != operation:
                        reason = "operation_mismatch"
                    elif row["resource_id"] != resource_id:
                        reason = "resource_mismatch"
                    elif row["permission"] != op.permission:
                        reason = "permission_mismatch"
                    else:
                        reason = self._host._row_live_reason(row, policy, op) or "revalidated"
            self._host._audit_revalidation(
                actor=identity, row=row, resource_id=resource_id,
                operation=operation, plugin_policy=policy, plugin_id=self._plugin_id,
                operation_policy=op, reason=reason)
            return reason == "revalidated"
        except Exception:
            # Keep the plugin-facing contract boolean and fail closed. Audit
            # never records the opaque reference or exception text.
            try:
                self._host._audit_revalidation(
                    actor=identity, row=row, resource_id=resource_id,
                    operation=operation, plugin_policy=policy, plugin_id=self._plugin_id,
                    operation_policy=op,
                    reason="authorization_state_unavailable")
            except Exception:
                pass
            return False

    def revoke(self, authorization_ref):
        return self._host.revoke(authorization_ref)
