"""Host-owned, operation-scoped authorization for Superadmin resource actions.

This capability does not create a client identity or session. It records an
explicit Superadmin action against one active account, service, resource and
declared operation. The opaque reference is short-lived, session-bound and
revalidated against live Core state before every use.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from types import MappingProxyType
from typing import Callable, Mapping

from flask import has_request_context, request, session

from .contracts import ClientContext, Identity, ResourceAuthorizationGrant


_ID = re.compile(r"^[a-z][a-z0-9_.:-]{0,127}$")
_OPAQUE = re.compile(r"^[A-Za-z0-9_-]{40,128}$")
_PERMISSION = re.compile(r"^[a-z][a-z0-9_-]*:[a-z][a-z0-9_.-]*$")
_UTC = timezone.utc
_STATE_DIAGNOSTICS = logging.getLogger("47flare.resource_authorization")


def _safe_state_exception_category(exc):
    """Map provider failures to fixed operational categories, never exception text."""
    if isinstance(exc, sqlite3.Error):
        return "sqlite_error"
    if isinstance(exc, TimeoutError):
        return "timeout_error"
    if isinstance(exc, OSError):
        return "storage_error"
    if isinstance(exc, (KeyError, IndexError, TypeError, ValueError, AttributeError)):
        return "state_shape_error"
    return "internal_error"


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
                or any(not _valid_id(target) for target in self.gateway_targets)):
            raise ValueError("resource_authorization_policy_invalid")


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


class ResourceAuthorizationDenied(PermissionError):
    """Sanitized fail-closed authorization error."""


class SQLiteResourceAuthorizationProvider:
    """Host provider scoped to approved plugin operations.

    All supplied callbacks are host-owned. Plugin-facing calls derive actor,
    role and session binding from the live Core request; callers cannot pass
    identity, role, permissions, service IDs or session bindings.
    """

    def __init__(self, database_path, *, policies: Mapping[str, PluginResourceAuthorizationPolicy],
                 identity, account_context_resolver: Callable,
                 account_is_active: Callable, services_for_account: Callable,
                 service_is_active: Callable, plugin_is_active: Callable,
                 resource_is_active: Callable, admin_authorize: Callable,
                 admin_authorization_is_live: Callable,
                 plugin_permission_is_declared: Callable, audit: Callable,
                 clock: Callable = _now):
        self.path = Path(database_path)
        self.policies = dict(policies)
        self._identity = identity
        self._account_context = account_context_resolver
        self._account_is_active = account_is_active
        self._services_for_account = services_for_account
        self._service_is_active = service_is_active
        self._plugin_is_active = plugin_is_active
        self._resource_is_active = resource_is_active
        self._admin_authorize = admin_authorize
        self._admin_authorization_is_live = admin_authorization_is_live
        self._plugin_permission_is_declared = plugin_permission_is_declared
        self._audit = audit
        self.clock = clock
        if (not self.policies or any(key != value.plugin_id
                                     for key, value in self.policies.items())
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
        finally:
            db.close()
        if os.name != "nt":
            os.chmod(self.path, 0o600)

    def for_plugin(self, plugin_id, permissions=(), services=(), resource_types=()):
        """Return an immutable plugin-bound view only when host policy matches."""
        policy = self.policies.get(plugin_id)
        if (policy is None or not isinstance(permissions, (tuple, list, set, frozenset))
                or not isinstance(services, (tuple, list, set, frozenset))
                or not isinstance(resource_types, (tuple, list, set, frozenset))
                or policy.service_key not in services or policy.resource_type not in resource_types
                or any(operation.permission not in permissions
                       or not set(operation.required_permissions).issubset(set(permissions))
                       for operation in policy.operations.values())):
            raise ResourceAuthorizationDenied("authorization_capability_not_approved")
        return _PluginResourceAuthorization(self, policy, frozenset(permissions))

    def validate_gateway_policy(self, policy):
        configured = self.policies.get(getattr(policy, "plugin_id", None))
        return bool(configured and configured.validate_gateway_policy(policy))

    def issue_gateway(self, *, context, policy, operation, session_binding,
                      session_version, request_method="POST"):
        """Issue a scoped grant from the host's CSRF-protected Gateway launch."""
        if (not isinstance(context, Mapping)
                or context.get("role") != "superadmin"
                or not isinstance(session_binding, str) or not session_binding
                or type(session_version) is not int):
            raise ResourceAuthorizationDenied("superadmin_session_required")
        plugin_policy = self.policies.get(policy.plugin_id)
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
        stage = "grant_lookup"
        try:
            if (not isinstance(authorization_ref, str)
                    or not _OPAQUE.fullmatch(authorization_ref)
                    or not isinstance(context, Mapping)
                    or context.get("role") != "superadmin"):
                return False
            row = self._grant_row(authorization_ref)
            stage = "operation_policy"
            operation_policy = self._operation(row["plugin_id"], row["operation"])
            stage = "grant_scope"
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
                        and policy.target_id in operation_policy.gateway_targets)
            if not expected:
                return False
            stage = "live_state"
            if not self._row_live(row, operation_policy):
                return False
            return True
        except Exception as exc:
            _STATE_DIAGNOSTICS.warning(
                "resource_authorization_gateway_revalidation_failed stage=%s category=%s",
                stage, _safe_state_exception_category(exc))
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

    def _row_live(self, row, operation_policy):
        return self._row_live_reason(row, operation_policy) is None

    def _row_live_reason(self, row, operation_policy):
        """Return a sanitized failing condition for an otherwise scoped grant."""
        if row is None:
            return "authorization_not_found"
        stage = "grant_state"
        try:
            if row["revoked_at"] is not None:
                return "authorization_revoked"
            if row["expires_at"] <= _iso(self.clock()):
                return "authorization_expired"
            stage = "permission_policy"
            if (row["permission"] != operation_policy.permission
                    or tuple(json.loads(row["required_permissions"]))
                       != operation_policy.required_permissions):
                return "permission_policy_mismatch"
            stage = "account_status"
            if self._account_is_active(row["account_id"]) is not True:
                return "account_inactive"
            stage = "account_context"
            account_context = self._account_context(row["account_id"])
            if (not isinstance(account_context, ClientContext)
                    or account_context.access_account_id != row["account_id"]):
                return "account_context_invalid"
            stage = "plugin_status"
            if self._plugin_is_active(row["plugin_id"]) is not True:
                return "plugin_inactive"
            stage = "permission_declaration"
            if any(self._plugin_permission_is_declared(row["plugin_id"], permission)
                   is not True for permission in operation_policy.required_permissions):
                return "permission_not_declared"
            stage = "admin_authorization"
            if self._admin_authorization_is_live(
                    actor_id=row["actor_id"], session_version=row["session_version"],
                    account_id=row["account_id"], plugin_policy=self.policies[row["plugin_id"]],
                    operation_policy=operation_policy, resource_id=row["resource_id"]
                    ) is not True:
                return "admin_authorization_revoked"
            stage = "service_associations"
            services = [item for item in self._services_for_account(row["account_id"])
                        if item.get("plugin_id") == row["plugin_id"]
                        and item.get("service_key") == row["service_key"]
                        and item.get("status") == "active"
                        and item.get("catalog_status") == "active"]
            if len(services) != 1 or services[0].get("id") != row["service_id"]:
                return "service_association_changed"
            stage = "service_status"
            if self._service_is_active(row["account_id"], row["service_id"],
                                       row["plugin_id"]) is not True:
                return "service_inactive"
            stage = "resource_status"
            if self._resource_is_active(
                    account_id=row["account_id"], plugin_id=row["plugin_id"],
                    service_id=row["service_id"], resource_type=row["resource_type"],
                    resource_id=row["resource_id"]) is not True:
                return "resource_inactive_or_unowned"
            return None
        except Exception as exc:
            # Log only a fixed category. Exception messages, arguments, IDs,
            # and provider values can contain sensitive operational data.
            _STATE_DIAGNOSTICS.warning(
                "resource_authorization_state_check_failed stage=%s category=%s",
                stage, _safe_state_exception_category(exc))
            return "authorization_state_unavailable"

    def _audit_revalidation(self, *, actor, row, resource_id, operation,
                            plugin_policy, operation_policy, reason):
        """Audit one revalidation with hashed scope and fixed reason codes only."""
        if not isinstance(reason, str) or not re.fullmatch(
                r"[a-z][a-z0-9_.-]{0,63}", reason):
            reason = "authorization_state_unavailable"
        actor_id = row["actor_id"] if row is not None else getattr(actor, "subject_id", None)
        account_id = row["account_id"] if row is not None else None
        audited_resource = row["resource_id"] if row is not None else resource_id
        operation_name = row["operation"] if row is not None else (
            operation if isinstance(operation, str) and operation in plugin_policy.operations
            else "unknown")
        permission = row["permission"] if row is not None else (
            operation_policy.permission if operation_policy is not None
            else "admin:resources:authorize")
        result = "allowed" if reason == "revalidated" else "denied"
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._audit_db(
                db, actor_id, account_id, plugin_policy.plugin_id,
                plugin_policy.service_key, plugin_policy.resource_type,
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

    def _operation(self, plugin_id, operation):
        policy = self.policies.get(plugin_id)
        if policy is None or operation not in policy.operations:
            raise ResourceAuthorizationDenied("operation_not_approved")
        return policy.operations[operation]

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

    def __init__(self, host, policy, declared_permissions):
        self._host = host
        self._policy = policy
        self._permissions = declared_permissions

    def authorize(self, *, account_id, resource_type, resource_id, operation,
                  service_key, ttl_seconds=60):
        policy = self._policy
        op = policy.operations.get(operation) if isinstance(operation, str) else None
        if (op is None or service_key != policy.service_key
                or resource_type != policy.resource_type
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

    def revalidate(self, authorization_ref, *, operation, resource_id):
        """Revalidate the reference in the same authenticated Superadmin request."""
        identity = None
        row = None
        stage = "request_context"
        op = self._policy.operations.get(operation) if isinstance(operation, str) else None
        reason = "authorization_state_unavailable"
        try:
            if not has_request_context():
                reason = "request_context_missing"
            elif op is None:
                reason = "operation_not_approved"
            else:
                stage = "identity_lookup"
                identity = self._host._identity.current_identity()
                if not isinstance(identity, Identity) or identity.authenticated is not True:
                    reason = "identity_inactive"
                elif identity.role != "superadmin":
                    reason = "superadmin_session_required"
                elif (not isinstance(authorization_ref, str)
                      or not _OPAQUE.fullmatch(authorization_ref)):
                    reason = "authorization_reference_invalid"
                else:
                    stage = "grant_lookup"
                    row = self._host._grant_row(authorization_ref)
                    stage = "session_binding"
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
                    elif row["plugin_id"] != self._policy.plugin_id:
                        reason = "plugin_mismatch"
                    elif row["service_key"] != self._policy.service_key:
                        reason = "service_mismatch"
                    elif row["resource_type"] != self._policy.resource_type:
                        reason = "resource_type_mismatch"
                    elif row["operation"] != operation:
                        reason = "operation_mismatch"
                    elif row["resource_id"] != resource_id:
                        reason = "resource_mismatch"
                    elif row["permission"] != op.permission:
                        reason = "permission_mismatch"
                    else:
                        stage = "live_state"
                        reason = self._host._row_live_reason(row, op) or "revalidated"
            stage = "audit_write"
            self._host._audit_revalidation(
                actor=identity, row=row, resource_id=resource_id,
                operation=operation, plugin_policy=self._policy,
                operation_policy=op, reason=reason)
            return reason == "revalidated"
        except Exception as exc:
            # Keep the plugin-facing contract boolean and fail closed. Audit
            # never records the opaque reference or exception text.
            _STATE_DIAGNOSTICS.warning(
                "resource_authorization_revalidate_failed stage=%s category=%s",
                stage, _safe_state_exception_category(exc))
            try:
                self._host._audit_revalidation(
                    actor=identity, row=row, resource_id=resource_id,
                    operation=operation, plugin_policy=self._policy,
                    operation_policy=op,
                    reason="authorization_state_unavailable")
            except Exception:
                pass
            return False

    def revoke(self, authorization_ref):
        return self._host.revoke(authorization_ref)
