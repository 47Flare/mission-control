"""Typed, secret-free events for the Core Plugin Audit contract v1."""
from __future__ import annotations

import hashlib
import re


_EVENT = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_VALUE = re.compile(r"^[a-z][a-z0-9:._-]{0,95}$")
_RESULTS = frozenset({
    "success", "allowed", "denied", "revoked", "issued", "created", "updated",
    "deleted", "failed", "pending", "applied", "recorded", "accepted",
    "rejected", "expired", "unavailable", "rotated", "disabled", "enabled",
    "consumed", "sent", "uncertain", "blocked",
})
_CATEGORIES = frozenset({
    "authentication", "invitations", "authorization", "registry",
    "plugin_lifecycle", "administration", "operations",
})
_SEVERITIES = frozenset({"debug", "info", "warning", "error", "critical"})
_REASONS = frozenset({
    "issued", "allowed", "denied", "authorization_revoked", "authorization_expired",
    "authorization_state_unavailable", "request_context_missing", "operation_not_approved",
    "identity_inactive", "superadmin_session_required", "authorization_reference_invalid",
    "authorization_reference_not_found", "authorization_not_found", "identity_mismatch",
    "session_binding_mismatch", "session_version_mismatch", "plugin_mismatch",
    "service_mismatch", "resource_type_mismatch", "operation_mismatch", "resource_mismatch",
    "permission_mismatch", "account_context_invalid", "account_inactive", "account_not_found",
    "plugin_unavailable", "permission_not_declared", "service_association_unavailable",
    "service_unavailable", "resource_unavailable", "admin_authorization_denied",
    "gateway_operation_not_approved", "authorization_capability_not_approved",
    "authorization_unavailable", "authentication_required", "authorization_revoke_denied",
    "permission_policy_mismatch", "plugin_inactive", "admin_authorization_revoked",
    "service_association_changed", "service_inactive", "resource_inactive_or_unowned",
    "authorization_revalidation_denied", "resource_not_found", "resource_inactive",
    "provider_unavailable", "integration_not_configured", "upstream_unavailable",
})
_RESULT_MAP = {
    "requested": "pending",
    "succeeded": "success",
    "retry": "pending",
    "registry_sync_failed": "uncertain",
}


class SqlAuditUnavailable(RuntimeError):
    """A required durable audit event could not be recorded."""

    code = "sql_manager_audit_unavailable"

    def __init__(self, *, operation_completed=False):
        super().__init__(self.code)
        self.operation_completed = operation_completed


def _category(event: str) -> str:
    if ("authorization" in event or "signon" in event
            or "admin_resource_operation" in event):
        return "authorization"
    if "registry" in event:
        return "registry"
    if "configuration" in event:
        return "administration"
    return "operations"


def _severity(result: str) -> str:
    if result in {"denied", "rejected", "blocked"}:
        return "warning"
    if result in {"failed", "unavailable", "uncertain"}:
        return "error"
    return "info"


def _safe_reason(reason_code):
    reason_code = {
        "authorization_grant_invalid": "authorization_reference_invalid",
        "admin_resource_authorization_denied": "admin_authorization_denied",
        "admin_resource_authorization_unavailable": "authorization_unavailable",
        "authorization_store_unavailable": "authorization_unavailable",
    }.get(reason_code, reason_code)
    return reason_code if reason_code in _REASONS else None


def emit_sql_event(audit, event: str, result: str, *, resource_id=None,
                   resource_type=None, operation=None, permission=None,
                   service="sql-manager.sql", state=None, reason_code=None,
                   context=None, required=False, operation_completed=False) -> bool:
    """Emit only allowlisted fields; never pass raw resource IDs or free text."""
    try:
        if audit is None or not callable(getattr(audit, "emit", None)):
            raise ValueError("audit_port_unavailable")
        if not isinstance(event, str) or not _EVENT.fullmatch(event):
            raise ValueError("audit_event_invalid")
        result = _RESULT_MAP.get(result, result)
        if result not in _RESULTS:
            result = "failed"
        category = _category(event)
        fields = {
            "category": category,
            "result": result,
            "severity": _severity(result),
        }
        safe_reason = _safe_reason(reason_code)
        if safe_reason:
            fields["reason_code"] = safe_reason
        metadata = {}
        if resource_id:
            resource_hash = hashlib.sha256(str(resource_id).encode("utf-8")).hexdigest()
            metadata["resource_hash"] = "sha256/" + resource_hash
        if isinstance(resource_type, str) and _VALUE.fullmatch(resource_type):
            metadata["resource_type"] = resource_type
        if isinstance(permission, str) and _VALUE.fullmatch(permission):
            metadata["permission"] = permission
        if isinstance(service, str) and _VALUE.fullmatch(service):
            metadata["service"] = service
        if operation is None and isinstance(event, str):
            operation = event.rsplit(".", 1)[-1]
        if isinstance(operation, str) and _VALUE.fullmatch(operation):
            metadata["operation"] = operation
        if isinstance(state, str) and _VALUE.fullmatch(state):
            metadata["state"] = state
        if metadata:
            fields["metadata"] = metadata
        if context is None:
            audit.emit(event, fields)
        else:
            audit.emit(event, fields, context=context)
        return True
    except Exception:
        if required:
            raise SqlAuditUnavailable(operation_completed=operation_completed) from None
        return False
