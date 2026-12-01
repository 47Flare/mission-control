"""Core-bound, sanitised audit and technical-event facade for plugins."""
from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import datetime, timezone
from collections.abc import Mapping
from uuid import uuid4

from flask import g, has_request_context

from .contracts import ClientContext


_PLUGIN = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
_EVENT = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_VALUE = re.compile(r"^[a-z][a-z0-9:._-]{0,95}$")
_HASH = re.compile(r"^(?:sha256/)?[a-f0-9]{24,64}$")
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
    "guard_unavailable", "guard_busy", "guard_timeout", "guard_error",
    "guard_result_invalid", "event_invalid", "invalid_reference", "resource_closed",
    "resource_changed", "expired",
})
_CATEGORIES = frozenset({
    "authentication", "invitations", "authorization", "registry", "plugin_lifecycle",
    "administration", "operations",
})
_RESULTS = frozenset({
    "success", "allowed", "denied", "revoked", "issued", "created", "updated", "deleted",
    "failed", "pending", "applied", "recorded", "accepted", "rejected", "expired",
    "unavailable", "rotated", "disabled", "enabled", "consumed", "sent", "uncertain",
    "blocked",
})
_SEVERITIES = frozenset({"debug", "info", "warning", "error", "critical"})
_METADATA_PATTERNS = {
    "resource_type": re.compile(r"^[a-z][a-z0-9_-]{0,63}$"),
    "resource_hash": _HASH,
    "operation": _VALUE,
    "permission": _VALUE,
    "target": _VALUE,
    "service": _VALUE,
    "state": _VALUE,
    "feature": _VALUE,
}
_NUMERIC_FIELDS = {"status_code": (100, 599), "duration_ms": (0, 86_400_000),
                   "count": (0, 2**31 - 1), "bytes": (0, 2**40)}
_ALLOWED_FIELDS = frozenset({"category", "result", "severity", "reason_code", "metadata"})


class AuditSinkUnavailable(RuntimeError):
    """Sanitised durable audit failure; never includes the underlying exception."""


def install_request_correlation(app):
    """Install host-generated request IDs without trusting incoming headers."""
    @app.before_request
    def _assign_core_correlation_id():
        g.core_correlation_id = uuid4().hex

    @app.after_request
    def _expose_core_correlation_id(response):
        correlation_id = getattr(g, "core_correlation_id", None)
        if isinstance(correlation_id, str) and re.fullmatch(r"[a-f0-9]{32}", correlation_id):
            response.headers["X-Correlation-ID"] = correlation_id
        return response


class PluginAuditSink:
    """A source-bound view; plugins cannot choose source, actor, account or request ID."""

    __slots__ = ("_plugin_id", "_sink", "_identity", "_client_context",
                 "_account_context_resolver")

    def __init__(self, *, plugin_id, sink, identity, client_context,
                 account_context_resolver=None):
        if not isinstance(plugin_id, str) or not _PLUGIN.fullmatch(plugin_id):
            raise ValueError("plugin_audit_source_invalid")
        self._plugin_id = plugin_id
        self._sink = sink
        self._identity = identity
        self._client_context = client_context
        self._account_context_resolver = account_context_resolver

    def __getattribute__(self, name):
        if name in {"_plugin_id", "_sink", "_identity", "_client_context",
                    "_account_context_resolver"}:
            raise AttributeError("plugin audit sink internals are Core-owned")
        return object.__getattribute__(self, name)

    @staticmethod
    def _sanitize(event, fields):
        if not isinstance(event, str) or not _EVENT.fullmatch(event):
            raise ValueError("plugin_audit_event_invalid")
        if not isinstance(fields, Mapping) or set(fields) - _ALLOWED_FIELDS:
            raise ValueError("plugin_audit_fields_invalid")
        category = fields.get("category", "operations")
        result = fields.get("result", "recorded")
        severity = fields.get("severity", "info")
        reason = fields.get("reason_code")
        metadata = fields.get("metadata", {})
        if (not isinstance(category, str) or category not in _CATEGORIES
                or not isinstance(result, str) or result not in _RESULTS
                or not isinstance(severity, str) or severity not in _SEVERITIES):
            raise ValueError("plugin_audit_fields_invalid")
        if reason is not None and (not isinstance(reason, str) or reason not in _REASONS):
            raise ValueError("plugin_audit_reason_invalid")
        if not isinstance(metadata, Mapping) or len(metadata) > 16:
            raise ValueError("plugin_audit_metadata_invalid")
        cleaned = {}
        for key, value in metadata.items():
            if key in _METADATA_PATTERNS:
                if not isinstance(value, str) or not _METADATA_PATTERNS[key].fullmatch(value):
                    raise ValueError("plugin_audit_metadata_invalid")
                cleaned[key] = value
            elif key in _NUMERIC_FIELDS:
                low, high = _NUMERIC_FIELDS[key]
                if type(value) is not int or not low <= value <= high:
                    raise ValueError("plugin_audit_metadata_invalid")
                cleaned[key] = value
            else:
                raise ValueError("plugin_audit_metadata_invalid")
        return category, result, severity, reason, cleaned

    def _context_fields(self, context):
        try:
            identity = object.__getattribute__(self, "_identity").current_identity()
        except Exception:
            identity = None
        if identity is None or identity.authenticated is not True:
            actor_ref = hashlib.sha256(b"47flare:plugin-audit:system").hexdigest()
        else:
            subject = identity.subject_id if isinstance(identity.subject_id, str) else "invalid-subject"
            actor_ref = hashlib.sha256(subject.encode("utf-8", "replace")).hexdigest()
        account_ref = None
        current_context = None
        client_context = object.__getattribute__(self, "_client_context")
        if (identity is not None and identity.authenticated is True
                and identity.role == "client" and callable(client_context)):
            try:
                current_context = client_context()
            except Exception:
                current_context = None
        if context is not None:
            valid_context = isinstance(context, ClientContext) and context == current_context
            resolver = object.__getattribute__(self, "_account_context_resolver")
            if (not valid_context and identity is not None and identity.authenticated is True
                    and identity.role == "superadmin"
                    and isinstance(context, ClientContext) and callable(resolver)):
                try:
                    valid_context = resolver(context.access_account_id) == context
                except Exception:
                    valid_context = False
            if not valid_context:
                raise ValueError("plugin_audit_context_invalid")
        if context is not None:
            account_context = context
        elif (identity is not None and identity.authenticated is True
              and identity.role == "client"):
            account_context = current_context
        else:
            account_context = None
        if isinstance(account_context, ClientContext):
            account_ref = hashlib.sha256(
                account_context.access_account_id.encode("utf-8", "replace")).hexdigest()[:24]
        correlation_id = None
        if has_request_context():
            candidate = getattr(g, "core_correlation_id", None)
            if isinstance(candidate, str) and re.fullmatch(r"[a-f0-9]{32}", candidate):
                correlation_id = candidate
        return actor_ref, account_ref, correlation_id

    def _emit(self, event, fields, stream, context=None):
        category, result, severity, reason, metadata = self._sanitize(event, fields)
        actor_ref, account_ref, correlation_id = self._context_fields(context)
        plugin_id = object.__getattribute__(self, "_plugin_id")
        sink = object.__getattribute__(self, "_sink")
        event_name = f"{plugin_id}.{event}"
        if len(event_name) > 96:
            raise ValueError("plugin_audit_event_invalid")
        payload = json.dumps(metadata, separators=(",", ":"), sort_keys=True)
        writer = getattr(sink, "emit_plugin_event", None)
        if callable(writer):
            writer(occurred_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                   event=event_name, actor_ref=actor_ref, result=result, stream=stream,
                   source_plugin=plugin_id, category=category, severity=severity,
                   account_ref=account_ref, correlation_id=correlation_id,
                   reason_code=reason, metadata_json=payload)
            return
        # Compatibility for test/lab sinks only. The operational standalone sink implements
        # emit_plugin_event, so deployed plugin records always use the durable schema above.
        sink.emit(event_name, {"result": result, "actor_hash": actor_ref})

    def emit(self, event, fields, *, context: ClientContext | None = None):
        try:
            self._emit(event, fields, "audit", context)
        except ValueError:
            raise
        except Exception:
            raise AuditSinkUnavailable("plugin_audit_unavailable") from None

    def emit_log(self, event, fields, *, context: ClientContext | None = None) -> bool:
        try:
            self._emit(event, fields, "log", context)
            return True
        except Exception:
            logging.getLogger("47flare.plugin_audit").warning(
                "plugin_technical_event_persist_failed source=%s",
                object.__getattribute__(self, "_plugin_id"))
            return False
