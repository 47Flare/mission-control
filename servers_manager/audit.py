"""Adapters for the host-owned MC-LOGS-02 audit contract."""
from __future__ import annotations

import hashlib
import re


_RESOURCE_ID_FIELDS = {
    "server": "server_id",
    "virtual_machine": "instance_id",
    "container": "instance_id",
    "hosting": "hosting_id",
    "site": "site_id",
    "directory": "directory_id",
    "database_service": "database_service_id",
    "database": "database_id",
}


def local_resource_hash(resource_type: str, local_id: str) -> str:
    """Return a short, domain-separated hash; never confuse it with a Registry ID."""
    material = f"47flare:servers-manager:local:{resource_type}:{local_id}"
    return "sha256/" + hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:24]


def project_inventory_event(event: str, fields: dict) -> tuple[str, dict]:
    """Project the private legacy outbox to the strict Core audit allowlist."""
    prefix = "servers_manager_"
    if event == prefix + "port_preset_created":
        return "configuration.changed", {
            "category": "administration", "result": "created", "severity": "info",
            "metadata": {"service": "servers-manager.inventory",
                         "operation": "configure_port_catalog",
                         "feature": "named_management_port"},
        }
    if not isinstance(event, str) or not event.startswith(prefix):
        raise ValueError("servers_manager_audit_event_invalid")
    code = event[len(prefix):]
    resource_type = None
    for candidate in ("database_service", "virtual_machine", "container", "directory", "hosting", "site", "database", "instance", "server"):
        if code.startswith(candidate + "_"):
            resource_type = candidate
            code = code[len(candidate) + 1:]
            break
    resource_type = fields.get("kind") if resource_type == "instance" else resource_type
    if resource_type not in _RESOURCE_ID_FIELDS:
        raise ValueError("servers_manager_audit_resource_type_invalid")

    ident = fields.get(_RESOURCE_ID_FIELDS[resource_type]) or fields.get("resource_id")
    metadata = {"resource_type": resource_type, "service": "servers-manager.inventory"}
    if isinstance(ident, str) and re.fullmatch(r"[a-f0-9]{32}", ident):
        metadata["resource_hash"] = local_resource_hash(resource_type, ident)

    if code == "created":
        audit_event, result, operation = (
            ("hosting.associated", "created", "associate") if resource_type == "hosting"
            else ("resource.created", "created", "create"))
    elif code == "updated":
        audit_event, result, operation = "resource.updated", "updated", "update"
    elif code == "archived":
        audit_event, result, operation = "resource.removed", "revoked", "archive"
    elif code == "accounts_changed":
        audit_event, result, operation = "association.changed", "updated", "associate"
    elif code == "status_changed":
        audit_event, result, operation = "resource.status_changed", "updated", "update"
    else:
        raise ValueError("servers_manager_audit_event_unmapped")

    metadata["operation"] = operation
    state = fields.get("status")
    if isinstance(state, str) and state in {"active", "inactive", "archived"}:
        metadata["state"] = state
    return audit_event, {"category": "administration", "result": result,
                         "severity": "info", "metadata": metadata}


def emit_operation_refused(audit_sink, *, operation: str, reason_code: str,
                           resource_type: str | None = None) -> bool:
    metadata = {"operation": operation}
    if resource_type in _RESOURCE_ID_FIELDS:
        metadata["resource_type"] = resource_type
    try:
        audit_sink.emit("admin.operation_refused", {
            "category": "authorization", "result": "denied",
            "severity": "warning", "reason_code": reason_code,
            "metadata": metadata,
        })
        return True
    except Exception:
        return False


def emit_registry_sync_failure(audit_sink, *, resource_type: str | None = None,
                               local_id: str | None = None, error_code: str = "unclassified") -> bool:
    metadata = {"service": "servers-manager.inventory", "operation": "publish",
                "state": error_code if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", error_code) else "unclassified"}
    if resource_type in _RESOURCE_ID_FIELDS:
        metadata["resource_type"] = resource_type
        if isinstance(local_id, str) and re.fullmatch(r"[a-f0-9]{32}", local_id):
            metadata["resource_hash"] = local_resource_hash(resource_type, local_id)
    try:
        return bool(audit_sink.emit_log("registry.sync_failed", {
            "category": "registry", "result": "unavailable", "severity": "error",
            "metadata": metadata,
        }))
    except Exception:
        return False
