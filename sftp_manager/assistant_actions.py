"""OAuth assistant actions for the SFTP Manager.

Only account/resource-scoped inventory is currently enabled. Mutations remain
out of the catalog until all existing SFTP ports (notably numeric entitlements
and Registry writes) accept the Core-issued OAuth context.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace


def _object(properties=None, required=()):
    return {"type": "object", "properties": properties or {},
            "required": list(required), "additionalProperties": False}


_ACCESS_RESULT = _object({
    "registry_resource_id": {"type": "string", "minLength": 1, "maxLength": 64},
    "label": {"type": "string", "maxLength": 80},
    "username": {"type": "string", "maxLength": 32},
    "fingerprint": {"type": "string", "maxLength": 64},
    "status": {"type": "string", "maxLength": 16,
                "enum": ["pending", "active", "revoking", "replacing", "revoked", "unknown"]},
}, ("label", "username", "fingerprint", "status"))

_INVENTORY_RESULT = _object({
    "hosting_id": {"type": "string", "minLength": 1, "maxLength": 64},
    "name": {"type": "string", "maxLength": 160},
    "endpoint": {"type": "string", "maxLength": 253},
    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
    "host_key_fingerprint": {"type": "string", "maxLength": 64},
    "accesses": {"type": "array", "items": _ACCESS_RESULT,
                  "minItems": 0, "maxItems": 100, "uniqueItems": False},
}, ("hosting_id", "name", "accesses"))

_ACTIONS = ({
    "id": "hosting.inventory",
    "name": {"pt": "Consultar acessos SFTP", "en": "List SFTP accesses"},
    "description": {
        "pt": "Consulta os acessos SFTP do alojamento autorizado selecionado.",
        "en": "Lists SFTP accesses for the selected authorized hosting."},
    "result": {"pt": "Alojamento e acessos SFTP sem chaves nem referências administrativas.",
                "en": "Hosting and SFTP accesses without keys or administrative references."},
    "version": "1.0.0", "parameters": _object({"include_revoked": {"type": "boolean"}}),
    "capability": "sftp-manager:view", "scope": "resource",
    "resource_type": "hosting", "risk": "low", "effect": "read",
    "confirmation_required": False, "operation": "read",
    "oauth_scope": "mcp:read", "service": "sftp-manager.access",
    "result_schema": _INVENTORY_RESULT,
},)


class AssistantActionUnavailable(RuntimeError):
    """The hosting or its SFTP inventory is outside the authorized scope."""


def action_declarations():
    """Return JSON-ready declarations supported by current plugin ports."""
    import copy
    return copy.deepcopy(list(_ACTIONS))


def register_actions(plugin, register):
    """Register only actions backed by safe, existing OAuth-aware paths."""
    register("hosting.inventory", lambda **values: hosting_inventory(plugin, **values))


def hosting_inventory(plugin, *, parameters, principal, client, resource_id,
                      idempotency_key):
    del idempotency_key
    if (not isinstance(parameters, Mapping)
            or set(parameters) - {"include_revoked"}
            or ("include_revoked" in parameters and type(parameters["include_revoked"]) is not bool)
            or not isinstance(resource_id, str) or not resource_id):
        raise AssistantActionUnavailable("hosting_resource_required")
    account_id = getattr(client, "access_account_id", None)
    identity = getattr(principal, "identity", None)
    actor_id = getattr(identity, "subject_id", None)
    if not isinstance(account_id, str) or not account_id or not isinstance(actor_id, str) or not actor_id:
        raise AssistantActionUnavailable("account_context_required")
    if plugin._manager is None or plugin._resources is None:
        raise AssistantActionUnavailable("sftp_manager_unavailable")

    hosting = plugin._resolve(account_id, resource_id, context=client,
                              permission="sftp-manager:view")
    if not plugin._valid_hosting(hosting, account_id) or hosting.hosting_id != resource_id:
        raise AssistantActionUnavailable("hosting_unavailable")
    resource = plugin._registry_get(resource_id, "sftp-manager:view", context=client)
    if (resource is None or getattr(resource, "type", None) != "hosting"
            or getattr(resource, "account_id", None) != account_id
            or getattr(resource, "status", None) != "active"):
        raise AssistantActionUnavailable("hosting_unavailable")
    authorization_identity = identity
    if getattr(identity, "role", None) == "client":
        # OAuth's authenticated principal may intentionally be account-neutral;
        # Core supplies the consented account context separately. Bind them
        # exactly as the Core action broker does before permission revalidation.
        authorization_identity = replace(identity, account_id=account_id)
    if not plugin._core_authorizes(authorization_identity, hosting,
                                   "sftp-manager:view", context=client):
        raise AssistantActionUnavailable("permission_denied")

    # Avoid SftpManager.list_accesses here: it may repair Registry relations,
    # while this action is strictly read-only. Repository query is bounded and
    # constrained to Core-resolved account, hosting, and acting user.
    rows = plugin._manager.repository.list_accesses(
        account_id, hosting.hosting_id, limit=100, principal_id=actor_id)
    accesses = []
    for access in rows:
        if (access.client_id != account_id or access.hosting_id != hosting.hosting_id
                or access.principal_id != actor_id):
            continue
        if access.status == "revoked" and parameters.get("include_revoked") is not True:
            continue
        item = {"label": access.label, "username": access.username,
                "fingerprint": access.fingerprint, "status": access.status}
        if isinstance(access.registry_resource_id, str) and access.registry_resource_id:
            item["registry_resource_id"] = access.registry_resource_id
        accesses.append(item)
    result = {"hosting_id": hosting.hosting_id, "name": hosting.name,
              "accesses": accesses}
    if hosting.management_state == "ready":
        if isinstance(hosting.endpoint, str) and hosting.endpoint:
            result["endpoint"] = hosting.endpoint
        if type(hosting.port) is int:
            result["port"] = hosting.port
        if isinstance(hosting.host_key_fingerprint, str) and hosting.host_key_fingerprint:
            result["host_key_fingerprint"] = hosting.host_key_fingerprint
    return result
