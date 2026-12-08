"""OAuth assistant actions for the SFTP Manager.

Mutation declarations and handlers reuse SftpManager's existing operations.
Core exposes each action only after the host approves its capability and
confirmation policy.
"""
from __future__ import annotations

from collections.abc import Mapping
import re
import uuid
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from core.contracts import AssistantActionContext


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

_ACCESS_MUTATION_RESULT = _object({
    "access_resource_id": {"type": "string", "minLength": 1, "maxLength": 128},
    "hosting_id": {"type": "string", "minLength": 1, "maxLength": 128},
    "label": {"type": "string", "minLength": 1, "maxLength": 80},
    "username": {"type": "string", "minLength": 1, "maxLength": 32},
    "fingerprint": {"type": "string", "minLength": 1, "maxLength": 64},
    "status": {"type": "string", "minLength": 1, "maxLength": 16,
                "enum": ["active", "revoked", "unknown"]},
    "endpoint": {"type": "string", "minLength": 1, "maxLength": 253},
    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
    "host_key_fingerprint": {"type": "string", "minLength": 1, "maxLength": 64},
}, ("access_resource_id", "hosting_id", "label", "username", "fingerprint",
    "status", "endpoint", "port", "host_key_fingerprint"))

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

_MUTATION_DECLARATIONS = (
    {
        "id": "hosting.create",
        "name": {"pt": "Criar acesso SFTP", "en": "Create SFTP access"},
        "description": {"pt": "Cria um acesso por chave no alojamento autorizado.",
                        "en": "Creates a key-based access for the authorized hosting."},
        "result": {"pt": "Acesso criado sem devolver chaves.",
                   "en": "Created access without returning keys."},
        "version": "1.0.0",
        "parameters": _object({
            "label": {"type": "string", "minLength": 1, "maxLength": 80},
            "public_key": {"type": "string", "minLength": 1, "maxLength": 4096,
                           "writeOnly": True},
        }, ("label", "public_key")),
        "capability": "sftp-manager:create", "scope": "resource",
        "resource_type": "hosting", "risk": "medium", "effect": "write",
        "confirmation_required": True, "operation": "create",
        "oauth_scope": "mcp:write", "service": "sftp-manager.access",
        "result_schema": _ACCESS_MUTATION_RESULT,
    },
    {
        "id": "access.replace_key",
        "name": {"pt": "Substituir chave SFTP", "en": "Rotate SFTP key"},
        "description": {"pt": "Substitui a chave do acesso SFTP autorizado.",
                        "en": "Replaces the key for the authorized SFTP access."},
        "result": {"pt": "Acesso atualizado sem devolver chaves.",
                   "en": "Updated access without returning keys."},
        "version": "1.0.0",
        "parameters": _object({
            "public_key": {"type": "string", "minLength": 1, "maxLength": 4096,
                           "writeOnly": True},
        }, ("public_key",)),
        "capability": "sftp-manager:replace-key", "scope": "resource",
        "resource_type": "sftp_access", "risk": "high", "effect": "write",
        "confirmation_required": True, "operation": "update",
        "oauth_scope": "mcp:write", "service": "sftp-manager.access",
        "result_schema": _ACCESS_MUTATION_RESULT,
    },
    {
        "id": "access.revoke",
        "name": {"pt": "Revogar acesso SFTP", "en": "Revoke SFTP access"},
        "description": {"pt": "Revoga o acesso SFTP selecionado.",
                        "en": "Revokes the selected SFTP access."},
        "result": {"pt": "Estado da revogação sem devolver chaves.",
                   "en": "Revocation status without returning keys."},
        "version": "1.0.0",
        "parameters": _object({"confirm": {"type": "boolean", "enum": [True]}},
                               ("confirm",)),
        "capability": "sftp-manager:revoke", "scope": "resource",
        "resource_type": "sftp_access", "risk": "high", "effect": "write",
        "confirmation_required": True, "operation": "delete",
        "oauth_scope": "mcp:delete", "service": "sftp-manager.access",
        "result_schema": _ACCESS_MUTATION_RESULT,
    },
)


class AssistantActionUnavailable(RuntimeError):
    """The hosting or its SFTP inventory is outside the authorized scope."""


def action_declarations():
    """Return handler-backed declarations; host approval still gates visibility."""
    import copy
    return copy.deepcopy([*_ACTIONS, *_MUTATION_DECLARATIONS])


def register_actions(plugin, register):
    """Stage every handler with the Core v1 action lease made explicit."""
    def inventory_handler(*, assistant_action_context: AssistantActionContext,
                          parameters, principal, client, resource_id,
                          idempotency_key):
        return hosting_inventory(plugin,
            assistant_action_context=assistant_action_context,
            parameters=parameters, principal=principal, client=client,
            resource_id=resource_id, idempotency_key=idempotency_key)

    def create_handler(*, assistant_action_context: AssistantActionContext,
                       parameters, principal, client, resource_id,
                       idempotency_key, command_id, binding_digest):
        return create_access_action(plugin,
            assistant_action_context=assistant_action_context,
            parameters=parameters, principal=principal, client=client,
            resource_id=resource_id, idempotency_key=idempotency_key,
            command_id=command_id, binding_digest=binding_digest)

    def replace_handler(*, assistant_action_context: AssistantActionContext,
                        parameters, principal, client, resource_id,
                        idempotency_key, command_id, binding_digest):
        return replace_access_key_action(plugin,
            assistant_action_context=assistant_action_context,
            parameters=parameters, principal=principal, client=client,
            resource_id=resource_id, idempotency_key=idempotency_key,
            command_id=command_id, binding_digest=binding_digest)

    def revoke_handler(*, assistant_action_context: AssistantActionContext,
                       parameters, principal, client, resource_id,
                       idempotency_key, command_id, binding_digest):
        return revoke_access_action(plugin,
            assistant_action_context=assistant_action_context,
            parameters=parameters, principal=principal, client=client,
            resource_id=resource_id, idempotency_key=idempotency_key,
            command_id=command_id, binding_digest=binding_digest)

    register("hosting.inventory", inventory_handler)
    register("hosting.create", create_handler,
        receipt_resolver=lambda *, command_id, binding_digest:
            create_access_receipt(plugin, command_id=command_id,
                                  binding_digest=binding_digest))
    register("access.replace_key", replace_handler,
        receipt_resolver=lambda *, command_id, binding_digest:
            create_access_receipt(plugin, command_id=command_id,
                                  binding_digest=binding_digest))
    register("access.revoke", revoke_handler,
        receipt_resolver=lambda *, command_id, binding_digest:
            create_access_receipt(plugin, command_id=command_id,
                                  binding_digest=binding_digest))


def create_access_receipt(plugin, *, command_id, binding_digest):
    """Return a durable Core-bound receipt without calling the SFTP agent."""
    manager = getattr(plugin, "_manager", None)
    repository = getattr(manager, "repository", None)
    resolver = getattr(repository, "get_assistant_action_receipt", None)
    if not callable(resolver):
        return None
    return resolver(command_id, binding_digest)


def hosting_inventory(plugin, *, parameters, principal, client, resource_id,
                      idempotency_key, assistant_action_context=None):
    del idempotency_key
    if (not isinstance(parameters, Mapping)
            or set(parameters) - {"include_revoked"}
            or ("include_revoked" in parameters and type(parameters["include_revoked"]) is not bool)
            or not isinstance(resource_id, str) or not resource_id):
        raise AssistantActionUnavailable("hosting_resource_required")
    action_context = assistant_action_context
    selected = getattr(action_context, "client", None)
    account_id = getattr(selected, "access_account_id", None)
    identity = getattr(principal, "identity", None)
    actor_id = getattr(identity, "subject_id", None)
    require_current = getattr(action_context, "require_current", None)
    if (not callable(require_current)
            or getattr(action_context, "plugin_id", None) != "sftp-manager"
            or getattr(action_context, "action_id", None) != "sftp-manager.hosting.inventory"
            or getattr(action_context, "capability", None) != "sftp-manager:view"
            or getattr(action_context, "service_key", None) != "sftp-manager.access"
            or getattr(action_context, "resource_type", None) != "hosting"
            or getattr(action_context, "resource_id", None) != resource_id
            or selected != client
            or getattr(client, "access_account_id", None) != account_id
            or not isinstance(account_id, str) or not account_id
            or not isinstance(actor_id, str) or not actor_id
            or ("hosting", resource_id) not in getattr(action_context, "resource_refs", ())):
        raise AssistantActionUnavailable("account_context_required")
    try:
        if require_current() is not True:
            raise AssistantActionUnavailable("permission_denied")
    except AssistantActionUnavailable:
        raise
    except Exception:
        raise AssistantActionUnavailable("permission_denied") from None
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
    try:
        if require_current() is not True:
            raise AssistantActionUnavailable("permission_denied")
    except AssistantActionUnavailable:
        raise
    except Exception:
        raise AssistantActionUnavailable("permission_denied") from None
    return result


# Mutations are staged but remain unreachable until individually approved by
# the host. Their handlers use only the lease-bound Core v1 context, the
# request principal/client supplied by Core, and scoped SDK ports.
_MUTATION_ACTIONS = {
    "create": ("sftp-manager.hosting.create", "sftp-manager:create", "hosting"),
    "revoke": ("sftp-manager.access.revoke", "sftp-manager:revoke", "sftp_access"),
    "replace": ("sftp-manager.access.replace_key", "sftp-manager:replace-key", "sftp_access"),
}
_OPERATION_NAMESPACE = uuid.UUID("bc0c776a-aefe-4d54-bd8a-80948395d9e7")
_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9_-]{16,128}\Z")


def _action_context(plugin, kind, client, principal, resource_id,
                    idempotency_key, assistant_action_context):
    action_id, capability, resource_type = _MUTATION_ACTIONS[kind]
    context = assistant_action_context
    selected = getattr(context, "client", None)
    identity = getattr(principal, "identity", None)
    account_id = getattr(client, "access_account_id", None)
    require_current = getattr(context, "require_current", None)
    if (context is None or getattr(context, "plugin_id", None) != "sftp-manager"
            or getattr(context, "action_id", None) != action_id
            or getattr(context, "action_version", None) != "1.0.0"
            or getattr(context, "capability", None) != capability
            or getattr(context, "scope", None) != "resource"
            or getattr(context, "service_key", None) != "sftp-manager.access"
            or getattr(context, "resource_type", None) != resource_type
            or getattr(context, "resource_id", None) != resource_id
            or not callable(require_current)
            or not isinstance(getattr(selected, "access_account_id", None), str)
            or not selected.access_account_id
            or selected != client or not isinstance(account_id, str) or not account_id
            or getattr(identity, "authenticated", None) is not True
            or not isinstance(getattr(identity, "subject_id", None), str)
            or not identity.subject_id
            or not isinstance(resource_id, str) or not resource_id
            or (resource_type, resource_id) not in getattr(context, "resource_refs", ())
            or not isinstance(idempotency_key, str)
            or not _IDEMPOTENCY_KEY.fullmatch(idempotency_key)):
        raise AssistantActionUnavailable("authorized_action_context_required")
    if plugin._manager is None or plugin._resources is None:
        raise AssistantActionUnavailable("sftp_manager_unavailable")
    _require_current(context)
    return context


def _require_current(context):
    try:
        if context.require_current() is True:
            return True
    except Exception:
        pass
    raise AssistantActionUnavailable("permission_denied") from None


def _operation_id(context, actor_id, action_id, resource_id, idempotency_key):
    values = ("47flare-sftp-action-v1", context.client.access_account_id,
              actor_id, action_id, resource_id, idempotency_key)
    return str(uuid.uuid5(_OPERATION_NAMESPACE, "\0".join(values)))


def _resolve_action_hosting(plugin, context, hosting_id):
    _require_current(context)
    hosting = plugin._resolve(context.client.access_account_id, hosting_id,
        context=context.client, permission="sftp-manager:view")
    resource = plugin._registry_get(hosting_id, "sftp-manager:view", context=context.client)
    if (not plugin._valid_hosting(hosting, context.client.access_account_id)
            or hosting.hosting_id != hosting_id or resource is None
            or getattr(resource, "type", None) != "hosting"
            or getattr(resource, "account_id", None) != context.client.access_account_id
            or getattr(resource, "status", None) != "active"
            or hosting.management_state != "ready"):
        raise AssistantActionUnavailable("hosting_unavailable")
    return hosting


def _local_access_for_registry_resource(plugin, context, access_resource_id,
                                        hosting_id, actor_id):
    rows = plugin._manager.repository.list_accesses(
        context.client.access_account_id, hosting_id, limit=500, principal_id=None)
    access = next((row for row in rows
                   if row.client_id == context.client.access_account_id
                   and row.hosting_id == hosting_id
                   and row.registry_resource_id == access_resource_id), None)
    if access is None:
        raise AssistantActionUnavailable("access_unavailable")
    if access.principal_id != actor_id:
        raise AssistantActionUnavailable("access_forbidden")
    return access


def _resolve_action_access(plugin, context, access_resource_id, actor_id):
    _require_current(context)
    resource = plugin._registry_get(access_resource_id, "sftp-manager:view",
                                   context=context.client)
    if (resource is None or getattr(resource, "type", None) != "sftp_access"
            or getattr(resource, "account_id", None) != context.client.access_account_id
            or getattr(resource, "status", None) != "active"):
        raise AssistantActionUnavailable("access_unavailable")
    relations = plugin._resources.related(access_resource_id,
        "sftp-manager.access.on_hosting", permission="sftp-manager:view",
        context=context.client)
    if len(relations) != 1:
        raise AssistantActionUnavailable("hosting_relation_unavailable")
    hosting_resource = relations[0]
    metadata = getattr(resource, "metadata", None)
    hosting_id = metadata.get("hosting_id") if isinstance(metadata, Mapping) else None
    if (getattr(hosting_resource, "type", None) != "hosting"
            or getattr(hosting_resource, "account_id", None) != context.client.access_account_id
            or getattr(hosting_resource, "status", None) != "active"
            or getattr(hosting_resource, "id", None) != hosting_id):
        raise AssistantActionUnavailable("hosting_relation_unavailable")
    hosting = _resolve_action_hosting(plugin, context, hosting_id)
    access = _local_access_for_registry_resource(plugin, context,
        access_resource_id, hosting_id, actor_id)
    return hosting, access


def _before_mutation(plugin, context, target_id, target_type, hosting_id):
    try:
        _require_current(context)
        target = plugin._registry_get(target_id, "sftp-manager:view",
                                     context=context.client)
        hosting = plugin._registry_get(hosting_id, "sftp-manager:view",
                                      context=context.client)
        valid = (target is not None and getattr(target, "type", None) == target_type
                and getattr(target, "account_id", None) == context.client.access_account_id
                and getattr(target, "status", None) == "active"
                and hosting is not None and getattr(hosting, "type", None) == "hosting"
                and getattr(hosting, "account_id", None) == context.client.access_account_id
                and getattr(hosting, "status", None) == "active")
        if not valid:
            return False
        if target_type == "sftp_access":
            metadata = getattr(target, "metadata", None)
            relations = plugin._resources.related(target_id,
                "sftp-manager.access.on_hosting", permission="sftp-manager:view",
                context=context.client)
            if (not isinstance(metadata, Mapping)
                    or metadata.get("hosting_id") != hosting_id
                    or len(relations) != 1
                    or getattr(relations[0], "id", None) != hosting_id):
                return False
        _require_current(context)
        return True
    except Exception:
        return False


def _safe_access_result(access, hosting):
    result = {"access_resource_id": access.registry_resource_id or "",
              "hosting_id": access.hosting_id, "label": access.label,
              "username": access.username, "fingerprint": access.fingerprint,
              "status": access.status}
    if hosting.endpoint:
        result["endpoint"] = hosting.endpoint
    if type(hosting.port) is int:
        result["port"] = hosting.port
    if hosting.host_key_fingerprint:
        result["host_key_fingerprint"] = hosting.host_key_fingerprint
    return result


def create_access_action(plugin, *, parameters, principal, client, resource_id,
                         idempotency_key, assistant_action_context,
                         command_id=None, binding_digest=None):
    if (not isinstance(parameters, Mapping) or set(parameters) != {"label", "public_key"}
            or not isinstance(parameters.get("public_key"), str)):
        raise AssistantActionUnavailable("invalid_create_parameters")
    context = _action_context(plugin, "create", client, principal, resource_id,
                              idempotency_key, assistant_action_context)
    hosting = _resolve_action_hosting(plugin, context, resource_id)
    identity = principal.identity
    limit = plugin._access_limit(hosting, identity, "sftp-manager:create",
                                 context=context.client)
    _require_current(context)
    operation_id = _operation_id(context, identity.subject_id,
        context.action_id, resource_id, idempotency_key)
    if (command_id is None) != (binding_digest is None):
        raise AssistantActionUnavailable("action_receipt_binding_required")
    repository = plugin._manager.repository

    def before_effect(stage):
        if not _before_mutation(plugin, context, resource_id, "hosting", resource_id):
            return False
        if stage == "agent_create" and command_id is not None:
            reserve = getattr(repository, "reserve_assistant_action_receipt", None)
            if not callable(reserve):
                return False
            try:
                reserved = reserve(command_id, binding_digest, context.action_id,
                                   operation_id) is True
            except Exception:
                return False
            if not reserved:
                return False
            return _before_mutation(plugin, context, resource_id,
                                    "hosting", resource_id)
        return True

    try:
        access = plugin._manager.create_access(hosting, parameters["label"],
            parameters["public_key"], operation_id, principal_id=identity.subject_id,
            max_active_accesses=limit, before_effect=before_effect)
        if not access.registry_resource_id:
            raise AssistantActionUnavailable("access_publication_unavailable")
        result = _safe_access_result(access, hosting)
        if command_id is not None:
            complete = getattr(repository, "complete_assistant_action_receipt", None)
            if not callable(complete):
                raise AssistantActionUnavailable("action_receipt_unavailable")
            complete(command_id, binding_digest, result)
        return result
    except Exception:
        if command_id is not None:
            mark_uncertain = getattr(
                repository, "mark_assistant_action_receipt_uncertain", None)
            if callable(mark_uncertain):
                try:
                    mark_uncertain(command_id, binding_digest)
                except Exception:
                    pass
        raise


def revoke_access_action(plugin, *, parameters, principal, client, resource_id,
                         idempotency_key, assistant_action_context,
                         command_id=None, binding_digest=None):
    if parameters != {"confirm": True}:
        raise AssistantActionUnavailable("invalid_revoke_parameters")
    context = _action_context(plugin, "revoke", client, principal, resource_id,
                              idempotency_key, assistant_action_context)
    identity = principal.identity
    hosting, access = _resolve_action_access(plugin, context, resource_id,
                                              identity.subject_id)
    operation_id = _operation_id(context, identity.subject_id,
        context.action_id, resource_id, idempotency_key)
    before_effect = _receipt_bound_before_effect(plugin, context, resource_id,
        hosting.hosting_id, operation_id,
        command_id, binding_digest)
    repository = plugin._manager.repository
    try:
        updated = plugin._manager.revoke_access(hosting, access, operation_id,
                                                before_effect=before_effect)
        result = _safe_access_result(updated, hosting)
        _complete_action_receipt(repository, command_id, binding_digest, result)
        return result
    except Exception:
        _mark_action_receipt_uncertain(repository, command_id, binding_digest)
        raise


def replace_access_key_action(plugin, *, parameters, principal, client, resource_id,
                              idempotency_key, assistant_action_context,
                              command_id=None, binding_digest=None):
    if (not isinstance(parameters, Mapping) or set(parameters) != {"public_key"}
            or not isinstance(parameters.get("public_key"), str)):
        raise AssistantActionUnavailable("invalid_replace_parameters")
    context = _action_context(plugin, "replace", client, principal, resource_id,
                              idempotency_key, assistant_action_context)
    identity = principal.identity
    hosting, access = _resolve_action_access(plugin, context, resource_id,
                                              identity.subject_id)
    operation_id = _operation_id(context, identity.subject_id,
        context.action_id, resource_id, idempotency_key)
    before_effect = _receipt_bound_before_effect(plugin, context, resource_id,
        hosting.hosting_id, operation_id,
        command_id, binding_digest)
    repository = plugin._manager.repository
    try:
        updated = plugin._manager.replace_key(hosting, access, parameters["public_key"],
            operation_id, before_effect=before_effect)
        result = _safe_access_result(updated, hosting)
        _complete_action_receipt(repository, command_id, binding_digest, result)
        return result
    except Exception:
        _mark_action_receipt_uncertain(repository, command_id, binding_digest)
        raise


def _receipt_bound_before_effect(plugin, context, resource_id, hosting_id,
                                 operation_id,
                                 command_id, binding_digest):
    if command_id is None and binding_digest is None:
        return lambda _stage: _before_mutation(plugin, context, resource_id,
                                               "sftp_access", hosting_id)
    if not isinstance(command_id, str) or not isinstance(binding_digest, str):
        raise AssistantActionUnavailable("action_receipt_binding_required")
    repository = plugin._manager.repository

    def before_effect(stage):
        if not _before_mutation(plugin, context, resource_id,
                                "sftp_access", hosting_id):
            return False
        if stage in {"agent_replace", "agent_revoke"}:
            reserve = getattr(repository, "reserve_assistant_action_receipt", None)
            if not callable(reserve):
                return False
            try:
                if reserve(command_id, binding_digest, context.action_id,
                           operation_id) is not True:
                    return False
            except Exception:
                return False
            return _before_mutation(plugin, context, resource_id,
                                    "sftp_access", hosting_id)
        return True
    return before_effect


def _complete_action_receipt(repository, command_id, binding_digest, result):
    if command_id is None and binding_digest is None:
        return
    complete = getattr(repository, "complete_assistant_action_receipt", None)
    if not callable(complete):
        raise AssistantActionUnavailable("action_receipt_unavailable")
    complete(command_id, binding_digest, result)


def _mark_action_receipt_uncertain(repository, command_id, binding_digest):
    if command_id is None or binding_digest is None:
        return
    mark = getattr(repository, "mark_assistant_action_receipt_uncertain", None)
    if callable(mark):
        try:
            mark(command_id, binding_digest)
        except Exception:
            pass
