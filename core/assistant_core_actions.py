"""First-party assistant actions backed by the existing Core stores/broker."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Callable

from .assistant_actions import AssistantAction


PACKAGE_SEARCH_ID = "core.packages.search"
CUSTOMER_CREATE_ID = "core.customers.create"
CUSTOMER_CREATE_VERSION = "1.0.0"


@dataclass(frozen=True)
class CoreAssistantActionRegistration:
    action: AssistantAction
    handler: Callable[..., Any]
    receipt_resolver: Callable[..., Any] | None = None
    confirmation_policy: tuple[str, str] | None = None


_PACKAGE_RESULT = {
    "type": "object", "properties": {
        "items": {"type": "array", "items": {"type": "object", "properties": {
            "package_name": {"type": "string", "minLength": 1, "maxLength": 160},
            "package_version": {"type": "integer", "minimum": 1},
        }, "required": ["package_name", "package_version"],
            "additionalProperties": False}, "minItems": 0, "maxItems": 50,
            "uniqueItems": False},
        "next_offset": {"type": "integer", "minimum": 0},
    }, "required": ["items"], "additionalProperties": False,
}

_CUSTOMER_RESULT = {
    "type": "object", "properties": {
        "status": {"type": "string", "enum": ["created", "already_created"],
                    "minLength": 1, "maxLength": 20},
        "account_name": {"type": "string", "minLength": 2, "maxLength": 160},
        "package_name": {"type": "string", "minLength": 1, "maxLength": 160},
        "package_version": {"type": "integer", "minimum": 1},
        "user_status": {"type": "string", "enum": ["active", "pending"],
                         "minLength": 1, "maxLength": 16},
    }, "required": ["status", "account_name", "package_name", "package_version",
                   "user_status"], "additionalProperties": False,
}


def _action(*, action_id, name, description, result, version, parameters,
            capability, risk, effect, operation, confirmation_required,
            oauth_scope, result_schema=None):
    return AssistantAction(
        id=action_id,
        name={"pt": name[0], "en": name[1]},
        description={"pt": description[0], "en": description[1]},
        result={"pt": result[0], "en": result[1]}, version=version,
        parameters=parameters, capability=capability, scope="user",
        resource_type=None, risk=risk, effect=effect, operation=operation,
        confirmation_required=confirmation_required, oauth_scope=oauth_scope,
        result_schema=result_schema)


def build_core_customer_actions(administration, plugin_manager, *, create_policy=None):
    """Build a fixed Core action set; the write is absent unless host-approved.

    ``create_policy`` is private composition input, not plugin metadata. Its
    exact action/version and privileged classification are checked here.
    """
    if (administration is None or plugin_manager is None
            or not callable(getattr(administration, "active_package_summaries", None))
            or not callable(getattr(administration, "active_package_match_exact", None))
            or not callable(getattr(administration, "create_customer_operation", None))
            or not callable(getattr(administration, "customer_creation_receipt", None))):
        return {}
    search_action = _action(
        action_id=PACKAGE_SEARCH_ID,
        name=("Pesquisar packages", "Search packages"),
        description=("Pesquisa packages ativos por nome; devolve apenas nome e versão.",
                     "Search active packages by name; returns only name and version."),
        result=("Packages ativos", "Active packages"), version="1.0.0",
        parameters={"type": "object", "properties": {
            "query": {"type": "string", "minLength": 0, "maxLength": 80},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            "offset": {"type": "integer", "minimum": 0, "maximum": 5000},
        }, "required": [], "additionalProperties": False},
        capability="admin:accounts:view", risk="low", effect="read",
        operation="read", confirmation_required=False, oauth_scope="mcp:read",
        result_schema=_PACKAGE_RESULT)

    def search_packages(*, parameters, principal, client, **_private):
        if (principal.identity.role != "superadmin" or client is not None):
            raise PermissionError("core_admin_action_required")
        return administration.active_package_summaries(
            parameters.get("query", ""), limit=parameters.get("limit", 20),
            offset=parameters.get("offset", 0))

    actions = {
        PACKAGE_SEARCH_ID: CoreAssistantActionRegistration(search_action, search_packages)
    }
    policy = create_policy
    if (not isinstance(policy, dict)
            or set(policy) != {"action_id", "version", "confirmation_class", "revision"}
            or policy.get("action_id") != CUSTOMER_CREATE_ID
            or policy.get("version") != CUSTOMER_CREATE_VERSION
            or policy.get("confirmation_class") != "privileged"
            or not isinstance(policy.get("revision"), str)
            or not re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", policy["revision"])):
        return actions

    create_action = _action(
        action_id=CUSTOMER_CREATE_ID,
        name=("Criar cliente", "Create customer"),
        description=("Cria uma conta de cliente e atribui a versão indicada de um package ativo.",
                     "Creates a customer account and assigns the specified version of an active package."),
        result=("Referência da conta criada", "Created account reference"),
        version=CUSTOMER_CREATE_VERSION,
        parameters={"type": "object", "properties": {
            "account_name": {"type": "string", "minLength": 2, "maxLength": 160},
            "display_name": {"type": "string", "minLength": 2, "maxLength": 120},
            "email": {"type": "string", "minLength": 6, "maxLength": 254},
            "package_name": {"type": "string", "minLength": 1, "maxLength": 160},
            "package_version": {"type": "integer", "minimum": 1},
        }, "required": ["account_name", "display_name", "email", "package_name",
                       "package_version"], "additionalProperties": False},
        capability="admin:core", risk="critical", effect="write",
        operation="admin", confirmation_required=True, oauth_scope="mcp:admin")
    create_action = AssistantAction(**{
        **create_action.__dict__, "result_schema": _CUSTOMER_RESULT,
    })

    def enabled_catalogs():
        capabilities = tuple(sorted(getattr(plugin_manager, "permissions", ())))
        features = set()
        service_owners = {}
        for plugin_id, state in getattr(plugin_manager, "states", {}).items():
            source = getattr(plugin_manager, "sources", {}).get(plugin_id)
            if source is None or state != "enabled":
                continue
            manifest = source.manifest
            features.update(manifest.features)
            for service_key in manifest.services:
                service_owners[service_key] = plugin_id
        return capabilities, tuple(sorted(features)), service_owners

    def create_customer(*, parameters, principal, client, idempotency_key,
                        command_id, binding_digest, **_private):
        if (principal.identity.role != "superadmin" or client is not None
                or not isinstance(command_id, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", command_id)
                or not isinstance(binding_digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", binding_digest)):
            raise PermissionError("core_admin_action_context_invalid")
        package = administration.active_package_match_exact(parameters["package_name"])
        if (package is None or package["version"] != parameters["package_version"]):
            raise ValueError("package_version_changed")
        capabilities, features, service_owners = enabled_catalogs()
        values = {
            "account_name": parameters["account_name"],
            "display_name": parameters["display_name"],
            "email": parameters["email"],
            "package_id": package["id"],
            "custom_package_name": "",
            "capabilities": [], "features": [],
        }
        result = administration.create_customer_operation(
            principal.identity.subject_id, command_id, values,
            available_capabilities=capabilities,
            available_features=features,
            available_service_keys=service_owners,
            expected_package_version=parameters["package_version"],
            authorization_binding_digest=binding_digest)
        return {
            "status": "already_created" if result.get("replayed") is True else "created",
            "account_name": result["account_name"],
            "package_name": result["package_name"],
            "package_version": result["package_version"],
            "user_status": result["user_status"],
        }

    def resolve_customer_receipt(*, command_id, binding_digest):
        principal = plugin_manager.services.identity.current_identity()
        if (principal is None or principal.role != "superadmin"
                or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", command_id)
                or not re.fullmatch(r"[0-9a-f]{64}", binding_digest)):
            return {"status": "uncertain", "binding_digest": binding_digest}
        result = administration.customer_creation_receipt(
            command_id, principal.subject_id, binding_digest)
        if result is None:
            return {"status": "pending", "binding_digest": binding_digest}
        if result.get("status") == "conflict":
            return {"status": "conflict", "binding_digest": binding_digest}
        return {"status": "completed", "binding_digest": binding_digest,
                "result": result}

    actions[CUSTOMER_CREATE_ID] = CoreAssistantActionRegistration(
        create_action, create_customer, resolve_customer_receipt,
        ("privileged", policy["revision"]))
    return actions
