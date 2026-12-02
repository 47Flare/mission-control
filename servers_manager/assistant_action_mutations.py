"""Candidate CRUD actions over the existing inventory application/store.

Nothing in this module is registered by the plugin until the host contract is
final. All effects remain inventory metadata plus the existing Registry/audit
outboxes; these handlers never provision or contact infrastructure.
"""
from __future__ import annotations

from collections.abc import Mapping
import re

from .assistant_actions import (
    InventoryActionDenied, RESOURCE_TYPES, _account, _category, _public_resource,
)
from .store import InventoryValidationError


def _string(maximum, *, minimum=0, enum=None):
    value = {"type": "string", "minLength": minimum, "maxLength": maximum}
    if enum is not None:
        value["enum"] = list(enum)
    return value


def _ref(resource_type):
    return {"type": "string", "minLength": 1, "maxLength": 256,
            "format": "resource_ref", "resource_type": resource_type}


def _array(schema, maximum=100):
    return {"type": "array", "items": schema, "minItems": 0,
            "maxItems": maximum, "uniqueItems": True}


def _object(properties, required=()):
    return {"type": "object", "properties": properties,
            "required": list(required), "additionalProperties": False}


_FIELDS = {
    "server": {
        "name": _string(120, minimum=1), "description": _string(1000),
        "server_type": _string(32, enum=("unclassified", "physical", "virtual", "vps", "external")),
        "status": _string(16, enum=("active", "inactive")),
        "environment": _string(32, enum=("production", "staging", "development")),
        "ownership": _string(24, enum=("unspecified", "internal", "client", "third_party")),
    },
    "virtual_machine": {
        "name": _string(120, minimum=1), "description": _string(1000),
        "external_id": _string(255), "status": _string(16, enum=("active", "inactive")),
        "environment": _string(32, enum=("production", "staging", "development")),
        "operating_system": _string(100), "virtualization_technology": _string(100),
    },
    "container": {
        "name": _string(120, minimum=1), "description": _string(1000),
        "external_id": _string(255), "status": _string(16, enum=("active", "inactive")),
        "environment": _string(32, enum=("production", "staging", "development")),
        "operating_system": _string(100), "virtualization_technology": _string(100),
    },
    "hosting": {
        "name": _string(120, minimum=1), "description": _string(1000),
        "hosting_type": _string(80, minimum=1),
        "status": _string(16, enum=("active", "inactive")),
        "environment": _string(32, enum=("production", "staging", "development")),
    },
    "site": {
        "name": _string(120, minimum=1), "description": _string(1000),
        "application_type": _string(80),
        "status": _string(16, enum=("active", "inactive")),
        "environment": _string(32, enum=("production", "staging", "development")),
    },
    "directory": {
        "name": _string(120, minimum=1), "description": _string(1000),
        "directory_type": _string(40, minimum=1), "path": _string(2048, minimum=1),
        "path_style": _string(8, enum=("", "posix", "windows")),
        "status": _string(16, enum=("active", "inactive")),
        "environment": _string(32, enum=("production", "staging", "development")),
    },
    "database_service": {
        "name": _string(120, minimum=1), "description": _string(1000),
        "engine": _string(40, minimum=1), "engine_version": _string(80),
        "status": _string(16, enum=("active", "inactive")),
        "environment": _string(32, enum=("production", "staging", "development")),
        "ownership": _string(16, enum=("internal", "external", "client")),
    },
    "database": {
        "name": _string(120, minimum=1), "database_name": _string(128, minimum=1),
        "description": _string(1000),
        "status": _string(16, enum=("active", "inactive")),
        "environment": _string(32, enum=("production", "staging", "development")),
    },
}

_HOST_REFS = {
    "host_server_ref": "server",
    "host_virtual_machine_ref": "virtual_machine",
    "host_container_ref": "container",
}
_CREATE_PARENTS = {
    "virtual_machine": _HOST_REFS,
    "container": _HOST_REFS,
    "hosting": _HOST_REFS,
    "site": {"hosting_ref": "hosting"},
    "directory": {**_HOST_REFS, "hosting_ref": "hosting"},
    "database_service": _HOST_REFS,
    "database": {"database_service_ref": "database_service"},
}
_UPDATE_PARENTS = {
    "virtual_machine": _HOST_REFS,
    "container": _HOST_REFS,
    "hosting": _HOST_REFS,
    "site": {"hosting_ref": "hosting"},
    "directory": {**_HOST_REFS, "hosting_ref": "hosting"},
    "database_service": _HOST_REFS,
    "database": {"database_service_ref": "database_service"},
}


def _action(action_id, description, parameters, result_schema, *, capability,
            operation="create", risk="high", scope="account", resource_type=None):
    pt_verb = "Associar a conta selecionada a" if action_id.endswith(".associate_account") else (
        "Criar" if action_id.endswith(".create") else (
        "Atualizar" if action_id.endswith(".update") else (
            "Arquivar" if action_id.endswith(".archive") else "Alterar associação de conta a")))
    en_verb = "Associate selected account with" if action_id.endswith(".associate_account") else (
        "Create" if action_id.endswith(".create") else (
        "Update" if action_id.endswith(".update") else (
            "Archive" if action_id.endswith(".archive") else "Change account association for")))
    return {
        "id": action_id,
        "name": {"pt": f"{pt_verb} {action_id.split('.')[0]}",
                 "en": f"{en_verb} {action_id.split('.')[0]}"},
        "description": {"pt": description,
                        "en": f"{en_verb} {action_id.split('.')[0]} in the inventory."},
        "result": {"pt": "Resultado da operação no inventário.",
                   "en": "Inventory operation result."},
        "version": "1.0.0", "parameters": parameters,
        "capability": capability, "scope": scope, "resource_type": resource_type,
        "risk": risk, "effect": "write", "confirmation_required": True,
        "operation": operation,
        "oauth_scope": {"create": "mcp:write", "update": "mcp:write",
                        "write": "mcp:write", "execute": "mcp:execute",
                        "delete": "mcp:delete", "admin": "mcp:admin"}[operation],
        "service": "servers-manager.inventory", "result_schema": result_schema,
    }


_MUTATION_RESULT = _object({
    "resource": _object({
        "local_id": _string(64, minimum=1),
        "resource_type": _string(32, minimum=1, enum=RESOURCE_TYPES),
        "name": _string(160), "status": _string(32), "environment": _string(32),
        "category": _string(80),
        "local_outbox_state": _string(16, enum=("pending", "synced", "unknown")),
        "registry_resource_id": _string(128),
    }, ("local_id", "resource_type", "name", "status", "environment", "category", "local_outbox_state")),
    "replayed": {"type": "boolean"},
}, ("resource", "replayed"))

_APPLICATION_CREATE_RESULT = _object({
    "resource": _MUTATION_RESULT["properties"]["resource"],
    "effects": _object({
        "audit": _string(16, minimum=1, enum=("synced", "pending", "uncertain")),
        "registry": _string(16, minimum=1, enum=("synced", "pending", "uncertain")),
    }, ("audit", "registry")),
    "replayed": {"type": "boolean"},
    "operation_state": _string(16, minimum=1, enum=("completed", "uncertain")),
}, ("resource", "effects", "replayed", "operation_state"))

_ACCOUNT_EDGE_RESULT = _object({
    "resource_id": _string(128, minimum=1),
    "edge_id": _string(128, minimum=1),
    "edge_revision": {"type": "integer", "minimum": 1},
    "reason_code": _string(32, minimum=1,
                            enum=("attached", "already_associated")),
}, ("resource_id", "edge_id", "edge_revision", "reason_code"))


def mutation_action_declarations():
    """Return candidate declarations. These are deliberately absent in manifest."""
    actions = []
    for kind, fields in _FIELDS.items():
        capability = "servers-manager:inventory.write"
        parents = dict(_CREATE_PARENTS.get(kind, {}))
        if kind == "directory":
            parents["site_refs"] = _array(_ref("site"))
            parents["document_root_refs"] = _array(_ref("site"))
        if kind == "database":
            parents["site_refs"] = _array(_ref("site"))
        create_props = {field: (_ref(resource_type) if isinstance(resource_type, str) else resource_type)
                        for field, resource_type in parents.items()}
        create_props["fields"] = _object(fields, ("name",))
        create_required = ["fields"]
        if kind == "site":
            create_required.append("hosting_ref")
        if kind == "database":
            create_required.append("database_service_ref")
        create_result = (_APPLICATION_CREATE_RESULT
                         if kind in {"server", "database_service"} else _MUTATION_RESULT)
        actions.append(_action(f"{kind}.create", f"Criar {kind} no inventário.",
            _object(create_props, create_required), create_result,
            capability=capability, risk="medium"))

        target = _ref(kind)
        update_props = {"resource_ref": target, "fields": _object(fields)}
        update_props.update({field: _ref(resource_type) for field, resource_type in
                             _UPDATE_PARENTS.get(kind, {}).items()})
        if kind == "directory":
            update_props["site_refs"] = _array(_ref("site"))
            update_props["document_root_refs"] = _array(_ref("site"))
        if kind == "database":
            update_props["site_refs"] = _array(_ref("site"))
        actions.append(_action(f"{kind}.update", f"Atualizar {kind} no inventário.",
            _object(update_props, ("resource_ref", "fields")), _MUTATION_RESULT,
            capability=capability, operation="update", risk="high"))
        actions.append(_action(f"{kind}.archive", f"Arquivar {kind} e pedir revogação Registry.",
            _object({"resource_ref": target}, ("resource_ref",)), _MUTATION_RESULT,
            capability="servers-manager:inventory.archive", operation="admin", risk="critical"))
        actions.append(_action(f"{kind}.associate_account",
            f"Associar a conta selecionada a {kind}; as associações existentes serão preservadas. A remoção não está disponível.",
            _object({"resource_ref": target,
                     "associated": {"type": "boolean", "enum": [True]}},
                    ("resource_ref", "associated")), _ACCOUNT_EDGE_RESULT,
            capability="servers-manager:inventory.associate", operation="admin", risk="critical",
            scope="resource", resource_type=kind))
    return actions


_LIST_METHODS = {
    "server": "list_servers", "virtual_machine": "list_instances",
    "container": "list_instances", "hosting": "list_hostings", "site": "list_sites",
    "directory": "list_directories", "database_service": "list_database_services",
    "database": "list_databases",
}


def _row(store, kind, ident):
    rows = getattr(store, _LIST_METHODS[kind])()
    return next((row for row in rows if row.get("id") == ident
                 and (kind not in {"virtual_machine", "container"} or row.get("kind") == kind)), None)


def _local_for_ref(store, kind, reference, account_id):
    ident = store.local_id_for_registry_ref(kind, reference, account_id)
    if ident is None:
        raise InventoryActionDenied("resource_not_available")
    row = _row(store, kind, ident)
    if row is None:
        raise InventoryActionDenied("resource_not_available")
    if account_id not in row.get("accounts", ()):
        raise InventoryActionDenied("resource_not_available")
    return ident, row


def _parent(store, kind, reference, account_id):
    return _local_for_ref(store, kind, reference, account_id)[0]


def _host_from_params(store, params, account_id, *, existing=None, optional=False):
    supplied = [(field, kind, params[field]) for field, kind in _HOST_REFS.items()
                if params.get(field)]
    if not supplied and existing is not None:
        return existing["host_kind"], existing["host_id"]
    if not supplied and optional:
        return None, None
    if len(supplied) != 1:
        raise InventoryActionDenied("exactly_one_host_reference_required")
    _field, kind, reference = supplied[0]
    return kind, _parent(store, kind, reference, account_id)


def _all_associated_fields(kind, row, fields):
    data = dict(row)
    data.update(fields)
    # These are private operational values. They are retained internally so a
    # metadata edit cannot blank them, and are never projected to the caller.
    if kind == "server":
        for key in ("hostname", "ip_address", "management_port", "management_protocol",
                    "operating_system", "ssh_fingerprint"):
            data[key] = row.get(key, "")
        data["management_port"] = (str(data["management_port"])
                                    if data.get("management_port") is not None else "")
    if kind == "database_service":
        for key in ("endpoint", "port", "protocol"):
            data[key] = row.get(key)
    return data


def _handler(store, kind, verb, application=None):
    def run(*, parameters, principal, client, resource_id, idempotency_key,
            command_id=None, binding_digest=None, authorized_targets=None):
        account_id = _account(client)
        identity = getattr(principal, "identity", None)
        actor_id = getattr(identity, "subject_id", None)
        if not isinstance(actor_id, str) or not actor_id:
            raise InventoryActionDenied("authenticated_actor_required")
        action_id = f"{kind}.{verb if verb != 'associate' else 'associate_account'}"

        if verb == "associate":
            if application is None:
                raise InventoryActionDenied("resource_account_edge_command_unavailable")
            if (set(parameters) != {"resource_ref", "associated"}
                    or parameters.get("associated") is not True
                    or not isinstance(resource_id, str)
                    or parameters.get("resource_ref") != resource_id
                    or not isinstance(command_id, str)
                    or re.fullmatch(r"[A-Za-z0-9_-]{32,128}", command_id) is None
                    or not isinstance(binding_digest, str)
                    or re.fullmatch(r"[a-f0-9]{64}", binding_digest) is None
                    or authorized_targets is None):
                raise InventoryActionDenied("authorized_resource_edge_context_required")
            try:
                return application.associate_registry_account_edge(
                    action_id=f"servers-manager.{action_id}",
                    principal=principal, client=client, resource_id=resource_id,
                    command_id=command_id, binding_digest=binding_digest,
                    authorized_targets=authorized_targets)
            except InventoryValidationError as exc:
                raise InventoryActionDenied(str(exc)) from None

        if application is not None and kind == "server" and verb == "create":
            try:
                action_context = application.action_context(
                    action_id=f"servers-manager.{action_id}",
                    principal=principal, client=client,
                    capability="servers-manager:inventory.write")
                return application.create_server(identity=identity,
                    account_ids=account_id, form=dict(parameters["fields"]),
                    principal=principal, client=client,
                    idempotency_key=idempotency_key, action_context=action_context)
            except InventoryValidationError as exc:
                raise InventoryActionDenied(str(exc)) from None

        if application is not None and kind == "database_service" and verb == "create":
            try:
                action_context = application.action_context(
                    action_id=f"servers-manager.{action_id}",
                    principal=principal, client=client,
                    capability="servers-manager:inventory.write")
                host_kind, host_id = _host_from_params(
                    store, parameters, account_id, optional=True)
                return application.create_database_service(
                    identity=identity, account_ids=account_id,
                    form=dict(parameters["fields"]), host_kind=host_kind,
                    host_id=host_id, principal=principal, client=client,
                    idempotency_key=idempotency_key, action_context=action_context)
            except InventoryValidationError as exc:
                raise InventoryActionDenied(str(exc)) from None

        def mutate():
            if verb == "create":
                fields = dict(parameters["fields"])
                if kind in {"virtual_machine", "container"}:
                    host_kind, host_id = _host_from_params(store, parameters, account_id)
                    row = store.create_instance(fields, kind, host_kind, host_id, account_id)
                elif kind == "server":
                    row = store.create(fields, account_id)
                elif kind == "hosting":
                    host_kind, host_id = _host_from_params(store, parameters, account_id)
                    row = store.create_hosting(fields, host_kind, host_id, account_id)
                elif kind == "site":
                    hosting_id = _parent(store, "hosting", parameters["hosting_ref"], account_id)
                    row = store.create_site(fields, hosting_id, account_id)
                elif kind == "directory":
                    host_kind, host_id = _host_from_params(store, parameters, account_id)
                    hosting_id = (_parent(store, "hosting", parameters["hosting_ref"], account_id)
                                  if parameters.get("hosting_ref") else None)
                    sites = [_parent(store, "site", ref, account_id)
                             for ref in parameters.get("site_refs", ())]
                    roots = [_parent(store, "site", ref, account_id)
                             for ref in parameters.get("document_root_refs", ())]
                    row = store.create_directory(fields, host_kind, host_id, hosting_id,
                                                 account_id, sites, roots)
                elif kind == "database_service":
                    host_kind, host_id = _host_from_params(store, parameters, account_id, optional=True)
                    row = store.create_database_service(fields, host_kind, host_id, account_id)
                else:
                    service_id = _parent(store, "database_service", parameters["database_service_ref"], account_id)
                    sites = [_parent(store, "site", ref, account_id)
                             for ref in parameters.get("site_refs", ())]
                    row = store.create_database(fields, service_id, account_id, sites)
            else:
                reference = parameters["resource_ref"]
                ident, row = _local_for_ref(store, kind, reference, account_id)
                if verb == "archive":
                    method = {
                        "server": store.archive, "virtual_machine": store.archive_instance,
                        "container": store.archive_instance, "hosting": store.archive_hosting,
                        "site": store.archive_site, "directory": store.archive_directory,
                        "database_service": store.archive_database_service,
                        "database": store.archive_database,
                    }[kind]
                    method(ident)
                    row = _row(store, kind, ident)
                else:
                    fields = dict(parameters["fields"])
                    row = _update(store, kind, ident, row, fields, parameters,
                                  account_id=account_id, accounts=list(row.get("accounts", ())))
            if row is None:
                raise InventoryActionDenied("resource_not_available")
            row = _row(store, kind, row["id"])
            if row is None:
                raise InventoryActionDenied("resource_not_available")
            row = _row(store, kind, row["id"])
            if row is None:
                raise InventoryActionDenied("resource_not_available")
            output = _public_resource(kind, row,
                store.registry_ref_for_local(kind, row["id"], account_id))
            return {"resource": output}

        try:
            result, replayed = store.execute_idempotent_action(
                actor_id=actor_id, account_id=account_id, action_id=action_id,
                idempotency_key=idempotency_key, parameters=parameters, operation=mutate)
        except KeyError:
            raise InventoryActionDenied("resource_not_available") from None
        return {**result, "replayed": replayed}

    return run


def _update(store, kind, ident, row, fields, params, *, account_id, accounts):
    form = _all_associated_fields(kind, row, fields)
    if kind == "server":
        return store.update(ident, form, "\n".join(accounts))
    if kind in {"virtual_machine", "container"}:
        host_kind, host_id = _host_from_params(store, params, account_id,
                                              existing=row)
        return store.update_instance(ident, form, host_kind, host_id, "\n".join(accounts))
    if kind == "hosting":
        host_kind, host_id = _host_from_params(store, params, account_id,
                                              existing=row)
        return store.update_hosting(ident, form, host_kind, host_id, "\n".join(accounts))
    if kind == "site":
        hosting_id = (_parent(store, "hosting", params["hosting_ref"], account_id)
                      if params.get("hosting_ref") else row["hosting_id"])
        return store.update_site(ident, form, hosting_id, "\n".join(accounts))
    if kind == "directory":
        host_kind, host_id = _host_from_params(store, params, account_id,
                                              existing=row)
        hosting_id = (_parent(store, "hosting", params["hosting_ref"], account_id)
                      if params.get("hosting_ref") else row.get("hosting_id"))
        sites = ([_parent(store, "site", ref, account_id) for ref in params["site_refs"]]
                 if "site_refs" in params else [site["id"] for site in row.get("sites", ())])
        roots = ([_parent(store, "site", ref, account_id) for ref in params["document_root_refs"]]
                 if "document_root_refs" in params else [site["id"] for site in row.get("sites", ())
                                                          if site.get("is_document_root")])
        return store.update_directory(ident, form, host_kind, host_id, hosting_id,
                                      "\n".join(accounts), sites, roots)
    if kind == "database_service":
        host_kind, host_id = _host_from_params(store, params, account_id,
                                              existing=row, optional=True)
        return store.update_database_service(ident, form, host_kind, host_id, "\n".join(accounts))
    service_id = (_parent(store, "database_service", params["database_service_ref"], account_id)
                  if params.get("database_service_ref") else row["database_service_id"])
    sites = ([_parent(store, "site", ref, account_id) for ref in params["site_refs"]]
             if "site_refs" in params else row.get("site_ids", ()))
    return store.update_database(ident, form, service_id, "\n".join(accounts), sites)


def build_mutation_action_handlers(plugin):
    if plugin._store is None:
        raise RuntimeError("servers_manager_not_registered")
    result = {}
    application = getattr(plugin, "_application", None)
    if application is not None:
        # Mutations without shared business/application flows remain hidden.
        result["server.create"] = _handler(plugin._store, "server", "create", application)
        result["database_service.create"] = _handler(
            plugin._store, "database_service", "create", application)
        # Additive account associations are delegated only to the host-owned
        # Resource Registry command capability. Detach is not declared.
        for kind in _FIELDS:
            result[f"{kind}.associate_account"] = _handler(
                plugin._store, kind, "associate", application)
        return result
    for kind in _FIELDS:
        for verb in ("create", "update", "archive"):
            action_id = f"{kind}.{verb if verb != 'associate' else 'associate_account'}"
            result[action_id] = _handler(plugin._store, kind, verb, application)
    return result
