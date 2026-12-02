"""Read-only account-scoped assistant actions for the inventory plugin.

The host resolves the OAuth principal, permission, and account context. These
handlers never accept an account/actor selector in business parameters and
never mutate the inventory.
"""
from __future__ import annotations

from collections.abc import Mapping


RESOURCE_TYPES = (
    "server", "virtual_machine", "container", "hosting", "site",
    "directory", "database_service", "database",
)


def _string(maximum, *, minimum=0, enum=None):
    value = {"type": "string", "minLength": minimum, "maxLength": maximum}
    if enum is not None:
        value["enum"] = list(enum)
    return value


def _object(properties, required=()):
    return {"type": "object", "properties": properties,
            "required": list(required), "additionalProperties": False}


def _array(item, *, maximum=100):
    return {"type": "array", "items": item, "minItems": 0,
            "maxItems": maximum, "uniqueItems": False}


_RESOURCE_RESULT = _object({
    "local_id": _string(64, minimum=1),
    "resource_type": _string(32, minimum=1, enum=RESOURCE_TYPES),
    "name": _string(160),
    "status": _string(32),
    "environment": _string(32),
    "category": _string(80),
    "local_outbox_state": _string(16, enum=("pending", "synced", "unknown")),
    "registry_resource_id": _string(128),
}, ("local_id", "resource_type", "name", "status", "environment", "category", "local_outbox_state"))

_COUNT_RESULT = _object({
    "resource_type": _string(32, minimum=1, enum=RESOURCE_TYPES),
    "count": {"type": "integer", "minimum": 0, "maximum": 1000000},
    "active": {"type": "integer", "minimum": 0, "maximum": 1000000},
    "archived": {"type": "integer", "minimum": 0, "maximum": 1000000},
    "pending": {"type": "integer", "minimum": 0, "maximum": 1000000},
}, ("resource_type", "count", "active", "archived", "pending"))

_LIST_RESULT = _object({
    "count": {"type": "integer", "minimum": 0, "maximum": 100},
    "items": _array(_RESOURCE_RESULT),
    "truncated": {"type": "boolean"},
}, ("count", "items", "truncated"))

_LIST_PARAMETERS = _object({
    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
})

_SEARCH_PARAMETERS = _object({
    "query": _string(160),
    "resource_type": _string(32, enum=("", *RESOURCE_TYPES)),
    "status": _string(16, enum=("", "active", "inactive", "archived")),
    "environment": _string(16, enum=("", "production", "staging", "development")),
})

_TARGET_PARAMETERS = _object({
    "resource_type": _string(32, minimum=1, enum=RESOURCE_TYPES),
    "local_id": _string(32, minimum=1),
}, ("resource_type", "local_id"))

_INVENTORY_ACTIONS = (
    {
        "id": "inventory.summary",
        "name": {"pt": "Resumo do inventário", "en": "Inventory summary"},
        "description": {"pt": "Conta os recursos visíveis na conta selecionada.",
                        "en": "Counts resources visible in the selected account."},
        "result": {"pt": "Contagens por tipo e estado.",
                   "en": "Counts by resource type and state."},
        "version": "1.0.0",
        "parameters": _object({"include_archived": {"type": "boolean"}}),
        "capability": "servers-manager:inventory.read",
        "scope": "account", "resource_type": None, "risk": "low", "effect": "read",
        "confirmation_required": False, "operation": "read", "oauth_scope": "mcp:read",
        "service": "servers-manager.inventory",
        "result_schema": _object({"counts": _array(_COUNT_RESULT)}, ("counts",)),
    },
    {
        "id": "server.list",
        "name": {"pt": "Listar servidores", "en": "List servers"},
        "description": {"pt": "Lista servidores associados à conta selecionada.",
                        "en": "Lists servers associated with the selected account."},
        "result": {"pt": "Até 100 servidores com metadados mínimos.",
                   "en": "Up to 100 servers with minimal metadata."},
        "version": "1.0.0", "parameters": _LIST_PARAMETERS,
        "capability": "servers-manager:inventory.read",
        "scope": "account", "resource_type": None, "risk": "low", "effect": "read",
        "confirmation_required": False, "operation": "read", "oauth_scope": "mcp:read",
        "service": "servers-manager.inventory", "result_schema": _LIST_RESULT,
    },
    {
        "id": "hosting.list",
        "name": {"pt": "Listar alojamentos", "en": "List hosting"},
        "description": {"pt": "Lista alojamentos associados à conta selecionada.",
                        "en": "Lists hosting resources associated with the selected account."},
        "result": {"pt": "Até 100 alojamentos com metadados mínimos.",
                   "en": "Up to 100 hosting resources with minimal metadata."},
        "version": "1.0.0", "parameters": _LIST_PARAMETERS,
        "capability": "servers-manager:inventory.read",
        "scope": "account", "resource_type": None, "risk": "low", "effect": "read",
        "confirmation_required": False, "operation": "read", "oauth_scope": "mcp:read",
        "service": "servers-manager.inventory", "result_schema": _LIST_RESULT,
    },
    {
        "id": "site.list",
        "name": {"pt": "Listar sites", "en": "List sites"},
        "description": {"pt": "Lista sites associados à conta selecionada.",
                        "en": "Lists sites associated with the selected account."},
        "result": {"pt": "Até 100 sites com metadados mínimos.",
                   "en": "Up to 100 sites with minimal metadata."},
        "version": "1.0.0", "parameters": _LIST_PARAMETERS,
        "capability": "servers-manager:inventory.read",
        "scope": "account", "resource_type": None, "risk": "low", "effect": "read",
        "confirmation_required": False, "operation": "read", "oauth_scope": "mcp:read",
        "service": "servers-manager.inventory", "result_schema": _LIST_RESULT,
    },
    {
        "id": "inventory.search",
        "name": {"pt": "Pesquisar inventário", "en": "Search inventory"},
        "description": {"pt": "Pesquisa recursos autorizados na conta selecionada.",
                        "en": "Searches authorized resources in the selected account."},
        "result": {"pt": "Até 100 recursos com metadados administrativos mínimos.",
                   "en": "Up to 100 resources with minimal administrative metadata."},
        "version": "1.0.0", "parameters": _SEARCH_PARAMETERS,
        "capability": "servers-manager:inventory.read",
        "scope": "account", "resource_type": None, "risk": "low", "effect": "read",
        "confirmation_required": False, "operation": "read", "oauth_scope": "mcp:read",
        "service": "servers-manager.inventory",
        "result_schema": _object({
            "count": {"type": "integer", "minimum": 0, "maximum": 100},
            "items": _array(_RESOURCE_RESULT), "truncated": {"type": "boolean"},
        }, ("count", "items", "truncated")),
    },
    {
        "id": "resource.get",
        "name": {"pt": "Consultar recurso", "en": "Get resource"},
        "description": {"pt": "Obtém um recurso local apenas se estiver associado à conta selecionada.",
                        "en": "Gets a local resource only when associated with the selected account."},
        "result": {"pt": "Metadados mínimos; o ID indicado é local ao plugin.",
                   "en": "Minimal metadata; the supplied ID is local to the plugin."},
        "version": "1.0.0", "parameters": _TARGET_PARAMETERS,
        "capability": "servers-manager:inventory.read",
        "scope": "account", "resource_type": None, "risk": "low", "effect": "read",
        "confirmation_required": False, "operation": "read", "oauth_scope": "mcp:read",
        "service": "servers-manager.inventory",
        "result_schema": _object({"resource": _RESOURCE_RESULT}, ("resource",)),
    },
    {
        "id": "resource.relationships",
        "name": {"pt": "Relações do recurso", "en": "Resource relationships"},
        "description": {"pt": "Mostra relações de infraestrutura dentro da conta selecionada.",
                        "en": "Shows infrastructure relations within the selected account."},
        "result": {"pt": "Recurso e relações com IDs locais explicitamente identificados.",
                   "en": "Resource and relations with explicitly identified local IDs."},
        "version": "1.0.0", "parameters": _TARGET_PARAMETERS,
        "capability": "servers-manager:inventory.read",
        "scope": "account", "resource_type": None, "risk": "low", "effect": "read",
        "confirmation_required": False, "operation": "read", "oauth_scope": "mcp:read",
        "service": "servers-manager.inventory",
        "result_schema": _object({
            "resource": _RESOURCE_RESULT,
            "parents": _array(_RESOURCE_RESULT),
            "children": _array(_RESOURCE_RESULT),
        }, ("resource", "parents", "children")),
    },
)

_LIST_METHODS = {
    "server": "list_servers",
    "virtual_machine": "list_instances",
    "container": "list_instances",
    "hosting": "list_hostings",
    "site": "list_sites",
    "directory": "list_directories",
    "database_service": "list_database_services",
    "database": "list_databases",
}

_CATEGORY_FIELDS = {
    "server": "server_type",
    "virtual_machine": "kind",
    "container": "kind",
    "hosting": "hosting_type",
    "site": "application_type",
    "directory": "directory_type",
    "database_service": "engine",
    "database": "database_engine",
}


class InventoryActionDenied(RuntimeError):
    """The selected account/resource is not available in the action context."""


def _account(client):
    account_id = getattr(client, "access_account_id", None)
    if not isinstance(account_id, str) or not account_id:
        raise InventoryActionDenied("account_context_required")
    return account_id


def _rows(store, account_id, application=None, action_context=None):
    if application is not None:
        return application.inventory_for_account(account_id,
                                                 action_context=action_context)
    result = {}
    for kind, method_name in _LIST_METHODS.items():
        scoped_method = f"{method_name}_for_account"
        if kind in {"virtual_machine", "container"}:
            values = getattr(store, scoped_method)(account_id, kind=kind)
        else:
            values = getattr(store, scoped_method)(account_id)
        result[kind] = values
    return result


def _category(kind, row):
    key = _CATEGORY_FIELDS.get(kind)
    value = row.get(key) if key else None
    return str(value)[:80] if value not in (None, "") else ""


def _public_resource(kind, row, registry_resource_id=None):
    """Return a bounded inventory projection, omitting paths and host details."""
    status = row.get("status", row.get("administrative_status", "unknown"))
    environment = row.get("environment", "")
    name = row.get("name", "")
    ident = row.get("id", "")
    if not all(isinstance(value, str) for value in (status, environment, name, ident)):
        raise InventoryActionDenied("inventory_projection_invalid")
    result = {
        "local_id": ident,
        "resource_type": kind,
        "name": name[:160],
        "status": status[:32],
        "environment": environment[:32],
        "category": _category(kind, row),
        # This is the plugin's local outbox state, not effective Registry state.
        "local_outbox_state": str(row.get("registry_sync", "unknown"))[:16],
    }
    if isinstance(registry_resource_id, str) and registry_resource_id:
        result["registry_resource_id"] = registry_resource_id[:128]
    return result


def _project(store, account_id, kind, row):
    return _public_resource(kind, row, store.registry_ref_for_local(kind, row["id"], account_id))


def action_declarations():
    """Return read declarations; the host enforces Superadmin grants for this plugin."""
    import copy
    return copy.deepcopy(list(_INVENTORY_ACTIONS))


def _matching(rows, kind, local_id):
    values = rows.get(kind, ())
    return next((row for row in values if row.get("id") == local_id), None)


def _related(rows, kind, row, project):
    """Build navigable local-ID edges from the plugin's already-loaded rows."""
    parents = []
    children = []

    host_kind, host_id = row.get("host_kind"), row.get("host_id")
    if host_kind and host_id:
        parent_kind = host_kind if host_kind == "server" else None
        if parent_kind is None:
            candidate = _matching(rows, "virtual_machine", host_id)
            if candidate:
                parent_kind = "virtual_machine"
            else:
                candidate = _matching(rows, "container", host_id)
                if candidate:
                    parent_kind = "container"
        else:
            candidate = _matching(rows, parent_kind, host_id)
        if parent_kind and candidate:
            parents.append(project(parent_kind, candidate))

    for field, parent_kind in (("hosting_id", "hosting"),
                               ("database_service_id", "database_service")):
        parent_id = row.get(field)
        candidate = _matching(rows, parent_kind, parent_id) if parent_id else None
        if candidate:
            parents.append(project(parent_kind, candidate))

    def add_children(child_kind, predicate):
        for child in rows.get(child_kind, ()):
            if predicate(child):
                children.append(project(child_kind, child))

    if kind in {"server", "virtual_machine", "container"}:
        add_children("virtual_machine", lambda child: child.get("host_kind") == kind
                     and child.get("host_id") == row.get("id"))
        add_children("container", lambda child: child.get("host_kind") == kind
                     and child.get("host_id") == row.get("id"))
        add_children("hosting", lambda child: child.get("host_kind") == kind
                     and child.get("host_id") == row.get("id"))
        add_children("directory", lambda child: child.get("host_kind") == kind
                     and child.get("host_id") == row.get("id"))
        add_children("database_service", lambda child: child.get("host_kind") == kind
                     and child.get("host_id") == row.get("id"))
    elif kind == "hosting":
        add_children("site", lambda child: child.get("hosting_id") == row.get("id"))
        add_children("directory", lambda child: child.get("hosting_id") == row.get("id"))
    elif kind == "site":
        add_children("directory", lambda child: row.get("id") in child.get("site_ids", ()))
        add_children("database", lambda child: row.get("id") in child.get("site_ids", ()))
    elif kind == "database_service":
        add_children("database", lambda child: child.get("database_service_id") == row.get("id"))
    elif kind == "directory":
        for site in rows.get("site", ()):
            if site.get("id") in row.get("site_ids", ()):
                parents.append(project("site", site))
    elif kind == "database":
        for site in rows.get("site", ()):
            if site.get("id") in row.get("site_ids", ()):
                parents.append(project("site", site))

    # Store helpers may expose derived arrays with labels; de-duplicate edges
    # by local reference so one relation cannot inflate or leak the result.
    def unique(items):
        seen, result = set(), []
        for item in items:
            key = (item["resource_type"], item["local_id"])
            if key not in seen:
                seen.add(key)
                result.append(item)
        return result[:100]

    return unique(parents), unique(children)


def build_read_action_handlers(plugin):
    """Return the declared read-only handlers; no web or Core internals used."""
    if plugin._store is None:
        raise RuntimeError("servers_manager_not_registered")
    store = plugin._store
    application = getattr(plugin, "_application", None)

    def scoped_account(action_id, principal, client):
        account_id = _account(client)
        action_context = None
        if application is not None:
            action_context = application.action_context(
                action_id=f"servers-manager.{action_id}",
                principal=principal, client=client,
                capability="servers-manager:inventory.read")
            application.validate_accounts(account_id, action_context=action_context)
        return account_id, action_context

    def summary(*, parameters, principal, client, resource_id, idempotency_key):
        account_id, action_context = scoped_account("inventory.summary", principal, client)
        inventory = _rows(store, account_id, application, action_context)
        include_archived = parameters.get("include_archived", False)
        counts = []
        for kind in RESOURCE_TYPES:
            visible = [row for row in inventory[kind]
                       if include_archived or row.get("status") != "archived"]
            counts.append({
                "resource_type": kind,
                "count": len(visible),
                "active": sum(row.get("status") == "active" for row in visible),
                "archived": sum(row.get("status") == "archived" for row in inventory[kind]),
                "pending": sum(row.get("registry_sync") == "pending" for row in visible),
            })
        return {"counts": counts}

    def list_kind(kind, action_id, parameters, principal, client):
        account_id, action_context = scoped_account(action_id, principal, client)
        rows = (application.list_resources(kind, account_id=account_id)
                if application is not None else
                _rows(store, account_id, application, action_context)[kind])
        matches = [_project(store, account_id, kind, row) for row in rows]
        matches.sort(key=lambda item: (item["name"].casefold(), item["local_id"]))
        limit = parameters.get("limit", 100)
        items = matches[:limit]
        return {"count": len(items), "items": items, "truncated": len(matches) > limit}

    def servers(*, parameters, principal, client, resource_id, idempotency_key):
        return list_kind("server", "server.list", parameters, principal, client)

    def hostings(*, parameters, principal, client, resource_id, idempotency_key):
        return list_kind("hosting", "hosting.list", parameters, principal, client)

    def sites(*, parameters, principal, client, resource_id, idempotency_key):
        return list_kind("site", "site.list", parameters, principal, client)

    def search(*, parameters, principal, client, resource_id, idempotency_key):
        account_id, action_context = scoped_account("inventory.search", principal, client)
        inventory = _rows(store, account_id, application, action_context)
        query = str(parameters.get("query", "")).strip().casefold()
        selected_kind = parameters.get("resource_type", "")
        selected_status = parameters.get("status", "")
        selected_environment = parameters.get("environment", "")
        matches = []
        for kind in RESOURCE_TYPES:
            if selected_kind and kind != selected_kind:
                continue
            for row in inventory[kind]:
                if selected_status and row.get("status") != selected_status:
                    continue
                if selected_environment and row.get("environment") != selected_environment:
                    continue
                safe = _project(store, account_id, kind, row)
                if query and query not in " ".join(str(safe[key]) for key in
                        ("local_id", "resource_type", "name", "status", "environment", "category")).casefold():
                    continue
                matches.append(safe)
        matches.sort(key=lambda item: (item["resource_type"], item["name"].casefold(), item["local_id"]))
        page = matches[:100]
        return {"count": len(page), "items": page, "truncated": len(matches) > 100}

    def get_resource(*, parameters, principal, client, resource_id, idempotency_key):
        account_id, action_context = scoped_account("resource.get", principal, client)
        kind, local_id = parameters["resource_type"], parameters["local_id"]
        row = _matching(_rows(store, account_id, application, action_context), kind, local_id)
        if row is None:
            # Do not distinguish a missing resource from a resource in another account.
            raise InventoryActionDenied("resource_not_available")
        return {"resource": _project(store, account_id, kind, row)}

    def relationships(*, parameters, principal, client, resource_id, idempotency_key):
        account_id, action_context = scoped_account("resource.relationships", principal, client)
        kind, local_id = parameters["resource_type"], parameters["local_id"]
        inventory = _rows(store, account_id, application, action_context)
        row = _matching(inventory, kind, local_id)
        if row is None:
            raise InventoryActionDenied("resource_not_available")
        project = lambda related_kind, related_row: _project(store, account_id, related_kind, related_row)
        parents, children = _related(inventory, kind, row, project)
        return {"resource": _project(store, account_id, kind, row),
                "parents": parents, "children": children}

    return {
        "inventory.summary": summary,
        "server.list": servers,
        "hosting.list": hostings,
        "site.list": sites,
        "inventory.search": search,
        "resource.get": get_resource,
        "resource.relationships": relationships,
    }
