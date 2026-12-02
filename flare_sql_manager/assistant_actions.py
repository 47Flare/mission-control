"""Host-mediated SQL Manager actions; declarations are candidates until approved.

No account, server or SQL connection details are accepted as authority from the
action arguments. All reads and writes go through the same SqlManagerService
used by the Web routes and the Core-injected SQL/Resource Registry ports.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import json
import re

from .audit import SqlAuditUnavailable, emit_sql_event
from .policy import validate_identifier, validate_privileges
from .registry import DatabaseRegistry
from .service import SqlManagerService


_ACTIONS = (
    ("database.inventory", "sql-manager:view"),
    ("database.associate", "sql-manager:manage"),
    ("database.list", "sql-manager:view"),
    ("database.detail", "sql-manager:view"),
    ("database.create", "sql-manager:manage"),
    ("user.list", "sql-manager:view"),
    ("database.privileges.list", "sql-manager:view"),
    ("database.privileges.set", "sql-manager:sql-write"),
    ("database.privileges.revoke", "sql-manager:sql-write"),
    ("database.delete", "sql-manager:delete"),
    ("user.delete", "sql-manager:delete"),
)


class SqlManagerActionService:
    """Resolve host context and canonical Registry references per invocation."""

    def __init__(self, plugin_context):
        self._context = plugin_context

    def handlers(self):
        return {action_id: self._handler(action_id) for action_id, _ in _ACTIONS}

    def _handler(self, action_id):
        if action_id == "database.associate":
            return self._associate_handler()
        def invoke(*, parameters, principal, client, resource_id, idempotency_key):
            if (not isinstance(idempotency_key, str)
                    or re.fullmatch(r"[A-Za-z0-9_-]{16,128}", idempotency_key) is None):
                raise ValueError("idempotency_key_required")
            return self.execute(action_id, parameters, principal=principal,
                                client=client, resource_id=resource_id,
                                idempotency_key=idempotency_key)
        return invoke

    @staticmethod
    def _associate_handler():
        """Apply only the Core-minted, one-shot account-edge capability.

        The handler deliberately accepts no destination/account identifiers and
        never calls the SQL provider or mutates database contents. Core injects
        the capability only after binding both targets and the confirmed action.
        """
        def invoke(*, parameters, principal, client, resource_id, idempotency_key,
                   resource_account_edge_command=None):
            if (not isinstance(parameters, Mapping)
                    or set(parameters) != {"database_ref"}
                    or parameters.get("database_ref") != resource_id
                    or not isinstance(resource_id, str)
                    or not callable(getattr(resource_account_edge_command, "apply", None))):
                raise PermissionError("resource_account_edge_capability_unavailable")
            receipt = resource_account_edge_command.apply()
            if (not isinstance(receipt, Mapping)
                    or set(receipt) != {"status"}
                    or receipt.get("status") not in {"associated", "already_associated"}):
                raise RuntimeError("resource_account_edge_receipt_invalid")
            return {"status": receipt["status"]}
        return invoke

    def execute(self, action_id, parameters, *, principal, client, resource_id,
                idempotency_key):
        account_id = self._account_id(principal, client)
        permission = dict(_ACTIONS).get(action_id)
        if permission is None:
            raise ValueError("unknown_sql_manager_action")
        self._authorize_action_context(action_id, permission, principal, client,
                                       account_id, resource_id)
        # Use the same capability revalidated by the action broker when asking
        # the Registry to resolve the service and resource. Entitlement reads
        # have their own separately authorized permission below.
        registry = self._registry(permission, principal, client, account_id)

        if action_id == "database.inventory":
            # MCP account-scoped inventory is served exclusively from existing
            # canonical Registry references. It must not reconcile with SQL or
            # enumerate provider databases as a side effect of discovery.
            limit = parameters.get("limit", 100)
            if type(limit) is not int or not 1 <= limit <= 100:
                raise ValueError("resource_registry_limit_out_of_range")
            rows = registry.discover_registered(permission=permission, limit=limit)
            return {"databases": [self._inventory_result(row) for row in rows],
                    "truncated": len(rows) >= limit}

        if action_id == "user.list":
            return self._list_users(account_id, principal, permission, parameters)
        if action_id == "database.create":
            if getattr(getattr(principal, "identity", None), "role", None) == "superadmin":
                raise PermissionError("superadmin_database_create_not_supported")
            name = validate_identifier(parameters.get("name"), kind="database")
            manager = self._manager_for_account(account_id)
            self._apply_entitlement_quota(manager, "databases")

            def create_and_register():
                result = manager.create_database(name)
                try:
                    resource = registry.register(result)
                except Exception:
                    self._audit("sql_manager.assistant_database_create", "uncertain",
                                required=True, operation_completed=True)
                    raise RuntimeError("database_created_registry_sync_required") from None
                self._audit("sql_manager.assistant_database_create", "created",
                            resource.id, required=True, operation_completed=True)
                return {"status": "created", "database_name": name,
                        "database_ref": resource.id, "revision": resource.revision}

            return self._run_mutation(
                manager, action_id, idempotency_key, None, {"name": name},
                create_and_register)

        if action_id in {"database.list", "database.detail", "database.privileges.list",
                         "database.privileges.set", "database.privileges.revoke",
                         "database.delete"}:
            record, name, server_id = self._database(
                registry, account_id, permission, parameters, resource_id)
            manager = self._manager(account_id, server_id)
            if action_id == "database.list":
                # The Core broker enumerates candidate resource IDs and
                # applies the active-account/resource policy before discovery.
                # Return one Registry summary per selected canonical resource.
                return self._database_result(record)
            if action_id == "database.detail":
                result = self._resource_read(
                    principal, client, account_id, record,
                    lambda: manager.get_database_metadata(name), resource_id)
                return {
                    "database_name": name,
                    "table_count": result["table_count"],
                    "bytes_used": result["bytes_used"],
                    "usage_measurable": result["usage_measurable"],
                }
            if action_id == "database.privileges.list":
                username = validate_identifier(parameters.get("username"), kind="user")
                result = self._resource_read(
                    principal, client, account_id, record,
                    lambda: manager.get_database_privileges(username, name), resource_id)
                return {"username": username,
                        "privileges": sorted(result.get("privileges", ())) }
            if action_id == "database.privileges.set":
                username = validate_identifier(parameters.get("username"), kind="user")
                privileges = validate_privileges(parameters.get("privileges"))
                return self._resource_write(
                    principal, client, account_id, record, manager, action_id,
                    idempotency_key,
                    lambda: manager.set_database_privileges(username, name, privileges),
                    resource_id,
                    {"database_ref": resource_id, "username": username,
                     "privileges": list(privileges)})
            if action_id == "database.privileges.revoke":
                username = validate_identifier(parameters.get("username"), kind="user")
                return self._resource_write(
                    principal, client, account_id, record, manager, action_id,
                    idempotency_key,
                    lambda: manager.revoke_database_access(username, name), resource_id,
                    {"database_ref": resource_id, "username": username})
            if action_id == "database.delete":
                if getattr(getattr(principal, "identity", None), "role", None) == "superadmin":
                    raise PermissionError("superadmin_database_delete_not_supported")
                confirm_name = parameters.get("confirm_name")
                if confirm_name != name:
                    raise ValueError("explicit_name_confirmation_required")
                def delete_and_invalidate():
                    try:
                        result = manager.delete_database(name, confirm_name=confirm_name)
                    except SqlAuditUnavailable as exc:
                        if exc.operation_completed:
                            registry.invalidate(record)
                        raise
                    registry.invalidate(record)
                    self._audit("sql_manager.assistant_database_delete", "deleted",
                                resource_id, required=True, operation_completed=True)
                    return {"status": "deleted", "database_name": result["name"]}

                return self._run_mutation(manager, action_id, idempotency_key,
                                          resource_id,
                                          {"database_ref": resource_id,
                                           "confirm_name": confirm_name},
                                          delete_and_invalidate)

        if action_id == "user.delete":
            if getattr(getattr(principal, "identity", None), "role", None) == "superadmin":
                raise PermissionError("superadmin_user_delete_not_supported")
            username = validate_identifier(parameters.get("username"), kind="user")
            if parameters.get("confirm_username") != username:
                raise ValueError("explicit_username_confirmation_required")
            manager = self._manager_for_account(account_id)
            def delete_user():
                result = manager.delete_user(username)
                self._audit("sql_manager.assistant_user_delete", "deleted",
                            required=True, operation_completed=True)
                return {"status": "deleted", "username": result.get("username", username)}
            return self._run_mutation(
                manager, action_id, idempotency_key, None,
                {"username": username, "confirm_username": username}, delete_user)

        raise ValueError("unknown_sql_manager_action")

    def _authorize_action_context(self, action_id, permission, principal, client,
                                  account_id, resource_id):
        services = getattr(self._context, "services", None)
        action_context = getattr(services, "assistant_action_context", None)
        identity = getattr(principal, "identity", None)
        if action_context is None:
            # Core's current PluginManager/OAuth contract authorizes the exact
            # action before dispatch and supplies the selected ClientContext.
            # Resource Registry then independently revalidates service/resource
            # ownership. Keep compatibility with hosts that additionally expose
            # the richer AssistantActionContext, but do not require that
            # unpublished extension to make the official broker path usable.
            role = getattr(identity, "role", None)
            scopes = getattr(principal, "oauth_scopes", None)
            expected_scope = ("mcp:admin" if action_id == "database.associate"
                else "mcp:delete" if permission == "sql-manager:delete"
                else "mcp:write" if permission in {
                    "sql-manager:manage", "sql-manager:sql-write"}
                else "mcp:read")
            if (getattr(identity, "authenticated", False) is not True
                    or role not in {"client", "superadmin"}
                    or client is None
                    or getattr(client, "access_account_id", None) != account_id
                    or not isinstance(scopes, (set, frozenset, tuple, list))
                    or expected_scope not in scopes
                    or (role == "client"
                        and getattr(identity, "account_id", None) not in (None, account_id))
                    or (role == "superadmin"
                        and getattr(client, "delegated", False) is not True)):
                raise PermissionError("assistant_action_context_unavailable")
            return
        if (getattr(action_context, "plugin_id", None) != "sql-manager"
                or getattr(action_context, "action_id", None) != f"sql-manager.{action_id}"
                or getattr(action_context, "service_key", None) != "sql-manager.sql"
                or getattr(action_context, "capability", None) != permission
                or getattr(action_context, "client", None) != client
                or getattr(action_context, "identity", None) is None
                or getattr(action_context.identity, "authenticated", False) is not True
                or getattr(action_context.identity, "subject_id", None)
                    != getattr(identity, "subject_id", None)
                or getattr(action_context.identity, "role", None)
                    != getattr(identity, "role", None)
                or getattr(action_context, "service_id", None) is None
                or not callable(getattr(action_context, "authorize", None))
                or not callable(getattr(action_context, "authorize_permission", None))):
            raise PermissionError("assistant_action_context_unavailable")
        refs = set(getattr(action_context, "resource_refs", ()))
        account_ref = ("account", account_id)
        if account_ref not in refs:
            raise PermissionError("assistant_action_account_context_mismatch")
        resource_type = "database" if resource_id is not None else "account"
        target_id = resource_id if resource_id is not None else account_id
        if (resource_id is not None and (resource_type, resource_id) not in refs):
            raise PermissionError("assistant_action_resource_context_mismatch")
        try:
            permission_allowed = action_context.authorize_permission(
                permission, action_context.service_id)
            # This import is deliberately inside the invocation path: the plugin
            # remains importable outside Core, while the host SDK object is
            # required to authorize an actual action invocation.
            from core.contracts import AuthorizationRequest
            decision = action_context.authorize(AuthorizationRequest(
                identity=action_context.identity, permission=permission,
                client=client, resource_id=target_id,
                resource_type=resource_type))
        except Exception:
            raise PermissionError("assistant_action_revalidation_unavailable") from None
        if permission_allowed is not True or getattr(decision, "allowed", False) is not True:
            raise PermissionError("assistant_action_revalidation_denied")

    def _account_id(self, principal, client):
        identity = getattr(principal, "identity", None)
        account_id = getattr(client, "access_account_id", None)
        if (identity is None or getattr(identity, "authenticated", False) is not True
                or not isinstance(account_id, str) or not account_id):
            raise PermissionError("active_account_context_required")
        if (getattr(identity, "role", None) == "client"
                and getattr(identity, "account_id", None) not in (None, account_id)):
            raise PermissionError("active_account_context_mismatch")
        return account_id

    def _registry(self, permission, principal, client, account_id):
        is_admin = getattr(getattr(principal, "identity", None), "role", None) == "superadmin"
        registry = DatabaseRegistry.from_context(
            self._context, permission=permission,
            admin_context=client if is_admin else None,
            client_context=client)
        if registry is None or registry._account_id != account_id:
            raise PermissionError("sql_service_or_registry_not_authorized")
        return registry

    def _database(self, registry, account_id, permission, parameters, resource_id):
        database_ref = parameters.get("database_ref")
        if (not isinstance(resource_id, str) or not resource_id
                or database_ref != resource_id):
            raise PermissionError("database_resource_reference_mismatch")
        record = registry.get(resource_id, permission=permission)
        if (record.account_id != account_id or record.type != "database"
                or record.service_id != registry._service_id
                or record.status != "active"):
            raise PermissionError("database_resource_not_authorized")
        metadata = record.metadata
        name = validate_identifier(metadata.get("database_name"), kind="database")
        server_id = metadata.get("server_id")
        if not isinstance(server_id, str) or not server_id:
            raise PermissionError("database_server_not_authorized")
        return record, name, server_id

    def _server_ids(self, account_id):
        port = self._port()
        enumerate_servers = getattr(port, "server_ids_for_account", None)
        if callable(enumerate_servers):
            ids = tuple(enumerate_servers(account_id))
        else:
            adapter_factory = getattr(port, "for_account", None)
            if not callable(adapter_factory):
                raise RuntimeError("sql_adapter_unavailable")
            adapter = adapter_factory(account_id)
            config = getattr(adapter, "config", None)
            server_id = getattr(config, "server_id", getattr(adapter, "server_id", None))
            ids = (server_id,) if isinstance(server_id, str) and server_id else ()
        if (not ids or len(ids) != len(set(ids))
                or any(not isinstance(item, str) or not item for item in ids)):
            raise RuntimeError("sql_server_selection_unavailable")
        return ids

    def _manager(self, account_id, server_id):
        if server_id not in self._server_ids(account_id):
            raise PermissionError("database_server_not_authorized")
        port = self._port()
        factory = getattr(port, "for_server", None)
        if callable(factory):
            adapter = factory(account_id, server_id)
        else:
            ids = self._server_ids(account_id)
            factory = getattr(port, "for_account", None)
            if len(ids) != 1 or not callable(factory):
                raise RuntimeError("sql_adapter_unavailable")
            adapter = factory(account_id)
        config = getattr(adapter, "config", None)
        resolved = getattr(config, "server_id", getattr(adapter, "server_id", None))
        resolved_account = getattr(adapter, "account_id", None)
        if resolved is not None and resolved != server_id:
            raise PermissionError("sql_server_selection_mismatch")
        if resolved_account is not None and resolved_account != account_id:
            raise PermissionError("sql_account_selection_mismatch")
        return SqlManagerService(adapter, audit=getattr(self._context.services, "audit", None))

    def _manager_for_account(self, account_id):
        server_ids = self._server_ids(account_id)
        if len(server_ids) != 1:
            raise RuntimeError("sql_server_selection_required")
        return self._manager(account_id, server_ids[0])

    def _apply_entitlement_quota(self, manager, kind):
        ports = getattr(self._context.services, "plugin_ports", {})
        entitlements = ports.get("core.service_entitlements") if isinstance(ports, Mapping) else None
        read_limits = getattr(entitlements, "limits_for_service", None)
        if not callable(read_limits):
            raise RuntimeError("service_entitlement_unavailable")
        limits = read_limits("sql-manager.sql", permission="sql-manager:view")
        entry = limits.get(kind) if isinstance(limits, Mapping) else None
        limit = (entry.get("value") if isinstance(entry, Mapping)
                 and entry.get("unit") == "count" else None)
        if type(limit) is not int or limit < 0:
            raise RuntimeError("service_entitlement_limit_unavailable")
        adapter = manager._adapter
        config = getattr(adapter, "config", None)
        if config is None:
            raise RuntimeError("sql_provider_quota_unenforceable")
        provider_limit = getattr(config, "max_databases" if kind == "databases"
                                 else "max_sql_users", None)
        if provider_limit is not None:
            if type(provider_limit) is not int or provider_limit < 0:
                raise RuntimeError("sql_provider_quota_invalid")
            limit = min(limit, provider_limit)
        try:
            adapter.config = replace(
                config,
                **({"max_databases": limit} if kind == "databases"
                   else {"max_sql_users": limit}))
        except Exception:
            raise RuntimeError("sql_provider_quota_unenforceable") from None
        return limit

    @staticmethod
    def _run_mutation(manager, action_id, idempotency_key, resource_id,
                      parameters, operation):
        executor = getattr(manager._adapter, "execute_assistant_action_once", None)
        if not callable(executor):
            # Existing MariaDB adapters do not yet provide an operation
            # receipt/outbox atomic with this action. Never run a write anyway.
            raise RuntimeError("sql_action_receipt_unavailable")
        canonical = json.dumps({
            "action_id": action_id, "resource_id": resource_id,
            "parameters": parameters,
        }, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
        request_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        receipt = executor(
            idempotency_key=idempotency_key, action_id=action_id,
            resource_id=resource_id, request_hash=request_hash, operation=operation)
        if (not isinstance(receipt, Mapping) or set(receipt) != {"result", "replayed"}
                or type(receipt["replayed"]) is not bool):
            raise RuntimeError("sql_action_receipt_invalid")
        return receipt["result"]

    @staticmethod
    def _inventory_result(record):
        result = {
            "database_ref": record.get("id"),
            "database_name": record.get("name"),
            "server_id": record.get("server_id"),
            "state": record.get("status"),
            "revision": int(record.get("revision", 0)),
            "usage_measurable": record.get("usage_measurable") is True,
        }
        if type(record.get("bytes_used")) is int and record["bytes_used"] >= 0:
            result["bytes_used"] = record["bytes_used"]
        return result

    @staticmethod
    def _database_result(record):
        if isinstance(record, Mapping):
            result = {
                "database_name": record.get("name"),
                "state": record.get("status"),
                "revision": int(record.get("revision", 0)),
                "usage_measurable": record.get("usage_measurable") is True,
            }
            if type(record.get("bytes_used")) is int and record["bytes_used"] >= 0:
                result["bytes_used"] = record["bytes_used"]
            return result
        metadata = record.metadata
        result = {
            "database_name": metadata.get("database_name"),
            "state": record.status,
            "revision": int(record.revision),
            "usage_measurable": metadata.get("usage_measurable") is True,
        }
        if type(metadata.get("bytes_used")) is int and metadata["bytes_used"] >= 0:
            result["bytes_used"] = metadata["bytes_used"]
        return result

    def _list_users(self, account_id, principal, permission, parameters):
        if getattr(getattr(principal, "identity", None), "role", None) == "superadmin":
            raise PermissionError("superadmin_user_inventory_not_supported")
        prefix = parameters.get("name_prefix")
        if prefix is not None:
            prefix = validate_identifier(prefix, kind="user")
        users = {}
        for server_id in self._server_ids(account_id):
            for row in self._manager(account_id, server_id).list_users():
                username = validate_identifier(row.get("username"), kind="user")
                if prefix and not username.startswith(prefix):
                    continue
                users[username] = True
        result = sorted(users)
        limit = parameters.get("limit", 100)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("list_limit_out_of_range")
        return {"users": result[:limit], "truncated": len(result) > limit}

    def _resource_write(self, principal, client, account_id, record, manager,
                        action_id, idempotency_key, callback, resource_id,
                        parameters):
        # AssistantActionBroker has just revalidated the exact action grant,
        # account, resource, operation, and (for Superadmin) OAuth family.
        # The Registry and SQL adapter are rechecked here immediately before
        # this effect; do not issue a second session-bound authorization.
        def mutate_and_audit():
            result = callback()
            self._audit("sql_manager.assistant_resource_write", "updated", resource_id,
                        required=True, operation_completed=True)
            return result
        result = self._run_mutation(manager, action_id, idempotency_key,
                                    resource_id, parameters, mutate_and_audit)
        return {"status": "updated", "database_name": record.metadata["database_name"],
                "username": result.get("username") if isinstance(result, Mapping) else None}

    def _resource_read(self, principal, client, account_id, record, callback, resource_id):
        # The broker has revalidated the resource authorization immediately
        # before this handler; Registry ownership/state is rechecked in _database.
        return callback()

    def _port(self):
        ports = getattr(self._context.services, "plugin_ports", {})
        port = ports.get("sql-manager.sql") if isinstance(ports, Mapping) else None
        if port is None:
            raise RuntimeError("sql_adapter_unavailable")
        return port

    def _audit(self, event, result, resource_id=None, *, required=False,
               operation_completed=False):
        return emit_sql_event(
            getattr(self._context.services, "audit", None), event, result,
            resource_id=resource_id,
            resource_type="database" if resource_id else None,
            service="sql-manager.sql", required=required,
            operation_completed=operation_completed)


def register_actions(context):
    """Register only manifest-declared actions; host approval remains decisive."""
    service = SqlManagerActionService(context)
    for action_id, _permission in _ACTIONS:
        context.register_assistant_action(action_id, service._handler(action_id))

