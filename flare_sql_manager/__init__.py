"""SQL Manager plugin. It contains no credentials and opens no connections itself."""

from importlib.resources import files
from collections.abc import Mapping
from dataclasses import replace
from flask import Blueprint, abort, jsonify, redirect, render_template, request, session, url_for

from .policy import validate_identifier
from .service import SqlManagerService
from .registry import DatabaseRegistry
from .errors import MariaDBError
from .admin_authorization import (AdminResourceAuthorizationError,
                                  authorized_resource_operation)
from .audit import SqlAuditUnavailable, emit_sql_event
from .customer_storage import (SERVICE_KEY as CUSTOMER_STORAGE_SERVICE_KEY,
                               assigned_storage_bytes, record_database_measurement,
                               record_unavailable)
from .assistant_actions import register_actions as register_sql_assistant_actions


class SqlManagerPlugin:
    def register(self, context):
        # The write permission is a separate Gateway capability. It is not
        # implied by view/manage/delete and must be registered so the Core's
        # approved permission catalog can authorize synthetic E2E write leases.
        context.add_permission("sql-manager:sql-write")
        register_sql_assistant_actions(context)

        def body():
            value = request.get_json(silent=True)
            if isinstance(value, dict):
                return value
            return request.form.to_dict() if request.form else {}

        bp = Blueprint("flare_sql_manager", __name__, root_path=str(files(__package__)),
                       template_folder="templates", static_folder="static",
                       static_url_path="/sql-manager/static")

        @bp.app_context_processor
        def sql_manager_core_preferences():
            provider = getattr(context, "preferences", None)
            if provider is None:
                return {"sql_core_preferences": None, "sql_global_language": "pt"}
            try:
                snapshot = provider.current()
                locale = "en" if getattr(snapshot, "language", None) == "en" else "pt"
                return {"sql_core_preferences": {
                    "language": snapshot.language,
                    "language_preference": snapshot.language_preference,
                    "theme": snapshot.theme,
                }, "sql_global_language": locale}
            except Exception:
                return {"sql_core_preferences": None, "sql_global_language": "pt"}

        def cleanup_expired_signon_leases():
            port = getattr(context.services, "plugin_ports", {}).get("sql-manager.signon")
            cleanup = getattr(port, "cleanup_expired", None)
            if callable(cleanup):
                try:
                    cleanup(limit=100)
                except Exception:
                    _audit(context, "sql_manager.signon_cleanup", "retry")

        register_periodic = getattr(context, "register_periodic_task", None)
        if callable(register_periodic):
            register_periodic("signon_lease_cleanup", cleanup_expired_signon_leases)

        def host_port():
            return getattr(context.services, "plugin_ports", {}).get("sql-manager.sql")

        def customer_storage_assignment(permission, admin_context=None):
            """Resolve only the service's explicitly assigned storage limit."""
            ports = getattr(context.services, "plugin_ports", {})
            entitlements = ports.get("core.service_entitlements")
            read_limits = getattr(entitlements, "limits_for_service", None)
            if not callable(read_limits):
                return None
            try:
                kwargs = {"permission": permission}
                if admin_context is not None:
                    kwargs["context"] = admin_context
                limits = read_limits(CUSTOMER_STORAGE_SERVICE_KEY, **kwargs)
            except Exception:
                return None
            return assigned_storage_bytes(limits)

        def customer_storage_port():
            return getattr(context.services, "plugin_ports", {}).get("core.customer_storage")

        def report_storage_measurement(record, metadata, *, account_id,
                                       assigned_bytes=None):
            """Report only an active Registry row in the currently selected account."""
            if (not isinstance(record, Mapping)
                    or record.get("account_id") != account_id
                    or record.get("status") != "active"):
                return False
            resource_id = record.get("id")
            port = customer_storage_port()
            if not isinstance(resource_id, str) or port is None:
                return False
            value = metadata.get("bytes_used") if isinstance(metadata, Mapping) else None
            measurable = (isinstance(metadata, Mapping)
                          and metadata.get("usage_measurable") is True
                          and type(value) is int and value >= 0)
            try:
                if measurable:
                    return record_database_measurement(
                        port, resource_id=resource_id, usage_bytes=value,
                        assigned_bytes=assigned_bytes)
                return record_unavailable(port, resource_id=resource_id,
                                          assigned_bytes=assigned_bytes)
            except Exception:
                # Storage reporting is optional and must not turn an authorized
                # SQL read into a false success or expose host/provider details.
                audit = getattr(context.services, "audit", None)
                emit_sql_event(
                    audit, "sql_manager.storage_measurement", "unavailable",
                    resource_id=resource_id, resource_type="database",
                    service=CUSTOMER_STORAGE_SERVICE_KEY,
                    state="unavailable", reason_code="provider_unavailable")
                return False

        def selected_admin_context():
            """Resolve the selected account afresh for each superadmin request."""
            current = identity()
            if current is None or getattr(current, "role", None) != "superadmin":
                return None
            requested_id = request.args.get("account_id")
            if request.method != "GET":
                requested_id = body().get("account_id") or requested_id
            if not isinstance(requested_id, str) or not requested_id:
                return None
            return resolve_admin_context(requested_id)

        def resolve_admin_context(requested_id):
            ports = getattr(context.services, "plugin_ports", {})
            directory = ports.get("core.account_directory")
            resolver = ports.get("core.account_context")
            list_active = getattr(directory, "list_active", None)
            if not callable(list_active) or not callable(resolver):
                return None
            try:
                active = any(isinstance(row, Mapping) and row.get("id") == requested_id
                             for row in list_active())
                resolved = resolver(requested_id) if active else None
            except Exception:
                return None
            if (resolved is None
                    or getattr(resolved, "access_account_id", None) != requested_id):
                return None
            return resolved

        def identity():
            resolver = getattr(context.services, "identity", None)
            current = getattr(resolver, "current_identity", None)
            try:
                return current() if callable(current) else None
            except Exception:
                return None

        def superadmin_account_page():
            """Show an explicit account picker; never infer a tenant for admins."""
            ports = getattr(context.services, "plugin_ports", {})
            directory = ports.get("core.account_directory")
            resolver = ports.get("core.account_context")
            list_active = getattr(directory, "list_active", None)
            if not callable(list_active) or not callable(resolver):
                return render_template(
                    "sql_manager_account_selection.html", accounts=(),
                    selected_account=None, error="account_context_unavailable",
                    service_associated=False,
                    csrf=session.get("_core_csrf_token", "")), 503
            try:
                accounts = tuple(list_active())
            except Exception:
                return render_template(
                    "sql_manager_account_selection.html", accounts=(),
                    selected_account=None, error="account_directory_unavailable",
                    service_associated=False,
                    csrf=session.get("_core_csrf_token", "")), 503
            requested_id = request.args.get("account_id")
            selected = None
            associated = False
            error = None
            databases = ()
            if requested_id:
                selected = next((row for row in accounts
                                 if isinstance(row, Mapping)
                                 and row.get("id") == requested_id), None)
                if selected is None:
                    abort(404)
                try:
                    resolved = resolver(requested_id)
                except Exception:
                    resolved = None
                if resolved is None or getattr(resolved, "access_account_id", None) != requested_id:
                    abort(404)
                resources = getattr(context.services, "resources", None)
                own_services = getattr(resources, "own_services", None)
                if not callable(own_services):
                    error = "resource_registry_context_selection_unavailable"
                else:
                    try:
                        associated = any(
                            item.get("service_key") == "sql-manager.sql"
                            and item.get("status") == "active"
                            for item in own_services(context=resolved,
                                                     permission="sql-manager:view"))
                    except Exception:
                        error = "resource_registry_context_selection_unavailable"
                if not error and not associated:
                    error = "sql_manager_service_not_active"
                if associated and not error:
                    registry = DatabaseRegistry.from_context(
                        context, permission="sql-manager:view", admin_context=resolved)
                    if registry is None:
                        error = "resource_registry_unavailable"
                    else:
                        try:
                            databases = registry.discover(permission="sql-manager:view")
                        except Exception:
                            error = "resource_registry_unavailable"
            return render_template(
                "sql_manager_account_selection.html", accounts=accounts,
                selected_account=selected, error=error,
                service_associated=associated,
                databases=databases,
                csrf=session.get("_core_csrf_token", ""))

        @bp.before_request
        def reject_unscoped_superadmin_operations():
            current = identity()
            if current is None or getattr(current, "role", None) != "superadmin":
                return None
            if request.endpoint in {
                    "flare_sql_manager.index", "flare_sql_manager.dashboard",
                    "flare_sql_manager.admin", "flare_sql_manager.static",
                    "flare_sql_manager.superadmin_database_list",
                    "flare_sql_manager.admin_database"}:
                return None
            if selected_admin_context() is None:
                return jsonify({"error": "superadmin_account_context_required"}), 403
            if request.method != "GET" and request.endpoint != "flare_sql_manager.admin_database":
                return jsonify({"error": "superadmin_registry_write_not_supported"}), 403
            return None

        def active_account_id():
            admin_context = selected_admin_context()
            if admin_context is not None:
                return getattr(admin_context, "access_account_id", None)
            if getattr(identity(), "role", None) == "superadmin":
                return None
            resolver = getattr(context.services, "client_context", None)
            client = resolver() if callable(resolver) else None
            return getattr(client, "access_account_id", None) if client is not None else None

        def server_ids(port=None, account_id=None):
            port = port or host_port()
            account_id = account_id or active_account_id()
            if port is None or not account_id:
                return ()
            enumerate_servers = getattr(port, "server_ids_for_account", None)
            if callable(enumerate_servers):
                try:
                    ids = tuple(enumerate_servers(account_id))
                    if ids and len(ids) == len(set(ids)) and all(
                            isinstance(item, str) and item for item in ids):
                        return ids
                except Exception:
                    return ()
                return ()
            resolver = getattr(port, "for_account", None)
            try:
                adapter = resolver(account_id) if callable(resolver) else port
                config = getattr(adapter, "config", None)
                server_id = getattr(config, "server_id", getattr(adapter, "server_id", None))
                return (server_id,) if isinstance(server_id, str) and server_id else ()
            except Exception:
                return ()

        def service(server_id=None, *, permission="sql-manager:view", quota_kind=None,
                    show_quotas=False):
            try:
                port = host_port()
                admin_context = selected_admin_context()
                account_id = (getattr(admin_context, "access_account_id", None)
                              if admin_context is not None else active_account_id())
                if port is None or not account_id:
                    return None
                if getattr(identity(), "role", None) == "superadmin":
                    if admin_context is None:
                        return None
                    registry_view = getattr(context.services, "resources", None)
                    own_services = getattr(registry_view, "own_services", None)
                    if not callable(own_services):
                        return None
                    try:
                        associated = any(
                            item.get("service_key") == "sql-manager.sql"
                            and item.get("status") == "active"
                            for item in own_services(context=admin_context,
                                                     permission=permission))
                    except Exception:
                        return None
                    if not associated:
                        return None
                available = server_ids(port, account_id)
                selected = (server_id or request.args.get("server_id")
                            or body().get("server_id"))
                if selected is None and len(available) == 1:
                    selected = available[0]
                if not isinstance(selected, str) or selected not in available:
                    return None
                server_factory = getattr(port, "for_server", None)
                adapter_factory = getattr(port, "for_account", None)
                if callable(server_factory):
                    adapter = server_factory(account_id, selected)
                elif len(available) == 1 and callable(adapter_factory):
                    adapter = adapter_factory(account_id)
                elif not callable(adapter_factory):
                    adapter = port
                else:
                    return None
                adapter_server_id = getattr(getattr(adapter, "config", None), "server_id",
                                             getattr(adapter, "server_id", None))
                if adapter_server_id is not None and adapter_server_id != selected:
                    return None
                config = getattr(adapter, "config", None)
                if config is not None and (show_quotas or quota_kind):
                    entitlements = getattr(context.services, "plugin_ports", {}).get(
                        "core.service_entitlements")
                    limits = None
                    read_limits = getattr(entitlements, "limits_for_service", None)
                    if callable(read_limits):
                        try:
                            kwargs = {"permission": permission}
                            if admin_context is not None:
                                kwargs["context"] = admin_context
                            limits = read_limits("sql-manager.sql", **kwargs)
                        except Exception:
                            limits = None
                    database_limit = _effective_quota(
                        limits, "databases", config.max_databases)
                    user_limit = _effective_quota(
                        limits, "sql_users", config.max_sql_users)
                    adapter.config = replace(
                        config, max_databases=database_limit,
                        max_sql_users=user_limit)
                    if quota_kind == "databases" and database_limit is None:
                        raise MariaDBError("database_quota_unavailable")
                    if quota_kind == "sql_users" and user_limit is None:
                        raise MariaDBError("sql_user_quota_unavailable")
                return SqlManagerService(adapter, audit=context.services.audit)
            except MariaDBError:
                raise
            except Exception:
                return None

        def adapter_server_id(adapter):
            config = getattr(adapter, "config", None)
            return getattr(config, "server_id", getattr(adapter, "server_id", None))

        def authorize_database(manager, database):
            registry = DatabaseRegistry.from_context(
                context, permission=("sql-manager:view" if request.method == "GET"
                                     else "sql-manager:manage"),
                admin_context=selected_admin_context())
            if registry is None:
                return False
            records = registry.reconcile(
                manager.list_databases(),
                permission=("sql-manager:view" if request.method == "GET"
                            else "sql-manager:manage"),
                server_id=adapter_server_id(manager._adapter))
            return any(record["name"] == database
                       and record["server_id"] == adapter_server_id(manager._adapter)
                       for record in records)

        @bp.post("/sql-manager/admin/database")
        def admin_database():
            if getattr(identity(), "role", None) != "superadmin":
                abort(404)
            data = body()
            account_id, resource_id = data.get("account_id"), data.get("resource_id")
            admin_context = resolve_admin_context(account_id) if isinstance(account_id, str) else None
            if admin_context is None or selected_admin_context() is None:
                return jsonify({"error": "admin_account_context_required"}), 403
            registry = DatabaseRegistry.from_context(
                context, permission="sql-manager:view", admin_context=admin_context)
            if registry is None:
                return jsonify({"error": "resource_registry_unavailable"}), 503
            try:
                resource = registry.get(resource_id, permission="sql-manager:view")
                server_id = resource.metadata.get("server_id")
                database = validate_identifier(resource.metadata.get("database_name"), kind="database")
                manager = service(server_id, permission="sql-manager:view")
                if manager is None or adapter_server_id(manager._adapter) != server_id:
                    return jsonify({"error": "sql_adapter_unavailable"}), 503
                operation = data.get("operation", "view")
                if operation == "view":
                    with authorized_resource_operation(
                            context, account_id=account_id, resource_id=resource_id,
                            operation="view", permission="sql-manager:view",
                            audit=lambda event, result, rid: _audit(
                                context, event, result, rid, required=True,
                                audit_context=admin_context)) as check:
                        check()
                        users = []
                        for user in manager._adapter.list_sql_users():
                            username = user.get("username") if isinstance(user, Mapping) else None
                            if isinstance(username, str):
                                check()
                                grants = manager.get_database_privileges(username, database).get("privileges", [])
                                if grants:
                                    users.append({"username": username, "privileges": sorted(grants)})
                        reader = getattr(manager._adapter, "get_database_metadata", None)
                        check()
                        metadata = reader(database) if callable(reader) else {}
                        check()
                        report_storage_measurement(
                            {"id": resource.id, "account_id": resource.account_id,
                             "status": resource.status},
                            metadata, account_id=account_id,
                            assigned_bytes=customer_storage_assignment(
                                "sql-manager:view", admin_context))
                    provider = host_port()
                    ready = getattr(provider, "application_gateway_target_ready", None)
                    can_open = can_write = False
                    if callable(ready):
                        try:
                            can_open = ready(target_id="sql-manager.database", account_id=account_id,
                                             server_id=server_id, resource_id=resource_id) is True
                            can_write = can_open and ready(
                                target_id="sql-manager.database.write", account_id=account_id,
                                server_id=server_id, resource_id=resource_id,
                                permission="sql-manager:sql-write") is True
                        except Exception:
                            can_open = can_write = False
                    can_manage = can_delete = False
                    try:
                        with authorized_resource_operation(
                                context, account_id=account_id, resource_id=resource_id,
                                operation="manage", permission="sql-manager:manage",
                                audit=lambda event, result, rid: _audit(
                                    context, event, result, rid, required=True,
                                    audit_context=admin_context)):
                            can_manage = True
                    except AdminResourceAuthorizationError:
                        pass
                    try:
                        with authorized_resource_operation(
                                context, account_id=account_id, resource_id=resource_id,
                                operation="delete", permission="sql-manager:delete",
                                audit=lambda event, result, rid: _audit(
                                    context, event, result, rid, required=True,
                                    audit_context=admin_context)):
                            can_delete = True
                    except AdminResourceAuthorizationError:
                        pass
                    if can_write:
                        try:
                            with authorized_resource_operation(
                                    context, account_id=account_id, resource_id=resource_id,
                                    operation="sql-write", permission="sql-manager:sql-write",
                                    audit=lambda event, result, rid: _audit(
                                        context, event, result, rid, required=True,
                                        audit_context=admin_context)):
                                can_write = True
                        except AdminResourceAuthorizationError:
                            can_write = False
                    account_name = account_id
                    try:
                        directory = context.services.plugin_ports.get("core.account_directory")
                        rows = directory.list_active()
                        account_name = next((row.get("name", account_id) for row in rows
                                             if isinstance(row, Mapping)
                                             and row.get("id") == account_id), account_id)
                    except Exception:
                        pass
                    return render_template(
                        "sql_manager_admin_database.html", account_id=account_id,
                        account_name=account_name, database={"id": resource.id, "name": database,
                        "server_id": server_id, "metadata": metadata if isinstance(metadata, Mapping) else {}},
                        users=users, can_open=can_open, can_write=can_write,
                        can_manage=can_manage, can_delete=can_delete,
                        csrf=session.get("_core_csrf_token", ""))
                if operation == "delete":
                    if data.get("confirm_name") != database:
                        return jsonify({"error": "explicit_name_confirmation_required"}), 400
                    _audit(context, "sql_manager.admin_database_delete", "pending", resource_id,
                           required=True, audit_context=admin_context)
                    with authorized_resource_operation(
                            context, account_id=account_id, resource_id=resource_id,
                            operation="delete", permission="sql-manager:delete",
                            audit=lambda event, result, rid: _audit(
                                context, event, result, rid, required=True,
                                audit_context=admin_context)) as check:
                        check()
                        try:
                            manager.delete_database(database, confirm_name=database)
                        except SqlAuditUnavailable as exc:
                            # The SQL DDL may have committed even though its
                            # completion event was unavailable. Keep Registry
                            # state aligned with the completed operation.
                            if exc.operation_completed:
                                registry.invalidate(resource, administrative_authorized=True)
                            raise
                        check()
                        registry.invalidate(resource, administrative_authorized=True)
                    _audit(context, "sql_manager.admin_database_delete", "success", resource_id,
                           required=True, operation_completed=True, audit_context=admin_context)
                    return redirect(url_for("flare_sql_manager.index", account_id=account_id,
                                            message="admin_database_deleted"), code=303)
                if operation == "manage":
                    username = validate_identifier(data.get("username"), kind="user")
                    action = data.get("action")
                    if action not in {"grant", "replace", "revoke"}:
                        return jsonify({"error": "admin_operation_not_allowed"}), 400
                    privileges = data.get("privileges")
                    if isinstance(privileges, str):
                        privileges = [item.strip() for item in privileges.split(",") if item.strip()]
                    _audit(context, "sql_manager.admin_database_privileges", "pending", resource_id,
                           required=True, audit_context=admin_context)
                    with authorized_resource_operation(
                            context, account_id=account_id, resource_id=resource_id,
                            operation="manage", permission="sql-manager:manage",
                            audit=lambda event, result, rid: _audit(
                                context, event, result, rid, required=True,
                                audit_context=admin_context)) as check:
                        check()
                        if action == "revoke":
                            result = manager.revoke_database_access(username, database)
                        elif action == "replace":
                            result = manager.set_database_privileges(username, database, privileges)
                        else:
                            result = manager.grant_database_access(username, database, privileges)
                    _audit(context, "sql_manager.admin_database_privileges", "success", resource_id,
                           required=True, operation_completed=True, audit_context=admin_context)
                    return redirect(url_for("flare_sql_manager.index", account_id=account_id,
                                            message="admin_privileges_updated"), code=303)
                return jsonify({"error": "admin_operation_not_allowed"}), 403
            except PermissionError:
                return jsonify({"error": "database_resource_not_authorized"}), 404
            except AdminResourceAuthorizationError as exc:
                denied_status = 503 if "unavailable" in exc.code else 403
                try:
                    _audit(context, "sql_manager.admin_resource_operation", "denied", resource_id,
                           authorization_stage=exc.stage,
                           authorization_code=exc.code, required=True,
                           audit_context=admin_context)
                except SqlAuditUnavailable:
                    return jsonify({"error": "audit_unavailable"}), 503
                return jsonify({"error": "admin_operation_unavailable" if denied_status == 503
                                else "admin_operation_denied",
                                "diagnostic": {"stage": exc.stage, "code": exc.code}}), denied_status
            except SqlAuditUnavailable as exc:
                error = ("operation_completed_audit_unavailable" if exc.operation_completed
                         else "audit_unavailable")
                return jsonify({"error": error}), 503
            except (ValueError, MariaDBError) as exc:
                return jsonify({"error": getattr(exc, "code", str(exc))}), 400
            except Exception:
                try:
                    _audit(context, "sql_manager.admin_resource_operation", "uncertain",
                           resource_id, required=True, operation_completed=True,
                           audit_context=admin_context)
                except SqlAuditUnavailable:
                    return jsonify({"error": "operation_completed_audit_unavailable"}), 503
                return jsonify({"error": "sql_operation_failed"}), 503

        @bp.get("/sql-manager")
        def index():
            if getattr(identity(), "role", None) == "superadmin":
                return superadmin_account_page()
            return dashboard()

        @bp.get("/sql-manager/api/admin/databases")
        def superadmin_database_list():
            if getattr(identity(), "role", None) != "superadmin":
                abort(404)
            admin_context = selected_admin_context()
            if admin_context is None:
                return jsonify({"error": "admin_account_context_required"}), 403
            registry = DatabaseRegistry.from_context(
                context, permission="sql-manager:view", admin_context=admin_context)
            if registry is None:
                return jsonify({"error": "resource_registry_unavailable"}), 503
            try:
                records = registry.discover(permission="sql-manager:view")
            except Exception:
                return jsonify({"error": "resource_registry_unavailable"}), 503
            return jsonify({"account_id": admin_context.access_account_id,
                            "databases": records})

        @bp.get("/sql-manager/api/registry/databases")
        def registry_database_list():
            """List registered references only; never interrogate MariaDB."""
            current = identity()
            is_admin = getattr(current, "role", None) == "superadmin"
            admin_context = selected_admin_context() if is_admin else None
            if is_admin and admin_context is None:
                return jsonify({"error": "admin_account_context_required"}), 403
            if not is_admin and not _can(context, "sql-manager:view"):
                return jsonify({"error": "permission_denied"}), 403
            registry = DatabaseRegistry.from_context(
                context, permission="sql-manager:view", admin_context=admin_context)
            if registry is None:
                return jsonify({"error": "resource_registry_unavailable"}), 503
            try:
                records = registry.discover_registered(permission="sql-manager:view")
            except Exception:
                _audit(context, "sql_manager.registry_inventory", "failed")
                return jsonify({"error": "resource_registry_unavailable"}), 503
            _audit(context, "sql_manager.registry_inventory", "succeeded")
            return jsonify({"account_id": registry._account_id,
                            "service_id": registry._service_id,
                            "databases": records})

        @bp.get("/sql-manager/api/databases")
        def database_list():
            if getattr(identity(), "role", None) == "superadmin" and selected_admin_context() is None:
                return jsonify({"error": "admin_account_context_required"}), 403
            if getattr(identity(), "role", None) == "superadmin":
                registry = DatabaseRegistry.from_context(
                    context, permission="sql-manager:view",
                    admin_context=selected_admin_context())
                if registry is None:
                    return jsonify({"error": "resource_registry_unavailable"}), 503
                try:
                    return jsonify({
                        "plugin": "sql-manager",
                        "account_id": active_account_id(),
                        "databases": registry.discover(permission="sql-manager:view"),
                    })
                except Exception:
                    return jsonify({"error": "resource_registry_unavailable"}), 503
            manager = service()
            registry = DatabaseRegistry.from_context(
                context, permission="sql-manager:view",
                admin_context=selected_admin_context())
            if manager is None or registry is None:
                return jsonify({"error": "sql_adapter_unavailable"}), 503
            try:
                records = registry.reconcile(manager.list_databases(),
                                             permission="sql-manager:view",
                                             server_id=adapter_server_id(manager._adapter))
            except Exception:
                _audit(context, "sql_manager.registry_reconcile", "failed")
                return jsonify({"error": "resource_registry_unavailable"}), 503
            _audit(context, "sql_manager.database_list", "succeeded")
            return jsonify({"plugin": "sql-manager", "server_id": adapter_server_id(manager._adapter),
                            "databases": records})

        @bp.get("/sql-manager/ui")
        def dashboard():
            if getattr(identity(), "role", None) == "superadmin":
                account_id = request.args.get("account_id")
                if account_id and selected_admin_context() is None:
                    return jsonify({"error": "admin_account_context_required"}), 403
                return superadmin_account_page()
            manager = service(permission="sql-manager:view", show_quotas=True)
            registry = DatabaseRegistry.from_context(
                context, permission="sql-manager:view",
                admin_context=selected_admin_context())
            if manager is None or registry is None:
                abort(503)
            try:
                data = manager.overview()
                records = registry.reconcile(data["databases"],
                                             permission="sql-manager:view",
                                             server_id=adapter_server_id(manager._adapter))
                details = {item["name"]: item for item in data["databases"]}
                assigned_bytes = customer_storage_assignment("sql-manager:view")
                account_id = active_account_id()
                for record in records:
                    detail = details.get(record["name"])
                    if record.get("server_id") != adapter_server_id(manager._adapter):
                        continue
                    report_storage_measurement(
                        record, detail, account_id=account_id,
                        assigned_bytes=assigned_bytes)
                data["databases"] = [
                    {**record, "table_count": details[record["name"]]["table_count"]}
                    for record in records
                ]
            except Exception:
                abort(503)
            can_open_phpmyadmin = set()
            can_open_phpmyadmin_write = set()
            if getattr(identity(), "role", None) == "client":
                account_id = active_account_id()
                provider = host_port()
                gateway_ready = getattr(provider, "application_gateway_target_ready", None)
                if callable(gateway_ready) and isinstance(account_id, str) and account_id:
                    for record in data["databases"]:
                        if (record.get("account_id") != account_id
                                or record.get("status") != "active"):
                            continue
                        try:
                            current = gateway_ready(
                                target_id="sql-manager.database",
                                account_id=account_id,
                                server_id=record["server_id"],
                                resource_id=record["id"])
                            if current is not True:
                                continue
                            write_ready = False
                            if _can(context, "sql-manager:sql-write"):
                                write_ready = gateway_ready(
                                    target_id="sql-manager.database.write",
                                    account_id=account_id,
                                    server_id=record["server_id"],
                                    resource_id=record["id"],
                                    permission="sql-manager:sql-write")
                            for sql_user in data["users"]:
                                grants = manager.get_database_privileges(
                                    sql_user["username"], record["name"])["privileges"]
                                if set(grants) & {"SELECT", "SHOW VIEW"}:
                                    can_open_phpmyadmin.add(record["id"])
                                if (write_ready is True and
                                        set(grants) & {"INSERT", "UPDATE", "DELETE", "CREATE",
                                                       "ALTER", "DROP", "INDEX"}):
                                    can_open_phpmyadmin_write.add(record["id"])
                        except Exception:
                            # The optional gateway path is fail closed; the SQL
                            # Manager remains usable without phpMyAdmin.
                            continue
            return render_template("sql_manager.html", data=data,
                                  can_admin=_can(context, "sql-manager:admin"),
                                  is_client=getattr(identity(), "role", None) == "client",
                                  can_manage=(getattr(identity(), "role", None) == "client"
                                              and _can(context, "sql-manager:manage")),
                                  can_delete=(getattr(identity(), "role", None) == "client"
                                              and _can(context, "sql-manager:delete")),
                                  available_servers=server_ids(),
                                  selected_server_id=data["server_id"],
                                  selected_account=request.args.get("account_id"),
                                  active_account_id=active_account_id(),
                                  can_open_phpmyadmin=can_open_phpmyadmin,
                                  can_open_phpmyadmin_write=can_open_phpmyadmin_write,
                                  csrf=session.get("_core_csrf_token", ""),
                                  message=request.args.get("message", ""))

        @bp.get("/sql-manager/admin")
        def admin():
            if getattr(identity(), "role", None) == "superadmin":
                account_id = request.args.get("account_id")
                if account_id and selected_admin_context() is None:
                    abort(403)
                return superadmin_account_page()
            manager = service(permission="sql-manager:admin", show_quotas=True)
            if manager is None:
                abort(503)
            return render_template("sql_manager_admin.html",
                                   server_id=adapter_server_id(manager._adapter) or "unavailable",
                                   database_limit=getattr(getattr(manager._adapter, "config", None),
                                                          "max_databases", None),
                                   user_limit=getattr(getattr(manager._adapter, "config", None),
                                                      "max_sql_users", None),
                                   available_servers=server_ids(),
                                   selected_server_id=adapter_server_id(manager._adapter) or "unavailable",
                                   selected_account=request.args.get("account_id"),
                                   diagnostic=None,
                                   csrf=session.get("_core_csrf_token", ""))

        @bp.post("/sql-manager/admin/diagnostic")
        def diagnostic():
            if getattr(identity(), "role", None) == "superadmin" and selected_admin_context() is None:
                return jsonify({"error": "admin_account_context_required"}), 403
            if getattr(identity(), "role", None) == "superadmin":
                return jsonify({"error": "superadmin_sql_operation_not_authorized_by_registry_v1"}), 403
            manager = service(body().get("server_id"),
                              permission="sql-manager:admin")
            if manager is None:
                abort(503)
            try:
                result = manager.test_connection()
                return jsonify({"status": "ok", "server_id": result["server_id"],
                                "tls_version": result.get("tls_version"),
                                "tls_cipher": result.get("tls_cipher")})
            except Exception as exc:
                code = getattr(exc, "code", "sql_connection_failed")
                return jsonify({"status": "failed", "error": code}), 503

        @bp.post("/sql-manager/databases")
        def create_database():
            body_data = body()
            if getattr(identity(), "role", None) == "superadmin" and selected_admin_context() is None:
                return jsonify({"error": "admin_account_context_required"}), 403
            if getattr(identity(), "role", None) == "superadmin":
                return jsonify({"error": "superadmin_registry_write_not_supported"}), 403
            try:
                name = validate_identifier(body_data.get("name"), kind="database")
                manager = service(body_data.get("server_id"),
                                  permission="sql-manager:manage",
                                  quota_kind="databases")
                registry = DatabaseRegistry.from_context(
                    context, permission="sql-manager:manage",
                    admin_context=selected_admin_context())
                if manager is None or registry is None:
                    raise RuntimeError("SQL adapter unavailable")
                result = manager.create_database(name)
                resource = registry.register(result)
                _audit(context, "sql_manager.database_registry_registered", "created",
                       resource.id, required=True, operation_completed=True)
                return jsonify({"id": resource.id, "name": name,
                                "status": resource.status,
                                "revision": resource.revision}), 201
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            except SqlAuditUnavailable as exc:
                error = ("operation_completed_audit_unavailable" if exc.operation_completed
                         else "audit_unavailable")
                return jsonify({"error": error}), 503
            except MariaDBError as exc:
                return jsonify({"error": exc.code}), 503
            except RuntimeError:
                return jsonify({"error": "sql_adapter_unavailable"}), 503
            except Exception:
                # SQL may already have committed; a registry failure is uncertain
                # and must be reconciled, never retried blindly.
                try:
                    _audit(context, "sql_manager.database_create", "uncertain", required=True,
                           operation_completed=True)
                except SqlAuditUnavailable:
                    return jsonify({"error": "operation_completed_audit_unavailable"}), 503
                return jsonify({"error": "database_created_registry_sync_required"}), 503

        @bp.post("/sql-manager/databases/delete")
        def delete_database():
            body_data = body()
            if getattr(identity(), "role", None) == "superadmin" and selected_admin_context() is None:
                return jsonify({"error": "admin_account_context_required"}), 403
            if getattr(identity(), "role", None) == "superadmin":
                return jsonify({"error": "superadmin_registry_write_not_supported"}), 403
            try:
                resource_id = body_data.get("resource_id")
                if not isinstance(resource_id, str) or not resource_id:
                    return jsonify({"error": "resource_id_required"}), 400
                manager = service(body_data.get("server_id"),
                                  permission="sql-manager:delete")
                registry = DatabaseRegistry.from_context(
                    context, permission="sql-manager:delete",
                    admin_context=selected_admin_context())
                if registry is None or manager is None:
                    raise RuntimeError("SQL adapter unavailable")
                try:
                    resource = registry.get(resource_id, permission="sql-manager:delete")
                except PermissionError:
                    return jsonify({"error": "database_resource_not_authorized"}), 404
                if resource is None:
                    return jsonify({"error": "database_resource_not_authorized"}), 404
                if resource.metadata.get("server_id") != adapter_server_id(manager._adapter):
                    return jsonify({"error": "database_resource_not_authorized"}), 404
                name = validate_identifier(resource.metadata.get("database_name"), kind="database")
                if body_data.get("confirm_name") != name:
                    return jsonify({"error": "explicit_name_confirmation_required"}), 400
                try:
                    manager.delete_database(name, confirm_name=body_data.get("confirm_name"))
                except SqlAuditUnavailable as exc:
                    if exc.operation_completed:
                        registry.invalidate(resource)
                    raise
                registry.invalidate(resource)
                _audit(context, "sql_manager.database_registry_invalidated", "deleted",
                       resource.id, required=True, operation_completed=True)
                return jsonify({"status": "deleted", "id": resource.id})
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            except SqlAuditUnavailable as exc:
                error = ("operation_completed_audit_unavailable" if exc.operation_completed
                         else "audit_unavailable")
                return jsonify({"error": error}), 503
            except MariaDBError as exc:
                # MariaDBError subclasses RuntimeError, so this must precede
                # the generic adapter-unavailable branch. Keep the backend's
                # stable, sanitized operation code visible to the caller.
                return jsonify({"error": exc.code}), 503
            except RuntimeError:
                return jsonify({"error": "sql_adapter_unavailable"}), 503
            except Exception:
                try:
                    _audit(context, "sql_manager.database_delete", "uncertain", required=True,
                           operation_completed=True)
                except SqlAuditUnavailable:
                    return jsonify({"error": "operation_completed_audit_unavailable"}), 503
                return jsonify({"error": "database_operation_registry_sync_required"}), 503

        @bp.post("/sql-manager/users")
        def create_user():
            data = body()
            if getattr(identity(), "role", None) == "superadmin" and selected_admin_context() is None:
                return jsonify({"error": "admin_account_context_required"}), 403
            if getattr(identity(), "role", None) == "superadmin":
                return jsonify({"error": "superadmin_sql_operation_not_authorized_by_registry_v1"}), 403
            try:
                manager = service(data.get("server_id"),
                                  permission="sql-manager:manage",
                                  quota_kind="sql_users")
                if manager is None:
                    raise RuntimeError("SQL adapter unavailable")
                result = manager.create_user(data.get("username"), data.get("password"))
                return jsonify(result), 201
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            except SqlAuditUnavailable as exc:
                error = ("operation_completed_audit_unavailable" if exc.operation_completed
                         else "audit_unavailable")
                return jsonify({"error": error}), 503
            except MariaDBError as exc:
                return jsonify({"error": exc.code}), 503
            except RuntimeError:
                return jsonify({"error": "sql_adapter_unavailable"}), 503
            except Exception as exc:
                return jsonify({"error": getattr(exc, "code", "sql_operation_failed")}), 400

        @bp.get("/sql-manager/users")
        def list_users():
            if getattr(identity(), "role", None) == "superadmin" and selected_admin_context() is None:
                abort(403)
            if getattr(identity(), "role", None) == "superadmin":
                return jsonify({"error": "superadmin_sql_operation_not_authorized_by_registry_v1"}), 403
            manager = service(request.args.get("server_id"),
                              permission="sql-manager:view")
            if manager is None:
                abort(503)
            try:
                return jsonify({"users": manager.list_users()})
            except Exception:
                abort(503)

        @bp.post("/sql-manager/users/password")
        def rotate_password():
            data = body()
            if getattr(identity(), "role", None) == "superadmin" and selected_admin_context() is None:
                return jsonify({"error": "admin_account_context_required"}), 403
            if getattr(identity(), "role", None) == "superadmin":
                return jsonify({"error": "superadmin_sql_operation_not_authorized_by_registry_v1"}), 403
            try:
                manager = service(data.get("server_id"),
                                  permission="sql-manager:manage")
                if manager is None:
                    raise RuntimeError("SQL adapter unavailable")
                return jsonify(manager.rotate_user_password(
                    data.get("username"), data.get("password")))
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            except SqlAuditUnavailable as exc:
                error = ("operation_completed_audit_unavailable" if exc.operation_completed
                         else "audit_unavailable")
                return jsonify({"error": error}), 503
            except Exception as exc:
                return jsonify({"error": getattr(exc, "code", "sql_operation_failed")}), 400

        @bp.post("/sql-manager/users/delete")
        def delete_user():
            data = body()
            if getattr(identity(), "role", None) == "superadmin" and selected_admin_context() is None:
                return jsonify({"error": "admin_account_context_required"}), 403
            if getattr(identity(), "role", None) == "superadmin":
                return jsonify({"error": "superadmin_sql_operation_not_authorized_by_registry_v1"}), 403
            try:
                username = validate_identifier(data.get("username"), kind="user")
                if data.get("confirm_username") != username:
                    return jsonify({"error": "explicit_username_confirmation_required"}), 400
                manager = service(data.get("server_id"),
                                  permission="sql-manager:delete")
                if manager is None:
                    raise RuntimeError("SQL adapter unavailable")
                return jsonify(manager.delete_user(username))
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            except SqlAuditUnavailable as exc:
                error = ("operation_completed_audit_unavailable" if exc.operation_completed
                         else "audit_unavailable")
                return jsonify({"error": error}), 503
            except Exception as exc:
                return jsonify({"error": getattr(exc, "code", "sql_operation_failed")}), 400

        @bp.route("/sql-manager/privileges", methods=["GET", "POST", "DELETE"])
        def privileges():
            if getattr(identity(), "role", None) == "superadmin" and selected_admin_context() is None:
                return jsonify({"error": "admin_account_context_required"}), 403
            if getattr(identity(), "role", None) == "superadmin":
                return jsonify({"error": "superadmin_sql_operation_not_authorized_by_registry_v1"}), 403
            permission = ("sql-manager:view" if request.method == "GET"
                          else "sql-manager:manage")
            manager = service(request.args.get("server_id") if request.method == "GET"
                              else body().get("server_id"), permission=permission)
            if manager is None:
                abort(503)
            database = (request.args.get("database") if request.method == "GET"
                        else body().get("database"))
            try:
                if not authorize_database(manager, database):
                    return jsonify({"error": "database_resource_not_authorized"}), 404
            except Exception:
                try:
                    _audit(context, "sql_manager.privileges_authorization", "unavailable",
                           authorization_code="authorization_unavailable", required=True)
                except SqlAuditUnavailable:
                    return jsonify({"error": "audit_unavailable"}), 503
                return jsonify({"error": "resource_registry_unavailable"}), 503
            if request.method == "GET":
                try:
                    return jsonify(manager.get_database_privileges(
                        request.args.get("username"), request.args.get("database")))
                except SqlAuditUnavailable:
                    return jsonify({"error": "audit_unavailable"}), 503
                except Exception as exc:
                    return jsonify({"error": getattr(exc, "code", "sql_operation_failed")}), 400
            data = body()
            try:
                if request.method == "DELETE":
                    return jsonify(manager.revoke_database_access(
                        data.get("username"), data.get("database")))
                if data.get("replace") is True:
                    result = manager.set_database_privileges(
                        data.get("username"), data.get("database"), data.get("privileges"))
                else:
                    result = manager.grant_database_access(
                        data.get("username"), data.get("database"), data.get("privileges"))
                return jsonify(result)
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            except SqlAuditUnavailable as exc:
                error = ("operation_completed_audit_unavailable" if exc.operation_completed
                         else "audit_unavailable")
                return jsonify({"error": error}), 503
            except Exception as exc:
                return jsonify({"error": getattr(exc, "code", "sql_operation_failed")}), 400

        context.add_blueprint(bp, policies={
            "static": {"GET": "sql-manager:view", "HEAD": "sql-manager:view",
                       "OPTIONS": "sql-manager:view"},
            "index": {"GET": "sql-manager:view"},
            "database_list": {"GET": "sql-manager:view"},
            "registry_database_list": {"GET": "sql-manager:view"},
            "superadmin_database_list": {"GET": "sql-manager:view"},
            "admin_database": {"POST": "sql-manager:view"},
            "dashboard": {"GET": "sql-manager:view"},
            "admin": {"GET": "sql-manager:admin"},
            "diagnostic": {"POST": "sql-manager:admin"},
            "create_database": {"POST": "sql-manager:manage"},
            "delete_database": {"POST": "sql-manager:delete"},
            "create_user": {"POST": "sql-manager:manage"},
            "list_users": {"GET": "sql-manager:view"},
            "rotate_password": {"POST": "sql-manager:manage"},
            "delete_user": {"POST": "sql-manager:delete"},
            "privileges": {"GET": "sql-manager:view", "POST": "sql-manager:manage",
                           "DELETE": "sql-manager:manage"},
        })
        context.add_menu_item({
            "key": "sql-manager.home",
            "label": {"pt": "Gestor SQL", "en": "SQL Manager"},
            "endpoint": "flare_sql_manager.index",
            "permission": "sql-manager:view",
        })
        # The context is the only supported route to shared resources. The host
        # must separately approve read scopes for consuming plugins.

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


def _audit(context, event, result, resource_id=None, *, authorization_stage=None,
           authorization_code=None, required=False, operation_completed=False,
           audit_context=None):
    """Emit the Core allowlisted shape; raw resource IDs never leave this function."""
    return emit_sql_event(
        getattr(getattr(context, "services", None), "audit", None), event, result,
        resource_id=resource_id,
        resource_type="database" if resource_id else None,
        service="sql-manager.sql",
        state=authorization_stage,
        reason_code=authorization_code,
        context=audit_context,
        required=required,
        operation_completed=operation_completed)


def create_plugin():
    return SqlManagerPlugin()


def _effective_quota(limits, key, provider_limit):
    """Return a fail-closed effective count ceiling from Core entitlement + host cap."""
    value = None
    if isinstance(limits, Mapping):
        entry = limits.get(key)
        if isinstance(entry, Mapping) and entry.get("unit") == "count":
            candidate = entry.get("value")
            if type(candidate) is int and 0 <= candidate <= 2**63 - 1:
                value = candidate
    if value is None:
        return None
    if provider_limit is not None:
        if type(provider_limit) is not int or not 0 <= provider_limit <= 2**63 - 1:
            return None
        value = min(value, provider_limit)
    return value


def _can(context, permission):
    try:
        # Keep the broker package importable outside the Core process. This
        # import is only needed when a dashboard authorization is evaluated.
        from core.contracts import AuthorizationRequest
        identity = context.services.identity.current_identity()
        decision = context.services.authorization.authorize(
            AuthorizationRequest(identity=identity, permission=permission,
                                 client=context.services.client_context()))
        return getattr(decision, "allowed", False) is True
    except Exception:
        return False
