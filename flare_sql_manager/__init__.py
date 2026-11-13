"""SQL Manager plugin. It contains no credentials and opens no connections itself."""

from importlib.resources import files

from .policy import validate_identifier
from .service import SqlManagerService
from .registry import DatabaseRegistry


class SqlManagerPlugin:
    def register(self, context):
        from flask import Blueprint, jsonify, request

        def body():
            value = request.get_json(silent=True)
            return value if isinstance(value, dict) else {}

        bp = Blueprint("flare_sql_manager", __name__, root_path=str(files(__package__)))

        def service():
            try:
                port = getattr(context.services, "plugin_ports", {}).get("sql-manager.sql")
                resolver = getattr(context.services, "client_context", None)
                client = resolver() if callable(resolver) else None
                account_id = getattr(client, "access_account_id", None)
                if port is None or not account_id:
                    return None
                adapter_factory = getattr(port, "for_account", None)
                adapter = adapter_factory(account_id) if callable(adapter_factory) else port
                return SqlManagerService(adapter, audit=context.services.audit)
            except Exception:
                return None

        @bp.get("/sql-manager")
        def index():
            manager = service()
            registry = DatabaseRegistry.from_context(context)
            if manager is None or registry is None:
                return jsonify({"error": "sql_adapter_unavailable"}), 503
            try:
                records = registry.reconcile(manager.list_databases())
            except Exception:
                _audit(context, "sql_manager.registry_reconcile", "failed")
                return jsonify({"error": "resource_registry_unavailable"}), 503
            _audit(context, "sql_manager.database_list", "succeeded")
            return jsonify({"plugin": "sql-manager", "databases": records})

        @bp.post("/sql-manager/databases")
        def create_database():
            body_data = body()
            try:
                name = validate_identifier(body_data.get("name"), kind="database")
                manager = service()
                registry = DatabaseRegistry.from_context(context)
                if manager is None or registry is None:
                    raise RuntimeError("SQL adapter unavailable")
                if not _audit(context, "sql_manager.database_create", "requested"):
                    return jsonify({"error": "audit_unavailable"}), 503
                result = manager.create_database(name)
                resource = registry.register(result)
                _audit(context, "sql_manager.database_create", "succeeded", resource.id)
                return jsonify({"id": resource.id, "name": name,
                                "status": resource.status,
                                "revision": resource.revision}), 201
            except ValueError as exc:
                _audit(context, "sql_manager.database_create", "rejected")
                return jsonify({"error": str(exc)}), 400
            except RuntimeError:
                _audit(context, "sql_manager.database_create", "failed")
                return jsonify({"error": "sql_adapter_unavailable"}), 503
            except Exception:
                # SQL may already have committed; a registry failure is uncertain
                # and must be reconciled, never retried blindly.
                _audit(context, "sql_manager.database_create", "registry_sync_failed")
                return jsonify({"error": "database_created_registry_sync_required"}), 503

        @bp.post("/sql-manager/databases/delete")
        def delete_database():
            body_data = body()
            try:
                resource_id = body_data.get("resource_id")
                if not isinstance(resource_id, str) or not resource_id:
                    return jsonify({"error": "resource_id_required"}), 400
                registry = DatabaseRegistry.from_context(context)
                manager = service()
                if registry is None or manager is None:
                    raise RuntimeError("SQL adapter unavailable")
                resource = registry.get(resource_id, permission="sql-manager:delete")
                name = validate_identifier(resource.metadata.get("database_name"), kind="database")
                if body_data.get("confirm_name") != name:
                    return jsonify({"error": "explicit_name_confirmation_required"}), 400
                if not _audit(context, "sql_manager.database_delete", "requested", resource.id):
                    return jsonify({"error": "audit_unavailable"}), 503
                manager.delete_database(name, confirm_name=body_data.get("confirm_name"))
                registry.invalidate(resource)
                _audit(context, "sql_manager.database_delete", "succeeded", resource.id)
                return jsonify({"status": "deleted", "id": resource.id})
            except ValueError as exc:
                _audit(context, "sql_manager.database_delete", "rejected")
                return jsonify({"error": str(exc)}), 400
            except RuntimeError:
                _audit(context, "sql_manager.database_delete", "failed")
                return jsonify({"error": "sql_adapter_unavailable"}), 503
            except Exception:
                _audit(context, "sql_manager.database_delete", "registry_sync_failed")
                return jsonify({"error": "database_operation_registry_sync_required"}), 503

        context.add_blueprint(bp, policies={
            "index": {"GET": "sql-manager:view"},
            "create_database": {"POST": "sql-manager:manage"},
            "delete_database": {"POST": "sql-manager:delete"},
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


def _audit(context, event, result, resource_id=None):
    try:
        fields = {"result": result}
        if resource_id:
            fields["resource_id"] = resource_id
        context.services.audit.emit(event, fields)
        return True
    except Exception:
        return False


def create_plugin():
    return SqlManagerPlugin()
