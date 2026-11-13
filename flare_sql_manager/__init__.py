"""SQL Manager plugin. It contains no credentials and opens no connections itself."""

from importlib.resources import files

from .policy import validate_identifier
from .service import SqlManagerService


class SqlManagerPlugin:
    def register(self, context):
        from flask import Blueprint, jsonify, request

        bp = Blueprint("flare_sql_manager", __name__, root_path=str(files(__package__)))

        def service():
            port = getattr(context.services, "plugin_ports", {}).get("sql-manager.sql")
            return SqlManagerService(port) if port is not None else None

        @bp.get("/sql-manager")
        def index():
            manager = service()
            if manager is None:
                return jsonify({"error": "sql_adapter_unavailable"}), 503
            return jsonify({"plugin": "sql-manager", "databases": manager.list_databases()})

        @bp.post("/sql-manager/databases")
        def create_database():
            body = _body()
            try:
                name = validate_identifier(body.get("name"), kind="database")
                manager = service()
                if manager is None:
                    raise RuntimeError("SQL adapter unavailable")
                return jsonify(manager.create_database(name)), 201
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            except RuntimeError:
                return jsonify({"error": "sql_adapter_unavailable"}), 503

        @bp.post("/sql-manager/databases/delete")
        def delete_database():
            body = _body()
            try:
                name = validate_identifier(body.get("name"), kind="database")
                if body.get("confirm_name") != name:
                    return jsonify({"error": "explicit_name_confirmation_required"}), 400
                manager = service()
                if manager is None:
                    raise RuntimeError("SQL adapter unavailable")
                manager.delete_database(name)
                return jsonify({"status": "deleted"})
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            except RuntimeError:
                return jsonify({"error": "sql_adapter_unavailable"}), 503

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
        self._context = context

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


def _body():
    value = request.get_json(silent=True)
    return value if isinstance(value, dict) else {}


def create_plugin():
    return SqlManagerPlugin()
