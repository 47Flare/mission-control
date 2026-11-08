"""Core-v1 authenticated routes. No route is registered during module import."""
from flask import Blueprint, abort, jsonify, request

from .database_read_service import AuthorizationRequired, AuthorizationRevoked
from .sql_read_adapter import (
    InvalidIdentifier, ResourceNotFound, ResultLimitExceeded, SqlReadError,
)


def create_core_blueprint(service, authorizer, *, name="sql_eler"):
    if service is None or not callable(getattr(authorizer, "resolve", None)):
        raise ValueError("Core SQL service and authorizer are required")
    bp = Blueprint(name, __name__)

    def context_for(resource_id):
        try:
            return authorizer.resolve(resource_id)
        except AuthorizationRequired:
            abort(403)

    def reject_unknown(allowed):
        if set(request.args) - set(allowed):
            abort(400)

    @bp.errorhandler(AuthorizationRequired)
    @bp.errorhandler(AuthorizationRevoked)
    def denied(_error):
        return jsonify(error="forbidden"), 403

    @bp.errorhandler(ResourceNotFound)
    def not_found(_error):
        return jsonify(error="not found"), 404

    @bp.errorhandler(InvalidIdentifier)
    @bp.errorhandler(ResultLimitExceeded)
    def invalid(_error):
        return jsonify(error="invalid request"), 400

    @bp.errorhandler(SqlReadError)
    def unavailable(_error):
        return jsonify(error="database read unavailable"), 503

    @bp.get("/", endpoint="index")
    def index():
        databases = authorizer.list_authorized()
        return jsonify(databases=[{"id": context.resource_id} for context in databases])

    @bp.get("/databases/<resource_id>/tables", endpoint="list_tables")
    def list_tables(resource_id):
        reject_unknown(())
        return jsonify(tables=service.list_tables(context_for(resource_id)))

    @bp.get("/databases/<resource_id>/tables/<table>/columns", endpoint="describe_table")
    def describe_table(resource_id, table):
        reject_unknown(())
        columns = service.describe_table(context_for(resource_id), table)
        return jsonify(columns=[{
            "name": column.name, "type": column.type,
            "nullable": column.nullable, "primary_key": column.primary_key,
        } for column in columns])

    @bp.get("/databases/<resource_id>/tables/<table>/rows", endpoint="read_rows")
    def read_rows(resource_id, table):
        reject_unknown({"columns", "offset", "limit"})
        try:
            offset = int(request.args.get("offset", "0"))
            limit = int(request.args.get("limit", "50"))
        except ValueError:
            abort(400)
        columns = request.args.getlist("columns") or None
        rows = service.read_page(context_for(resource_id), table,
                                 columns=columns, offset=offset, limit=limit)
        return jsonify(rows=[dict(row) for row in rows])

    return bp
