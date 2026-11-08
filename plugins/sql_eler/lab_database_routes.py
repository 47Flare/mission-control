"""Opt-in lab-only SQL routes; importing this module registers nothing."""
from flask import Blueprint, abort, current_app, jsonify, render_template, request, url_for

from .database_read_service import AuthorizationRequired, AuthorizationRevoked
from .sql_read_adapter import InvalidIdentifier, ResourceNotFound, ResultLimitExceeded, SqlReadError


def create_lab_database_blueprint(service, context_provider, *, enabled=False,
                                 name="lab_databases"):
    """Build an unregistered blueprint with explicitly injected dependencies.

    ``context_provider`` must return the Core-authenticated access context or
    raise/return None. Client-supplied account and hosting identifiers are never
    used as authority. The caller must explicitly opt in with ``enabled=True``.
    """
    if service is None or not callable(context_provider):
        raise ValueError("service and context provider are required")
    if enabled is not True:
        raise ValueError("laboratory mode must be explicitly enabled")
    bp = Blueprint(name, __name__, template_folder="templates", static_folder="static",
                   static_url_path="/assets")

    @bp.before_request
    def laboratory_gate():
        if current_app.config.get("FLAREBO_LAB") != "1":
            abort(404)

    def access_context():
        try:
            ctx = context_provider()
        except Exception:
            abort(401)
        if ctx is None:
            abort(401)
        return ctx

    def reject_unknown_query(allowed):
        if set(request.args) - set(allowed):
            abort(400)

    @bp.errorhandler(AuthorizationRequired)
    def denied(_error):
        return jsonify(error="forbidden"), 403

    @bp.errorhandler(AuthorizationRevoked)
    def revoked(_error):
        return jsonify(error="forbidden"), 403

    @bp.errorhandler(ResourceNotFound)
    def missing(_error):
        return jsonify(error="not found"), 404

    @bp.errorhandler(InvalidIdentifier)
    def bad_identifier(_error):
        return jsonify(error="invalid request"), 400

    @bp.errorhandler(ResultLimitExceeded)
    def too_large(_error):
        return jsonify(error="invalid request"), 400

    @bp.errorhandler(SqlReadError)
    def provider_error(_error):
        return jsonify(error="laboratory provider unavailable"), 503

    @bp.get("/")
    def browser():
        reject_unknown_query(())
        # Rendering the lab UI is itself an authorized catalogue read. Each API
        # request below independently revalidates this same injected context.
        tables = service.list_tables(access_context())
        return render_template(
            "lab_database_browser.html",
            tables=tables,
            api_base=url_for(f"{name}.list_tables"),
            browser_script=url_for(f"{name}.static", filename="lab_database_browser.js"),
        )

    @bp.get("/tables")
    def list_tables():
        reject_unknown_query(())
        return jsonify(tables=service.list_tables(access_context()))

    @bp.get("/tables/<table>/columns")
    def describe_table(table):
        reject_unknown_query(())
        columns = service.describe_table(access_context(), table)
        return jsonify(columns=[{"name": c.name, "type": c.type,
                                "nullable": c.nullable,
                                "primary_key": c.primary_key} for c in columns])

    @bp.get("/tables/<table>/rows")
    def read_rows(table):
        reject_unknown_query({"columns", "offset", "limit"})
        try:
            offset = int(request.args.get("offset", "0"))
            limit = int(request.args.get("limit", "50"))
        except (TypeError, ValueError):
            abort(400)
        columns = request.args.getlist("columns") or None
        rows = service.read_page(access_context(), table, columns=columns,
                                 offset=offset, limit=limit)
        return jsonify(rows=[dict(row) for row in rows])

    @bp.route("/<path:_path>", methods=["POST", "PUT", "PATCH", "DELETE"])
    def reject_mutation(_path):
        abort(405)

    return bp
