"""Host-owned Dashboard landing route for modular compositions.

This module provides presentation/navigation only. Authentication, identity,
and authorization continue to come from the injected Core services and the
existing clients authority; no login provider or operational monitor is loaded.
"""
from __future__ import annotations

from pathlib import Path

from flask import abort, current_app, render_template, send_from_directory
from werkzeug.exceptions import HTTPException
from werkzeug.routing import BuildError

from .contracts import AuthorizationRequest


def _path_available(app, path):
    if not isinstance(path, str) or not path.startswith("/dashboard/"):
        return False
    try:
        app.url_map.bind("localhost").match(path, method="GET")
        return True
    except HTTPException:
        return False


def install_modular_dashboard_shell(app):
    """Install the shared landing page without importing the legacy bootstrap."""
    if "core_dashboard_home" in app.view_functions:
        raise ValueError("modular Dashboard shell is already installed")

    @app.get("/dashboard/", endpoint="core_dashboard_home")
    def dashboard_home():
        manager = current_app.extensions.get("47flare.plugin_manager")
        if manager is None:
            abort(503)
        identity = manager.services.identity.current_identity()
        if identity is None:
            return "Authentication routes must be supplied by the host.", 401
        admin = identity.role == "superadmin"
        client_links = []
        client_context = None
        ticket_access = False
        unread = 0
        context_count = 0
        if identity.role == "client":
            import clients
            user = clients.current_user()
            client_context = clients.current_account_context(required=False)
            context_count = len(clients.user_contexts(user["id"]))
            if client_context:
                client_links = clients.client_module_links(
                    client_context["client"]["id"])
                import support
                ticket_access = bool(
                    _path_available(current_app, "/dashboard/tickets")
                    and support.context_permission(client_context, "view"))
                if ticket_access:
                    client_links = list(client_links) + [("Tickets", "/dashboard/tickets")]
                unread = support.unread_count(context=client_context) if ticket_access else 0
        elif not admin:
            abort(403)

        from tool_catalog import visible_tools
        client_paths = {path for _label, path in client_links}
        tools = visible_tools(
            admin, client_paths,
            path_available=lambda path: _path_available(current_app, path))
        plugin_menu = []
        for item in manager.menus:
            if item["endpoint"] not in current_app.view_functions:
                continue
            decision = manager.services.authorization.authorize(AuthorizationRequest(
                identity=identity, permission=item["permission"]))
            if decision.allowed is True:
                from flask import url_for
                try:
                    href = url_for(item["endpoint"])
                except BuildError:
                    # Parameterized resource endpoints are not global navigation.
                    continue
                plugin_menu.append({**item, "href": href})

        csrf = current_app.extensions["47flare.csrf"].token()
        return render_template(
            "dashboard_modular.html",
            csrf=csrf, dashboard_tools=tools,
            dashboard_role_label="Administração" if admin else "Área de cliente",
            dashboard_title="O teu centro de operações" if admin else "A tua conta 47Flare",
            dashboard_intro=("Interfaces disponíveis nesta composição. O estado operacional "
                             "não é consultado por esta página." if admin else
                             "Recursos disponíveis para o contexto de conta selecionado."),
            dashboard_can_create_ticket=bool(client_context and ticket_access),
            dashboard_pinned_paths=[], dashboard_pins_enabled=False,
            dashboard_logout_enabled=False,
            dashboard_plugin_admin_menu=plugin_menu,
            client_module_links=client_links, ticket_module_access=ticket_access,
            ticket_unread_count=unread, client_context=client_context,
            client_context_count=context_count,
        )

    static_root = Path(__file__).resolve().parents[1] / "static"

    @app.get("/dashboard/preferences.js", endpoint="core_dashboard_preferences_js")
    def modular_preferences_js():
        if not current_app.extensions["47flare.plugin_manager"].services.identity.current_identity():
            abort(401)
        return send_from_directory(static_root, "preferences.js",
                                   mimetype="application/javascript")

    @app.after_request
    def modular_dashboard_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; img-src 'self'; script-src 'self'; "
            "connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'")
        return response

    app.extensions["47flare.dashboard.shell"] = "core-host"
    return app
