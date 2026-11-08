"""Host-owned Dashboard landing route for modular compositions.

This module provides presentation/navigation only. Authentication, identity,
and authorization continue to come from the injected Core services and the
existing clients authority; no login provider or operational monitor is loaded.
"""
from __future__ import annotations

from pathlib import Path

from flask import abort, current_app, redirect, render_template, send_from_directory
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
        if identity.role == "client":
            import clients
            clients.current_user()
            if not clients.current_account_context(required=False):
                return redirect("/dashboard/select-account", code=303)
            return redirect("/dashboard/client/", code=303)
        if identity.role != "superadmin":
            abort(403)

        from tool_catalog import visible_tools
        tools = visible_tools(
            True, path_available=lambda path: _path_available(current_app, path))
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
            csrf=csrf, dashboard_tools=tools, dashboard_can_create_ticket=False,
            dashboard_pinned_paths=[], dashboard_pins_enabled=False,
            dashboard_logout_enabled=False,
            dashboard_plugin_admin_menu=plugin_menu,
            client_module_links=[], ticket_module_access=False,
            ticket_unread_count=0, client_context=None,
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
