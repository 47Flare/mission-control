"""Host-owned Dashboard landing route for modular compositions.

This module provides presentation/navigation only. Authentication, identity,
and authorization continue to come from the injected Core services and the
existing clients authority; no login provider or operational monitor is loaded.
"""
from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

from flask import (abort, current_app, g, redirect, render_template, request,
                   send_from_directory)
from werkzeug.exceptions import HTTPException
from werkzeug.routing import BuildError

from .contracts import AuthorizationRequest


# Host-owned Dashboard presentation metadata. Plugin Manager discovery and
# route registration deliberately do not consult this mapping: hiding a
# development reference from ordinary navigation must not disable the plugin.
_DASHBOARD_PLUGIN_PRESENTATION = {
    "core2-reference": {"visible": False},
}


def _hidden_dashboard_plugin_navigation(manager):
    """Return manifest navigation keys/paths hidden by Core presentation policy."""
    keys, paths = set(), set()
    sources = getattr(manager, "sources", {})
    if not isinstance(sources, dict):
        return keys, paths
    for plugin_id, metadata in _DASHBOARD_PLUGIN_PRESENTATION.items():
        if metadata.get("visible") is not False:
            continue
        source = sources.get(plugin_id)
        manifest = getattr(source, "manifest", None)
        for item in getattr(manifest, "navigation", ()):
            key, path = item.get("key"), item.get("path")
            if isinstance(key, str):
                keys.add(key)
            if isinstance(path, str) and path.startswith("/") and not path.startswith("//"):
                paths.add(urlsplit(path).path)
    return keys, paths


def _dashboard_navigation_visible(manager, *, path=None, key=None):
    hidden_keys, hidden_paths = _hidden_dashboard_plugin_navigation(manager)
    return key not in hidden_keys and (
        path is None or urlsplit(path).path not in hidden_paths)


def _visible_dashboard_plugin_menus(manager):
    hidden_keys, _hidden_paths = _hidden_dashboard_plugin_navigation(manager)
    return tuple(item for item in getattr(manager, "menus", ())
                 if item.get("key") not in hidden_keys)


def _validated_csp_origin(value):
    """Return a strict CSP origin source, or None for an invalid value."""
    if not isinstance(value, str) or not value or len(value) > 512:
        return None
    try:
        parsed = urlsplit(value)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            return None
        port = parsed.port
        host = parsed.hostname
    except (TypeError, ValueError):
        return None
    if any(char.isspace() or ord(char) < 0x21 for char in host):
        return None
    scheme = parsed.scheme.lower()
    if ":" in host:
        import ipaddress
        try:
            address = ipaddress.IPv6Address(host)
        except ValueError:
            return None
        if scheme == "http" and not address.is_loopback:
            return None
        host = f"[{address.compressed}]"
    else:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
        labels = host.rstrip(".").split(".")
        if (not host or any(not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in labels)):
            return None
        host = host.rstrip(".")
        if scheme == "http" and host not in {"localhost", "127.0.0.1"}:
            return None
    if port is not None:
        host += f":{port}"
    return f"{scheme}://{host}"


def apply_modular_dashboard_security_headers(response, *, endpoint,
                                             oauth_form_action_origin=None):
    """Apply the shared Dashboard headers, preserving the trusted launch CSP."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    is_gateway_launch = (
        endpoint == "launch_application_gateway"
        and response.mimetype == "text/html"
        and response.status_code == 200)
    response.headers["Referrer-Policy"] = (
        "strict-origin" if is_gateway_launch else "no-referrer")
    if not is_gateway_launch:
        consent_html = (endpoint == "core_external_oauth.authorize"
                        and response.mimetype == "text/html"
                        and response.status_code == 200)
        callback_origin = (_validated_csp_origin(oauth_form_action_origin)
                           if consent_html else None)
        form_action = "form-action 'self'"
        if callback_origin:
            form_action += " " + callback_origin
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; img-src 'self'; script-src 'self'; "
            "connect-src 'self'; style-src 'unsafe-inline'; " + form_action + "; "
            "base-uri 'none'; frame-ancestors 'none'")
    return response


def _dashboard_data(identity):
    # The shell owns rendering and route-level filtering. Reading client,
    # Support and catalogue data belongs to a host-injected Core port so this
    # Core module does not import legacy handlers or other plugins.
    read_model = current_app.extensions.get("47flare.dashboard.read_model")
    reader = getattr(read_model, "read", None)
    if not callable(reader):
        abort(503)
    data = reader(identity)
    required = (
        "tools", "client_links", "client_context", "ticket_access",
        "ticket_manage", "unread", "context_count", "admin",
    )
    if any(not hasattr(data, name) for name in required):
        raise RuntimeError("dashboard read model returned an invalid result")
    if data.admin is not (identity.role == "superadmin"):
        raise RuntimeError("dashboard read model role does not match Core identity")
    if identity.role not in {"superadmin", "client"}:
        abort(403)
    return {name: getattr(data, name) for name in required}


def _path_available(app, path):
    # Plugin routes may live outside the Dashboard URL prefix. The endpoint
    # has already come from the trusted route map; still reject network-path
    # references and only publish paths Flask resolves locally for GET.
    if (not isinstance(path, str) or not path.startswith("/")
            or path.startswith("//") or "\\" in path):
        return False
    try:
        app.url_map.bind("localhost").match(path, method="GET")
        return True
    except HTTPException:
        return False


def _plugin_menu_allowed_for_dashboard(app, manager, identity, item):
    """Filter official plugin navigation by role, account service, route and permission."""
    if item.get("roles") and identity.role not in item["roles"]:
        return False
    endpoint = item.get("endpoint")
    if not isinstance(endpoint, str) or endpoint not in app.view_functions:
        return False
    plugin_id = item.get("plugin_id")
    source = getattr(manager, "sources", {}).get(plugin_id)
    manifest = getattr(source, "manifest", None)
    declaration = next((entry for entry in getattr(manifest, "navigation", ())
                        if entry.get("key") == item.get("key")), None)
    if (declaration is None
            or declaration.get("permission") != item.get("permission")
            or set(declaration.get("roles", ())) != set(item.get("roles", ()))):
        return False
    from flask import url_for
    try:
        path = url_for(endpoint)
    except BuildError:
        return False
    if not _path_available(app, path):
        return False
    if identity.role == "client":
        store = app.extensions.get("47flare.administration.store")
        account_id = identity.account_id
        if store is None or not isinstance(account_id, str) or not account_id:
            return False
        try:
            services = store.resource_services_for_account(account_id)
        except Exception:
            return False
        if not any(row.get("plugin_id") == plugin_id
                   and row.get("status") in {"active", "unprovisioned"}
                   and row.get("catalog_status") == "active" for row in services):
            return False
    if path != declaration.get("path"):
        return False
    try:
        decision = manager.services.authorization.authorize(AuthorizationRequest(
            identity=identity, permission=item.get("permission") or "core:authenticated"))
    except Exception:
        return False
    return decision.allowed is True


def _tool_route_authorized(app, manager, identity, tool, route_policies):
    try:
        endpoint, _values = app.url_map.bind("localhost").match(
            tool["path"], method="GET", return_rule=False)
    except HTTPException:
        return False
    permission = route_policies.get(endpoint)
    if permission is None:
        return True
    decision = manager.services.authorization.authorize(AuthorizationRequest(
        identity=identity, permission=permission))
    return decision.allowed is True


def _authorized_dashboard_tools(app, manager, identity, tools):
    route_policies = {endpoint: permission for (endpoint, method), permission
                      in manager._route_policies.items() if method == "GET"}
    authorized = [tool for tool in tools
                  if _dashboard_navigation_visible(manager, path=tool.get("path"))
                  and _tool_route_authorized(
                      app, manager, identity, tool, route_policies)]
    # Core and host catalogs may supply localized pairs as either lists or
    # tuples. Jinja's groupby sorts keys before grouping, and Python cannot
    # compare those two container types even when their labels are identical.
    # Normalize at the composition boundary so every Dashboard surface gets
    # the same stable shape for grouping and search.
    normalized = []
    for tool in authorized:
        localized = {}
        for field in ("name", "description", "category"):
            value = tool.get(field)
            if isinstance(value, list):
                localized[field] = tuple(value)
        if localized:
            tool = {**tool, **localized}
        normalized.append(tool)
    return normalized


def _dashboard_preferences(identity, tools):
    """Read optional pins through the host port, filtering to visible tools."""
    port = current_app.extensions.get("47flare.dashboard.preferences")
    reader = getattr(port, "read", None)
    if not callable(reader):
        return {"enabled": False, "pinned_paths": []}
    try:
        snapshot = reader(identity, tuple(tools))
    except PermissionError:
        abort(403)
    except RuntimeError:
        abort(503)
    enabled = getattr(snapshot, "enabled", None)
    pinned_paths = getattr(snapshot, "pinned_paths", None)
    if (type(enabled) is not bool or not isinstance(pinned_paths, (tuple, list))
            or any(not isinstance(path, str) for path in pinned_paths)):
        abort(503)
    visible = {tool["path"] for tool in tools}
    return {"enabled": enabled,
            "pinned_paths": list(dict.fromkeys(
                path for path in pinned_paths if path in visible))}


def install_modular_dashboard_shell(app, *, include_client_home=False):
    """Install the shared landing page without importing the legacy bootstrap."""
    if type(include_client_home) is not bool:
        raise ValueError("include_client_home must be an explicit boolean")
    if "core_dashboard_home" in app.view_functions:
        raise ValueError("modular Dashboard shell is already installed")

    @app.context_processor
    def modular_shell_navigation_context():
        """Share the authorized shell catalogue with mounted modular screens."""
        manager = current_app.extensions.get("47flare.plugin_manager")
        identity = (manager.services.identity.current_identity()
                    if manager is not None else None)
        if identity is None:
            return {"dashboard_shell_tools": []}
        try:
            tools = list(_dashboard_data(identity)["tools"])
        except HTTPException:
            return {"dashboard_shell_tools": []}
        from flask import url_for
        plugin_paths = set()
        authorized = {}
        tools = _authorized_dashboard_tools(
            current_app, manager, identity, tools)
        for item in _visible_dashboard_plugin_menus(manager):
            if not _plugin_menu_allowed_for_dashboard(current_app, manager, identity, item):
                continue
            try:
                href = url_for(item["endpoint"])
            except BuildError:
                continue
            if not _path_available(current_app, href):
                continue
            plugin_paths.add(href)
            existing = next((tool for tool in tools if tool["path"] == href), None)
            authorized[href] = existing or {
                "category": ("Extensões", "Extensions"),
                "name": (item["label"]["pt"], item["label"]["en"]),
                "description": ("Interface do plugin.",
                                "Plugin interface."),
                "path": href, "state": "operational", "icon": "◇",
            }
        tools = [tool for tool in tools if tool["path"] not in plugin_paths]
        tools.extend(authorized.values())
        return {"dashboard_shell_tools": tools}

    @app.get("/dashboard/", endpoint="core_dashboard_home")
    def dashboard_home():
        manager = current_app.extensions.get("47flare.plugin_manager")
        if manager is None:
            abort(503)
        identity = manager.services.identity.current_identity()
        if identity is None:
            if _path_available(current_app, "/dashboard/login"):
                return redirect("/dashboard/login")
            return "Authentication routes must be supplied by the host.", 401
        if identity.role == "client":
            client_access = current_app.extensions.get("47flare.client_access")
            if (client_access is not None
                    and client_access.current_context() is None
                    and _path_available(current_app, "/dashboard/select-account")):
                return redirect("/dashboard/select-account", code=303)
        data = _dashboard_data(identity)
        admin = data["admin"]
        tools = data["tools"]
        tools = _authorized_dashboard_tools(
            current_app, manager, identity, tools)
        plugin_route_paths = set()
        authorized_plugin_tools = {}
        for item in _visible_dashboard_plugin_menus(manager):
            if not _plugin_menu_allowed_for_dashboard(current_app, manager, identity, item):
                continue
            from flask import url_for
            try:
                href = url_for(item["endpoint"])
            except BuildError:
                # Parameterized resource endpoints are not global navigation.
                continue
            if not _path_available(current_app, href):
                continue
            plugin_route_paths.add(href)
            existing = next((tool for tool in tools if tool["path"] == href), None)
            authorized_plugin_tools[href] = existing or {
                "category": ("Extensões", "Extensions"),
                "name": (item["label"]["pt"], item["label"]["en"]),
                "description": ("Interface do plugin.",
                                "Plugin interface."),
                "path": href, "state": "operational", "icon": "◇",
            }

        # One authorized catalog drives the menu, search, cards, pins and quick
        # actions. A plugin route cannot fall back to the broader admin catalog
        # if its own Core permission decision denied access.
        tools = [tool for tool in tools if tool["path"] not in plugin_route_paths]
        tools.extend(authorized_plugin_tools.values())

        csrf = current_app.extensions["47flare.csrf"].token()
        preferences = _dashboard_preferences(identity, tools)
        administration = current_app.extensions.get("47flare.administration.store")
        client_access = current_app.extensions.get("47flare.client_access")
        current_account = client_access.current_context() if client_access and identity.role == "client" else None
        client_auth_methods = (administration.authentication_providers(identity.subject_id)
                               if identity.role == "client" and administration else ())
        client_account_manager = bool(
            identity.role == "client" and administration and current_account
            and administration.account_membership_role(
                identity.subject_id, current_account.get("account_id", "")) == "manager")
        return render_template(
            "dashboard_modular.html",
            csrf=csrf, dashboard_tools=tools,
            core_identity_role=identity.role,
            dashboard_role_label="Administração" if admin else "Área de cliente",
            dashboard_identity_label=(
                "Superadmin" if admin and "47flare.standalone.root" in current_app.extensions
                else None),
            dashboard_title="O teu centro de operações" if admin else "A tua conta 47Flare",
            dashboard_intro=("Interfaces disponíveis nesta composição. O estado operacional "
                             "não é consultado por esta página." if admin else
                             "Recursos disponíveis para o contexto de conta selecionado."),
            dashboard_can_create_ticket=bool(
                (_path_available(current_app, "/dashboard/tickets") and admin)
                or (data["client_context"] and data["ticket_manage"])),
            dashboard_pinned_paths=preferences["pinned_paths"],
            dashboard_pins_enabled=preferences["enabled"],
            dashboard_logout_enabled=(
                "47flare.identity.local_auth" in current_app.extensions
                or
                "47flare.lab.oauth_flow" in current_app.extensions
                or "47flare.identity.oauth_flow" in current_app.extensions),
            client_module_links=data["client_links"],
            ticket_module_access=data["ticket_access"],
            ticket_unread_count=data["unread"], client_context=data["client_context"],
            client_context_count=data["context_count"],
            google_link_available=bool(current_app.extensions.get("47flare.google_oidc.enabled")),
            client_google_linked="google" in client_auth_methods,
            client_auth_methods=client_auth_methods,
            client_account_manager=client_account_manager,
            client_csrf=csrf,
        )

    if include_client_home:
        @app.get("/dashboard/client/", endpoint="core_dashboard_client_home")
        def dashboard_client_home():
            manager = current_app.extensions.get("47flare.plugin_manager")
            if manager is None:
                abort(503)
            identity = manager.services.identity.current_identity()
            if identity is None:
                if _path_available(current_app, "/dashboard/client/login"):
                    return redirect("/dashboard/login")
                if _path_available(current_app, "/dashboard/login"):
                    return redirect("/dashboard/login")
                return "Authentication routes must be supplied by the host.", 401
            if identity.role == "superadmin":
                return redirect("/dashboard/")
            if identity.role != "client":
                abort(403)
            selection = current_app.extensions.get("47flare.account_selection")
            if selection is None:
                abort(403)
            contexts = selection.contexts()
            if not contexts:
                abort(403)
            context = selection.current_context()
            if context is None:
                if _path_available(current_app, "/dashboard/select-account"):
                    return redirect("/dashboard/select-account")
                abort(403)

            # Reuse the same client catalogue and policies as the shared shell.
            data = _dashboard_data(identity)
            tools = _authorized_dashboard_tools(
                current_app, manager, identity, data["tools"])
            csrf = current_app.extensions["47flare.csrf"].token()
            preferences = _dashboard_preferences(identity, tools)
            administration = current_app.extensions.get("47flare.administration.store")
            client_access = current_app.extensions.get("47flare.client_access")
            current_account = client_access.current_context() if client_access else None
            client_auth_methods = (administration.authentication_providers(identity.subject_id)
                                   if administration else ())
            client_account_manager = bool(
                administration and current_account and administration.account_membership_role(
                    identity.subject_id, current_account.get("account_id", "")) == "manager")
            return render_template(
                "dashboard_modular.html", csrf=csrf, dashboard_tools=tools,
                core_identity_role=identity.role,
                dashboard_role_label="Área de cliente",
                dashboard_title="A tua conta 47Flare",
                dashboard_intro="Recursos disponíveis para o contexto de conta selecionado.",
                dashboard_can_create_ticket=bool(
                    data["client_context"] and data["ticket_manage"]),
                dashboard_pinned_paths=preferences["pinned_paths"],
                dashboard_pins_enabled=preferences["enabled"],
                dashboard_logout_enabled=(
                    "47flare.identity.local_auth" in current_app.extensions
                    or "47flare.lab.oauth_flow" in current_app.extensions
                    or "47flare.identity.oauth_flow" in current_app.extensions),
                client_module_links=data["client_links"],
                ticket_module_access=data["ticket_access"],
                ticket_unread_count=data["unread"],
                client_context=data["client_context"],
                client_context_count=data["context_count"],
                google_link_available=bool(current_app.extensions.get("47flare.google_oidc.enabled")),
                client_google_linked="google" in client_auth_methods,
                client_auth_methods=client_auth_methods,
                client_account_manager=client_account_manager,
                client_csrf=csrf,
            )

    # The modular shell shares the host's mounted-route check with its menu.
    # Catalogue visibility still comes from the existing permission adapter.
    app.jinja_env.globals["core_path_available"] = lambda path: _path_available(app, path)

    @app.errorhandler(sqlite3.OperationalError)
    def modular_missing_lab_schema(error):
        # The selected local runner intentionally mounts legacy screens without
        # running their schema initializers. Report that condition explicitly;
        # never disguise database faults outside synthetic laboratory mode.
        if (app.config.get("FLAREBO_LAB") == "1"
                and "no such table:" in str(error).lower()):
            return render_template("dashboard_unavailable.html"), 503
        raise error

    @app.errorhandler(Exception)
    def modular_missing_lab_plugin_service(error):
        # Match the optional plugin's public exception by metadata so installing
        # the host shell never imports plugin code outside the verified loader.
        error_type = type(error)
        is_maily_unavailable = (
            error_type.__module__ == "maily.core_adapter"
            and error_type.__name__ == "MailyHostUnavailable")
        if is_maily_unavailable and app.config.get("FLAREBO_LAB") == "1":
            return render_template("dashboard_unavailable.html"), 503
        if isinstance(error, HTTPException):
            return error
        raise error

    @app.post("/dashboard/quick-actions", endpoint="core_dashboard_quick_actions")
    def modular_quick_actions():
        if not current_app.extensions["47flare.csrf"].validate_current_request():
            abort(400)
        manager = current_app.extensions.get("47flare.plugin_manager")
        identity = manager.services.identity.current_identity() if manager else None
        if identity is None:
            abort(401)
        data = _dashboard_data(identity)
        tools = _authorized_dashboard_tools(
            current_app, manager, identity, data["tools"])
        port = current_app.extensions.get("47flare.dashboard.preferences")
        updater = getattr(port, "update", None)
        if not callable(updater):
            abort(503)
        try:
            updater(identity, request.form.get("tool", ""),
                    request.form.get("action", ""), tuple(tools))
        except ValueError:
            abort(400)
        except PermissionError:
            abort(403)
        except RuntimeError:
            abort(503)
        return redirect("/dashboard/", code=303)

    static_root = Path(__file__).resolve().parents[1] / "static"

    @app.get("/dashboard/brand.svg", endpoint="core_dashboard_brand_svg")
    def modular_brand_svg():
        if not current_app.extensions["47flare.plugin_manager"].services.identity.current_identity():
            abort(401)
        return send_from_directory(static_root, "47flare-mark.svg",
                                   mimetype="image/svg+xml")

    @app.get("/dashboard/preferences.js", endpoint="core_dashboard_preferences_js")
    def modular_preferences_js():
        if not current_app.extensions["47flare.plugin_manager"].services.identity.current_identity():
            abort(401)
        return send_from_directory(static_root, "preferences.js",
                                   mimetype="application/javascript")

    @app.get("/dashboard/client-experience.css", endpoint="core_dashboard_client_experience_css")
    def modular_client_experience_css():
        if not current_app.extensions["47flare.plugin_manager"].services.identity.current_identity():
            abort(401)
        return send_from_directory(static_root, "client-experience.css",
                                   mimetype="text/css")

    @app.get("/dashboard/core-customers.js", endpoint="core_dashboard_customers_js")
    def modular_core_customers_js():
        if not current_app.extensions["47flare.plugin_manager"].services.identity.current_identity():
            abort(401)
        return send_from_directory(static_root, "core_customers.js",
                                   mimetype="application/javascript")

    @app.get("/dashboard/core-packages.js", endpoint="core_dashboard_packages_js")
    def modular_core_packages_js():
        if not current_app.extensions["47flare.plugin_manager"].services.identity.current_identity():
            abort(401)
        return send_from_directory(static_root, "core_packages.js",
                                   mimetype="application/javascript")

    @app.get("/dashboard/core-admin-ui.js", endpoint="core_dashboard_admin_ui_js")
    def modular_core_admin_ui_js():
        if not current_app.extensions["47flare.plugin_manager"].services.identity.current_identity():
            abort(401)
        return send_from_directory(static_root, "core_admin_ui.js",
                                   mimetype="application/javascript")

    @app.get("/dashboard/core_permissions.js", endpoint="core_dashboard_permissions_js")
    def modular_core_permissions_js():
        if not current_app.extensions["47flare.plugin_manager"].services.identity.current_identity():
            abort(401)
        return send_from_directory(static_root, "core_permissions.js",
                                   mimetype="application/javascript")

    @app.get("/dashboard/superadmin-autofill-guard.js",
             endpoint="core_superadmin_autofill_guard_js")
    def superadmin_autofill_guard_js():
        if not current_app.extensions["47flare.plugin_manager"].services.identity.current_identity():
            abort(401)
        return send_from_directory(static_root, "superadmin-autofill-guard.js",
                                   mimetype="application/javascript")

    @app.after_request
    def modular_dashboard_headers(response):
        return apply_modular_dashboard_security_headers(
            response, endpoint=request.endpoint,
            oauth_form_action_origin=getattr(
                g, "core_oauth_form_action_origin", None))

    app.extensions["47flare.dashboard.shell"] = "core-host"
    return app
