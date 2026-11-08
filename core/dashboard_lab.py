"""Laboratory composition of existing Support routes through the Core manager.

This adapter reuses the existing session, identity and authorization functions.
It never imports the legacy ``auth`` bootstrap or initializes a database.
"""
from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from flask import abort, session
from werkzeug.exceptions import HTTPException

from .app import create_core_app
from .contracts import (CORE_API_VERSION, AuthorizationDecision, AuthorizationRequest,
                        ClientContext, CoreServices, HostingContext, Identity, PluginManifest)
from .csrf import SessionCSRF
from .plugin_sources import TRUSTED_CORE_PLUGINS, core_plugin_sources
from .plugins import PluginSource


class LegacySessionIdentity:
    """Read the current Dashboard session through its existing authority."""

    def current_identity(self):
        if session.get("admin_sub"):
            return Identity(str(session["admin_sub"]), None, "superadmin")
        if not (session.get("user_id") or session.get("client_id")):
            return None
        try:
            import clients
            user = clients.current_user()
            context = clients.current_account_context(required=False)
            if not user or not context:
                return None
            return Identity(str(user["id"]), str(context["client"]["id"]), "client")
        except HTTPException:
            return None


class LegacyAuthorization:
    """Adapt Core permission requests to the existing clients/Support policies."""

    def authorize(self, request: AuthorizationRequest) -> AuthorizationDecision:
        if request.identity.role == "superadmin":
            return AuthorizationDecision(True)
        try:
            module, operation = request.permission.split(":", 1)
            if module == "support":
                import clients
                import support
                context = clients.current_account_context(required=False)
                return AuthorizationDecision(
                    bool(context and support.context_permission(context, operation)))
            if module in {"hosting", "files", "php", "resources", "domains",
                          "servers", "databases", "email", "monitoring"}:
                import clients
                clients.require_client_module(module, operation)
                return AuthorizationDecision(True)
        except HTTPException:
            return AuthorizationDecision(False, "legacy_permission_denied")
        except Exception:
            return AuthorizationDecision(False, "legacy_authorization_unavailable")
        return AuthorizationDecision(False, "permission_not_mapped")


class LegacyAudit:
    """Lab-only audit sink that intentionally stores no identity or payload."""

    def emit(self, event, fields):
        logging.getLogger("47flare.core.lab").info(
            "core_event=%s fields=%s", event, sorted(fields.keys()))


class LegacySupportPlugin:
    """Expose the existing Support blueprint through PluginContext and Core guards."""

    def register(self, context):
        import support

        policies = {
            "ticket_list": {"GET": "support:view"},
            "ticket_new": {"GET": "support:manage"},
            "ticket_create": {"POST": "support:manage"},
            "ticket_detail": {"GET": "support:view"},
            "ticket_reply": {"POST": "support:manage"},
            "ticket_update": {"POST": "support:manage"},
            # Marking one's own notifications read is a view capability; CSRF
            # remains mandatory because it changes state.
            "mark_notifications_read": {"POST": "support:view"},
        }
        context.add_blueprint(support.bp, policies=policies)
        context.add_menu_item({
            "key": "support.tickets",
            "label": {"pt": "Tickets", "en": "Tickets"},
            "endpoint": "support.ticket_list",
            "permission": "support:view",
        })

    def initialize(self, _context):
        # Database/schema preparation is an explicit lab setup step, never a
        # plugin startup side effect.
        return None

    def shutdown(self, _context):
        return None


def _support_source():
    return PluginSource(
        manifest=PluginManifest(
            name="legacy-support",
            version="1.0.0",
            entrypoint="core.dashboard_lab:LegacySupportPlugin",
            api_min=CORE_API_VERSION,
            api_max=CORE_API_VERSION,
            dependencies=(),
        ),
        loader=LegacySupportPlugin,
    )


def create_modular_dashboard_lab_app(*, secret_key, clients_db, template_folder,
                                     plugin_ports=None, enabled_plugins=None,
                                     config=None):
    """Build a lab-only Core app while reusing the Dashboard's signed sessions.

    The caller must prepare ``clients_db`` explicitly with synthetic data and
    pass any feature services through this trusted host boundary. This factory
    does not import ``auth.py`` and does not run initializers or migrations.
    """
    database_path = str(Path(clients_db).resolve())
    enabled = (set(TRUSTED_CORE_PLUGINS) | {"legacy-support"}
               if enabled_plugins is None else set(enabled_plugins))
    ports = dict(plugin_ports or {})
    if "maily" in enabled and "maily" not in ports:
        raise ValueError("modular Dashboard lab requires explicit synthetic Maily ports")
    identity = LegacySessionIdentity()

    def client_context():
        if session.get("admin_sub") or not (session.get("user_id") or session.get("client_id")):
            return None
        try:
            import clients
            current = clients.current_account_context(required=False)
            if not current:
                return None
            return ClientContext(
                owner_account_id=str(current["client"]["id"]),
                access_account_id=str(current["access_client_id"]),
                delegated=bool(current.get("delegated")),
            )
        except HTTPException:
            return None

    def hosting_context(hosting_id):
        import clients
        with clients.connect() as db:
            row = db.execute(
                "SELECT client_id FROM hosting_assignments WHERE hosting_id=? LIMIT 1",
                (hosting_id,),
            ).fetchone()
        if not row:
            return None
        return HostingContext(str(hosting_id), str(row["client_id"]))

    services = CoreServices(
        identity=identity,
        authorization=LegacyAuthorization(),
        audit=LegacyAudit(),
        client_context=client_context,
        hosting_context=hosting_context,
        plugin_ports=ports,
    )
    sources = (*core_plugin_sources(), _support_source())
    app = create_core_app(
        secret_key=secret_key,
        services=services,
        sources=sources,
        enabled_plugins=enabled,
        trusted_plugins=set(TRUSTED_CORE_PLUGINS) | {"legacy-support"},
        config=config,
        csrf_protector=SessionCSRF(
            session_token_key="csrf", form_token_fields=("csrf", "csrf_token")),
        template_folder=template_folder,
    )
    app.config.update(
        FLAREBO_LAB="1",
        CLIENTS_DB=database_path,
        SESSION_COOKIE_NAME="__Host-flarebo",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    app.extensions["47flare.dashboard.bootstrap"] = "modular-lab"

    def local_time(value):
        if not value:
            return "—"
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                return value
            return parsed.astimezone(ZoneInfo("Europe/Lisbon")).strftime(
                "%d/%m/%Y %H:%M:%S %Z")
        except (ValueError, AttributeError):
            return value

    app.add_template_filter(local_time, "local_time")
    import support
    app.add_template_filter(lambda action, value, labels:
                            support.event_label(action, value, labels), "event_label")

    @app.context_processor
    def legacy_dashboard_layout_context():
        import clients
        admin = bool(session.get("admin_sub"))
        context = None
        links = []
        ticket_access = admin
        unread = support.unread_count(admin=True) if admin else 0
        if not admin and (session.get("user_id") or session.get("client_id")):
            context = clients.current_account_context(required=False)
            if context:
                links = clients.client_module_links(context["client"]["id"])
                ticket_access = support.context_permission(context, "view")
                if ticket_access:
                    links.append(("Tickets", "/dashboard/tickets"))
                unread = support.unread_count(context=context) if ticket_access else 0
        return {
            "csrf": session.get("csrf", ""),
            "client_module_links": links,
            "client_context": context,
            "ticket_module_access": ticket_access,
            "ticket_unread_count": unread,
            # The legacy global catalogue is not carried into the modular app.
            "dashboard_tools": [],
        }

    @app.after_request
    def lab_security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; img-src 'self'; script-src 'self'; "
            "connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'")
        return response

    return app
