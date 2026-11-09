"""Laboratory composition of existing Support routes through the Core manager.

This adapter reuses the existing session, identity and authorization functions.
It never imports the legacy ``auth`` bootstrap or initializes a database.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from flask import session

from .contracts import CoreServices
from .csrf import SessionCSRF
from .dashboard import create_modular_dashboard_app
from .legacy_adapters import (LegacyAudit, LegacyAuthorization, LegacySessionIdentity,
                              LegacySessionLifecycle,
                              legacy_client_context, legacy_hosting_context,
                              legacy_support_source)


def create_modular_dashboard_lab_app(*, secret_key, clients_db, template_folder,
                                     plugin_ports=None, enabled_plugins=None,
                                     config=None, audit_sink=None,
                                     enable_synthetic_auth=False,
                                     synthetic_auth_fixtures=None,
                                     oauth_state_store=None,
                                     initialize_dashboard_preferences=False,
                                     dashboard_preferences_store=None,
                                     allow_source_tree=False,
                                     core_only_auth=False,
                                     synthetic_oauth_flow_factory=None):
    """Build a lab-only Core app while reusing the Dashboard's signed sessions.

    The caller must prepare ``clients_db`` explicitly with synthetic data and
    pass any feature services through this trusted host boundary. This factory
    does not import ``auth.py`` and does not run initializers or migrations.
    """
    database_path = str(Path(clients_db).resolve())
    enabled = ({"legacy-support"} if enabled_plugins is None
               else set(enabled_plugins))
    ports = dict(plugin_ports or {})
    if "maily" in enabled and "maily" not in ports:
        raise ValueError("modular Dashboard lab requires explicit synthetic Maily ports")
    audit = audit_sink or LegacyAudit()
    if not callable(getattr(audit, "emit", None)):
        raise ValueError("modular Dashboard lab requires an AuditSink")
    if type(enable_synthetic_auth) is not bool:
        raise ValueError("enable_synthetic_auth must be an explicit boolean")
    if type(initialize_dashboard_preferences) is not bool:
        raise ValueError("initialize_dashboard_preferences must be an explicit boolean")
    if type(allow_source_tree) is not bool:
        raise ValueError("allow_source_tree must be an explicit boolean")
    if type(core_only_auth) is not bool:
        raise ValueError("core_only_auth must be an explicit boolean")
    if core_only_auth and not enable_synthetic_auth:
        raise ValueError("Core-only Dashboard auth requires explicit synthetic auth")
    if core_only_auth and not callable(synthetic_oauth_flow_factory):
        raise ValueError(
            "Core-only Dashboard auth requires an explicit synthetic OAuth flow factory")
    if core_only_auth and (
            not isinstance(synthetic_auth_fixtures, dict)
            or not synthetic_auth_fixtures
            or set(synthetic_auth_fixtures) - {
                "admin", "client", "client-a", "client-b", "delegate",
                "revoked-delegate"}
            or any(not isinstance(subject, str) or not subject
                   for subject in synthetic_auth_fixtures.values())):
        raise ValueError("Core-only Dashboard auth requires finite synthetic fixtures")
    lifecycle = LegacySessionLifecycle()
    identity_service = LegacySessionIdentity()
    account_selection = None
    if enable_synthetic_auth:
        from .lab_auth import LabIdentityService, LabSessionLifecycle
        lifecycle = LabSessionLifecycle()
        identity_service = LabIdentityService()
    if core_only_auth:
        from .legacy_modules.account_selection import LegacyAccountSelection
        account_selection = LegacyAccountSelection()
        oauth_flow = synthetic_oauth_flow_factory(
            identity_service=identity_service, sessions=lifecycle,
            fixtures=dict(synthetic_auth_fixtures))
    else:
        oauth_flow = None
    services = CoreServices(
        identity=identity_service,
        authorization=LegacyAuthorization(),
        audit=audit,
        sessions=lifecycle,
        client_context=legacy_client_context,
        hosting_context=legacy_hosting_context,
        plugin_ports=ports,
    )
    lab_root = str(Path(database_path).parent)
    host_config = {"FLAREBO_LAB": "1", "CLIENTS_DB": database_path}
    if enable_synthetic_auth:
        host_config.update(CORE_LAB_AUTH_ENABLED=True, CORE_LAB_ROOT=lab_root)
    app = create_modular_dashboard_app(
        secret_key=secret_key,
        services=services,
        enabled_plugins=enabled,
        config=config,
        template_folder=template_folder,
        include_legacy_support=True,
        include_legacy_dashboard=not core_only_auth,
        oauth_flow=oauth_flow,
        account_selection=account_selection,
        initialize_legacy_modules=False,
        host_config=host_config,
        allow_source_tree=allow_source_tree,
        include_core_dashboard_shell=core_only_auth,
        dashboard_preferences_store=dashboard_preferences_store,
        csrf_protector=SessionCSRF(
            session_token_key="csrf", form_token_fields=("csrf", "csrf_token")),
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
    app.extensions["47flare.audit"] = audit
    if initialize_dashboard_preferences:
        if app.config.get("FLAREBO_LAB") != "1":
            raise ValueError("dashboard preference schema is restricted to the lab")
        from legacy_dashboard_composition import initialize_dashboard_state
        initialize_dashboard_state(app)
    if enable_synthetic_auth and not core_only_auth:
        from .lab_auth import install_synthetic_lab_auth
        install_synthetic_lab_auth(
            app, fixtures=synthetic_auth_fixtures or {},
            state_store=oauth_state_store, audit=audit,
            sessions=lifecycle, identity_service=identity_service)
    if core_only_auth:
        app.extensions["47flare.dashboard.bootstrap"] = "modular-lab-core-only"
        app.extensions["47flare.account_selection"] = account_selection
        app.extensions["47flare.core.sessions"] = lifecycle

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
                # This lab composition owns only the Support navigation. The
                # global legacy catalogue can import/call unrelated modules
                # (including Maily); do not couple this bootstrap to them.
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
