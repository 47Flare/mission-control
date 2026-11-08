"""Transitional composition adapters for the legacy Dashboard blueprints.

This module contains no route logic. It gives the existing blueprint modules a
Core Plugin Manager lifecycle until each module has a native package contract.
The legacy host remains responsible for configuration and feature capabilities.
"""
from __future__ import annotations

import importlib
import secrets

from flask import abort, redirect, request, session
from werkzeug.exceptions import HTTPException

from core.app import mount_core_plugins
from core.contracts import (CORE_API_VERSION, AuthorizationDecision,
                            AuthorizationRequest, CoreServices, Identity,
                            PluginManifest)
from core.csrf import SessionCSRF
from core.legacy_adapters import (LegacyAudit, LegacyAuthorization,
                                  LegacyCSRFGuard, LegacySessionIdentity,
                                  LegacySessionLifecycle, legacy_client_context,
                                  legacy_hosting_context)
from core.plugins import PluginSource


# Each route and method is explicitly covered. These host-side policies are an
# additional check; legacy handlers retain their existing resource checks.
_ROUTES = {
    "clients": {
        "admin_clients": {"GET": "admin:view"},
        "add_client_membership": {"POST": "admin:manage"},
        "assign_domain": {"POST": "admin:manage"},
        "change_domain": {"POST": "admin:manage"},
        "client_dashboard": {"GET": "account:access"},
        "client_history": {"GET": "monitoring:view"},
        "client_incident": {"GET": "monitoring:view"},
        "create_client": {"POST": "admin:manage"},
        "edit_client_page": {"GET": "admin:view"},
        "quick_assign_domain": {"POST": "admin:manage"},
        "revoke_client_membership": {"POST": "admin:manage"},
        "select_account": {"POST": "account:select"},
        "select_account_page": {"GET": "account:select"},
        "set_user_client_permissions": {"POST": "admin:manage"},
        "update_client": {"POST": "admin:manage"},
        "update_client_delegation": {"POST": "admin:manage"},
        "update_client_permissions": {"POST": "admin:manage"},
    },
    "activity": {"index": {"GET": "admin:view"}},
    "hosting": {
        "admin_detail": {"GET": "hosting:view"},
        "admin_list": {"GET": "hosting:view"},
        "assign": {"POST": "hosting:manage"},
        "client_detail": {"GET": "hosting:view"},
        "client_list": {"GET": "hosting:view"},
    },
    "databases": {
        "admin_list": {"GET": "databases:view"},
        "assign": {"POST": "databases:manage"},
        "client_list": {"GET": "databases:view"},
        "detail": {"GET": "databases:view"},
        "operation": {"POST": "databases:manage"},
        "provision": {"POST": "databases:manage"},
    },
    "email_manager": {
        "account_operation": {"POST": "email:manage"},
        "add_alias": {"POST": "email:manage"},
        "admin_domain": {"GET": "email:view"},
        "admin_lab": {"GET": "email:view"},
        "admin_list": {"GET": "email:view"},
        "client_create_account": {"POST": "email:manage"},
        "client_lab": {"GET": "email:view"},
        "client_list": {"GET": "email:view"},
        "create_account": {"POST": "email:manage"},
        "create_account_request": {"POST": "email:manage"},
        "create_domain": {"POST": "email:manage"},
        "lab_operation": {"POST": "email:manage"},
    },
    "settings": {
        "index": {"GET": "settings:infrastructure-view"},
        "mail_server": {"GET": "settings:infrastructure-view"},
        "test_mail_server": {"POST": "settings:infrastructure-manage"},
    },
    "servers": {
        # The existing URL and client_module_access_for_session classify this
        # endpoint as hosting. Its handler separately checks hosting ownership.
        "client_backups": {"GET": "hosting:view"},
        "client_servers": {"GET": "servers:view"},
        "create": {"POST": "servers:manage"},
        "detail": {"GET": "servers:view"},
        "domain": {"POST": "servers:manage"},
        "edit": {"POST": "servers:manage"},
        "index": {"GET": "servers:view"},
        "sync": {"POST": "servers:manage"},
    },
    "php_manager": {
        "admin_detail": {"GET": "php:view", "POST": "php:manage"},
        "admin_list": {"GET": "php:view"},
        "client_detail": {"GET": "php:view", "POST": "php:manage"},
        "client_list": {"GET": "php:view"},
    },
    "resources": {
        "admin_list": {"GET": "resources:view"},
        "client_list": {"GET": "resources:view"},
        "update": {"POST": "resources:manage"},
    },
    "domain_manager": {
        "admin_list": {"GET": "domains:view"},
        "client_list": {"GET": "domains:view"},
        "update": {"POST": "domains:manage"},
    },
    "file_manager": {
        "admin_content": {"GET": "files:view"},
        "admin_files": {"GET": "files:view"},
        "client_content": {"GET": "files:view"},
        "client_files": {"GET": "files:view"},
    },
    "support": {
        "mark_notifications_read": {"POST": "support:view"},
        "ticket_create": {"POST": "support:manage"},
        "ticket_detail": {"GET": "support:view"},
        "ticket_list": {"GET": "support:view"},
        "ticket_new": {"GET": "support:manage"},
        "ticket_reply": {"POST": "support:manage"},
        "ticket_update": {"POST": "support:manage"},
    },
}

_MODULES = (
    # id, import module, blueprint, initializer callbacks, dependencies
    ("legacy-clients", "clients", "bp", ("initialise",), ()),
    ("legacy-activity", "activity", "bp", (), ("legacy-clients",)),
    ("legacy-hosting", "hosting", "bp", ("initialise",), ("legacy-clients",)),
    ("legacy-servers", "servers", "bp", ("initialise",), ("legacy-clients",)),
    ("legacy-databases", "databases", "bp", ("initialise",),
     ("legacy-clients", "legacy-hosting", "legacy-servers")),
    ("legacy-email", "email_manager", "bp", ("initialise",), ("legacy-clients",)),
    ("legacy-settings", "settings", "bp", ("initialise",), ("legacy-email",)),
    ("legacy-php", "php_manager", "bp", ("initialise",), ("legacy-clients",)),
    ("legacy-resources", "resources", "bp", ("initialise",), ("legacy-clients",)),
    ("legacy-domains", "domain_manager", "bp", ("initialise",), ("legacy-clients",)),
    ("legacy-files", "file_manager", "bp", (), ("legacy-clients", "legacy-hosting")),
    ("legacy-support", "support", "bp", ("initialise",), ("legacy-clients",)),
)


class _BlueprintAdapter:
    def __init__(self, app, module_name, blueprint_name, callbacks):
        self.app = app
        self.module_name = module_name
        self.blueprint_name = blueprint_name
        self.callbacks = callbacks

    def register(self, context):
        module = importlib.import_module(self.module_name)
        context.add_blueprint(
            getattr(module, self.blueprint_name),
            policies=_ROUTES[self.module_name],
        )

    def initialize(self, _context):
        if not self.callbacks:
            return
        module = importlib.import_module(self.module_name)
        with self.app.app_context():
            for callback in self.callbacks:
                if (callback in {"migrate_client_permissions", "migrate_user_accounts"}
                        and self.app.config.get("FLAREBO_LAB") != "1"):
                    continue
                getattr(module, callback)()

    def shutdown(self, _context):
        return None


class _DashboardState:
    def __init__(self, app):
        self.app = app

    def register(self, _context):
        return None

    def initialize(self, _context):
        import clients
        with self.app.app_context(), clients.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS dashboard_pins (
                principal TEXT NOT NULL, context_id TEXT NOT NULL, access_id TEXT NOT NULL,
                tool_path TEXT NOT NULL, position INTEGER NOT NULL,
                PRIMARY KEY(principal,context_id,access_id,tool_path))""")
            db.execute("""CREATE TABLE IF NOT EXISTS dashboard_pin_preferences (
                principal TEXT NOT NULL, context_id TEXT NOT NULL, access_id TEXT NOT NULL,
                PRIMARY KEY(principal,context_id,access_id))""")

    def shutdown(self, _context):
        return None


class _LegacyAccountBackfills:
    """Run the two synthetic-only backfills after their source schemas exist."""

    def __init__(self, app):
        self.app = app

    def register(self, _context):
        return None

    def initialize(self, _context):
        if self.app.config.get("FLAREBO_LAB") != "1":
            return
        import clients
        with self.app.app_context():
            clients.migrate_client_permissions()
            clients.migrate_user_accounts()

    def shutdown(self, _context):
        return None


class _LegacyDashboardCSRFGuard(LegacyCSRFGuard):
    """Retain the existing sanitized Email CSRF rejection event."""

    def validate_current_request(self):
        if (request.endpoint == "email_manager.create_account_request"
                and not session.get("admin_sub")):
            import email_manager
            email_manager._log_create_form_rejection("superadmin_session")
            abort(403)
        try:
            return super().validate_current_request()
        except HTTPException as exc:
            if (exc.code == 403
                    and request.endpoint == "email_manager.create_account_request"):
                import email_manager
                email_manager._log_create_form_rejection("csrf")
            raise


def _write_legacy_identity(identity):
    """Write the existing legacy cookie fields through the shared lifecycle."""
    if not isinstance(identity, Identity) or identity.authenticated is not True:
        raise ValueError("authenticated Core identity is required")
    if identity.role == "superadmin":
        if not isinstance(identity.subject_id, str) or not identity.subject_id:
            raise ValueError("administrator subject is required")
        session.clear()
        session.permanent = True
        session["admin_sub"] = identity.subject_id
        return
    if identity.role != "client":
        raise ValueError("unsupported legacy session role")

    import clients
    with clients.connect() as db:
        row = db.execute(
            "SELECT i.id AS identity_id,i.user_id FROM user_identities i "
            "JOIN users u ON u.id=i.user_id AND u.active=1 "
            "WHERE i.provider='google' AND i.subject=?",
            (identity.subject_id,),
        ).fetchone()
    if not row:
        raise ValueError("authorized Google identity is unavailable")
    session.clear()
    session.permanent = True
    session["user_id"] = row["user_id"]
    session["identity_id"] = row["identity_id"]


def _renew_legacy_session():
    if LegacySessionIdentity().current_identity() is None:
        return False
    session.permanent = True
    session.modified = True
    return True


def legacy_dashboard_sources(app):
    """Return fixed, trusted compatibility sources; no directory discovery."""
    sources = []
    for name, module_name, blueprint_name, callbacks, dependencies in _MODULES:
        sources.append(PluginSource(
            manifest=PluginManifest(
                name=name, version="1.0.0",
                entrypoint="legacy_dashboard_composition:create_plugin",
                api_min=CORE_API_VERSION, api_max=CORE_API_VERSION,
                dependencies=dependencies,
            ),
            loader=lambda m=module_name, b=blueprint_name, c=callbacks:
                _BlueprintAdapter(app, m, b, c),
        ))

    sources.append(PluginSource(
        manifest=PluginManifest(
            name="legacy-account-backfills", version="1.0.0",
            entrypoint="legacy_dashboard_composition:create_plugin",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION,
            dependencies=("legacy-clients", "legacy-hosting", "legacy-servers",
                          "legacy-databases", "legacy-email"),
        ),
        loader=lambda: _LegacyAccountBackfills(app),
    ))

    sources.append(PluginSource(
        manifest=PluginManifest(
            name="legacy-dashboard-state", version="1.0.0",
            entrypoint="legacy_dashboard_composition:create_plugin",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION,
            dependencies=("legacy-clients",),
        ),
        loader=lambda: _DashboardState(app),
    ))
    return tuple(sources)


def mount_legacy_dashboard(app, *, csrf_protector=None):
    """Mount all retained legacy blueprints through one Core Plugin Manager."""
    import hosting
    app.config["HOSTING_INVENTORY"] = hosting.inventory
    if "maily.core" not in app.extensions:
        from maily.legacy_host import create_legacy_maily_services
        app.extensions["maily.core"] = create_legacy_maily_services()

    sessions = LegacySessionLifecycle(
        identity_writer=_write_legacy_identity,
        renewer=_renew_legacy_session,
    )
    services = CoreServices(
        identity=LegacySessionIdentity(),
        authorization=LegacyAuthorization(),
        audit=LegacyAudit(),
        sessions=sessions,
        client_context=legacy_client_context,
        hosting_context=legacy_hosting_context,
    )
    sources = legacy_dashboard_sources(app)
    trusted = frozenset(source.manifest.name for source in sources)
    enabled = trusted

    # The old Dashboard consistently answers anonymous blueprint requests with
    # 403. Keep that external contract before the Core guard's general 401.
    blueprint_names = frozenset(item[1].split(".")[0] for item in _MODULES)

    @app.before_request
    def legacy_blueprint_anonymous_status():
        endpoint = request.endpoint or ""
        if endpoint.partition(".")[0] not in blueprint_names:
            return None
        if (endpoint == "clients.client_dashboard"
                and not (session.get("user_id") or session.get("client_id"))):
            return redirect("/dashboard/client/login")
        if LegacySessionIdentity().current_identity() is None:
            abort(403)
        return None

    app.extensions["47flare.core.sessions"] = sessions
    return mount_core_plugins(
        app, services=services, sources=sources, enabled_plugins=enabled,
        trusted_plugins=trusted,
        csrf_protector=csrf_protector or _LegacyDashboardCSRFGuard(),
    )


def legacy_support_event_label(*args, **kwargs):
    import support
    return support.event_label(*args, **kwargs)


def legacy_support_context_permission(context, operation):
    import support
    return support.context_permission(context, operation)


def legacy_support_unread_count(*, admin=False, context=None):
    import support
    return support.unread_count(admin=admin, context=context)
