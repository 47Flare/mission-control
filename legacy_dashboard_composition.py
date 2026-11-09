"""Transitional composition adapters for the legacy Dashboard blueprints.

This module contains no route logic. It gives the existing blueprint modules a
Core Plugin Manager lifecycle until each module has a native package contract.
The legacy host remains responsible for configuration and feature capabilities.
"""
from __future__ import annotations

from dataclasses import replace
import importlib
import os
import secrets
from collections.abc import Mapping
from pathlib import Path

from flask import abort, redirect, request, session
from werkzeug.exceptions import HTTPException

from core.app import mount_core_plugins
from core.contracts import (CORE_API_VERSION, AuthorizationDecision,
                            AuthorizationRequest, CoreServices, Identity,
                            PluginManifest, CoreConfig)
from core.csrf import SessionCSRF
from core.legacy_adapters import (LegacyAudit, LegacyAuthorization,
                                  LegacyActivityReadService,
                                  LegacyCSRFGuard, LegacySessionIdentity,
                                  LegacySessionLifecycle, legacy_client_context,
                                  legacy_hosting_context)
from core.plugin_sources import activity_plugin_source
from core.plugins import PluginSource, lazy_module_factory


# Each route and method is explicitly covered. These host-side policies are an
# additional check; legacy handlers retain their existing resource checks.
_ROUTES = {
    "clients": {
        "admin_clients": {"GET": "admin:view"},
        "add_client_membership": {"POST": "admin:manage"},
        "assign_domain": {"POST": "admin:manage"},
        "change_domain": {"POST": "admin:manage"},
        "create_client": {"POST": "admin:manage"},
        "edit_client_page": {"GET": "admin:view"},
        "quick_assign_domain": {"POST": "admin:manage"},
        "revoke_client_membership": {"POST": "admin:manage"},
        "set_user_client_permissions": {"POST": "admin:manage"},
        "update_client": {"POST": "admin:manage"},
        "update_client_delegation": {"POST": "admin:manage"},
        "update_client_permissions": {"POST": "admin:manage"},
    },
    "client_portal": {
        "client_dashboard": {"GET": "account:access"},
        "client_history": {"GET": "monitoring:view"},
        "client_incident": {"GET": "monitoring:view"},
        "select_account": {"POST": "account:select"},
        "select_account_page": {"GET": "account:select"},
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
    # id, module, blueprint, policy key, initializers, plugin dependencies
    ("legacy-clients", "clients", "bp", "clients", (), ("legacy-core-foundation",)),
    ("legacy-client-portal", "clients", "portal_bp", "client_portal", (),
     ("legacy-core-foundation",)),
    ("legacy-activity", "activity", "bp", "activity", (),
     ("legacy-core-foundation", "legacy-hosting", "legacy-servers")),
    ("legacy-hosting", "hosting", "bp", "hosting", ("initialise",),
     ("legacy-core-foundation",)),
    ("legacy-servers", "servers", "bp", "servers", ("initialise",),
     ("legacy-core-foundation", "legacy-hosting")),
    ("legacy-databases", "databases", "bp", "databases", ("initialise",),
     ("legacy-core-foundation", "legacy-hosting", "legacy-servers")),
    ("legacy-email", "email_manager", "bp", "email_manager", ("initialise",),
     ("legacy-core-foundation",)),
    ("legacy-settings", "settings", "bp", "settings", ("initialise",),
     ("legacy-core-foundation", "legacy-email")),
    ("legacy-php", "php_manager", "bp", "php_manager", ("initialise",),
     ("legacy-core-foundation", "legacy-hosting")),
    ("legacy-resources", "resources", "bp", "resources", ("initialise",),
     ("legacy-core-foundation", "legacy-hosting")),
    ("legacy-domains", "domain_manager", "bp", "domain_manager", ("initialise",),
     ("legacy-core-foundation", "legacy-hosting")),
    ("legacy-files", "file_manager", "bp", "file_manager", (),
     ("legacy-core-foundation", "legacy-hosting")),
    ("legacy-support", "support", "bp", "support", ("initialise",),
     ("legacy-core-foundation",)),
)
_CORE_SOURCES = frozenset({"legacy-core-foundation", "legacy-dashboard-state"})
_MANDATORY_SOURCES = _CORE_SOURCES | frozenset({"legacy-client-portal"})
_ROUTE_MODULE_IDS = frozenset(item[0] for item in _MODULES if item[0] != "legacy-client-portal")
_PLUGIN_REPLACEMENTS = {
    "filer": frozenset({"legacy-files"}),
    "maily": frozenset({"legacy-email", "legacy-settings"}),
}
_MODULE_DEPENDENCIES = {item[0]: item[5] for item in _MODULES}
_MODULE_DEPENDENCIES.update({
    "legacy-core-foundation": (),
    "legacy-dashboard-state": ("legacy-core-foundation",),
    "legacy-account-backfills": (
        "legacy-core-foundation", "legacy-hosting", "legacy-servers",
        "legacy-databases", "legacy-email"),
})


def _configured_modules(raw):
    """Validate host-owned selection before importing optional legacy modules."""
    if raw is None:
        return frozenset(_ROUTE_MODULE_IDS)
    if isinstance(raw, str):
        values = [] if not raw.strip() else [part.strip() for part in raw.split(",")]
    elif isinstance(raw, (tuple, list, set, frozenset)):
        values = list(raw)
    else:
        raise ValueError("LEGACY_DASHBOARD_MODULES must be a comma-separated string or collection")
    if any(not isinstance(value, str) or not value for value in values):
        raise ValueError("LEGACY_DASHBOARD_MODULES contains an invalid module id")
    if len(values) != len(set(values)):
        raise ValueError("LEGACY_DASHBOARD_MODULES contains duplicate module ids")
    selected = frozenset(values)
    unknown = selected - _ROUTE_MODULE_IDS
    if unknown:
        raise ValueError("LEGACY_DASHBOARD_MODULES contains unknown or Core-owned ids")
    return selected


def modular_default_legacy_modules(enabled_plugins):
    """Select legacy screens not replaced by explicitly enabled Core plugins."""
    selected = set(_ROUTE_MODULE_IDS)
    for plugin_id in enabled_plugins:
        selected.difference_update(_PLUGIN_REPLACEMENTS.get(plugin_id, ()))
    return frozenset(selected)


def _validate_selection(selected):
    enabled = set(selected) | set(_MANDATORY_SOURCES)
    # Backfills are a separate, lab-gated lifecycle component and are only
    # present when the selected application includes all required source schemas.
    if set(_MODULE_DEPENDENCIES["legacy-account-backfills"]).issubset(enabled):
        enabled.add("legacy-account-backfills")
    for plugin_id in selected:
        missing = set(_MODULE_DEPENDENCIES[plugin_id]) - enabled
        if missing:
            raise ValueError(
                f"legacy module {plugin_id} requires explicit module(s): "
                + ", ".join(sorted(missing)))
    return frozenset(enabled)


class _BlueprintAdapter:
    def __init__(self, app, module_name, blueprint_name, policy_key, callbacks):
        self.app = app
        self.module_name = module_name
        self.blueprint_name = blueprint_name
        self.policy_key = policy_key
        self.callbacks = callbacks

    def register(self, context):
        module = importlib.import_module(self.module_name)
        context.add_blueprint(
            getattr(module, self.blueprint_name),
            policies=_ROUTES[self.policy_key],
        )

    def initialize(self, _context):
        if not self.callbacks:
            if self.module_name == "hosting":
                module = importlib.import_module(self.module_name)
                self.app.config["HOSTING_INVENTORY"] = module.inventory
            return
        module = importlib.import_module(self.module_name)
        if self.module_name == "hosting":
            self.app.config["HOSTING_INVENTORY"] = module.inventory
        if (self.module_name == "email_manager"
                and "maily.core" not in self.app.extensions):
            from maily.legacy_host import create_legacy_maily_services
            self.app.extensions["maily.core"] = create_legacy_maily_services()
        with self.app.app_context():
            for callback in self.callbacks:
                if (callback in {"migrate_client_permissions", "migrate_user_accounts"}
                        and self.app.config.get("FLAREBO_LAB") != "1"):
                    continue
                getattr(module, callback)()

    def shutdown(self, _context):
        return None


class _LegacyCoreFoundation:
    """Mandatory legacy-backed identity database service, not an optional UI."""

    def register(self, _context):
        return None

    def initialize(self, _context):
        import clients
        with self.app.app_context():
            clients.initialise()

    def __init__(self, app):
        self.app = app

    def shutdown(self, _context):
        return None


class _DashboardState:
    def __init__(self, app):
        self.app = app

    def register(self, _context):
        return None

    def initialize(self, _context):
        initialize_dashboard_state(self.app)

    def shutdown(self, _context):
        return None


def initialize_dashboard_state(app):
    """Create the existing additive pin tables in the caller's selected DB."""
    import clients
    with app.app_context(), clients.connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS dashboard_pins (
            principal TEXT NOT NULL, context_id TEXT NOT NULL, access_id TEXT NOT NULL,
            tool_path TEXT NOT NULL, position INTEGER NOT NULL,
            PRIMARY KEY(principal,context_id,access_id,tool_path))""")
        db.execute("""CREATE TABLE IF NOT EXISTS dashboard_pin_preferences (
            principal TEXT NOT NULL, context_id TEXT NOT NULL, access_id TEXT NOT NULL,
            PRIMARY KEY(principal,context_id,access_id))""")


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


def _activity_source(app, *, package_root=None):
    """Create Activity from an installed distribution or checked source tree."""
    return activity_plugin_source(
        package_root=package_root,
        allow_source_tree=(app.config.get("FLAREBO_LAB") == "1"
                           or os.environ.get("FLAREBO_LAB") == "1"),
    )


def legacy_dashboard_sources(app, *, package_root=None, initialize_on_startup=True):
    """Return the trusted source catalogue; activation is selected by the host."""
    sources = []
    sources.append(PluginSource(
        manifest=PluginManifest(
            name="legacy-core-foundation", version="1.0.0",
            entrypoint="legacy_dashboard_composition:_LegacyCoreFoundation",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION,
        ),
        loader=lambda: _LegacyCoreFoundation(app),
        initialize_on_startup=initialize_on_startup,
    ))

    for name, module_name, blueprint_name, policy_key, callbacks, dependencies in _MODULES:
        if name == "legacy-activity":
            continue
        sources.append(PluginSource(
            manifest=PluginManifest(
                name=name, version="1.0.0",
                entrypoint="legacy_dashboard_composition:_BlueprintAdapter",
                api_min=CORE_API_VERSION, api_max=CORE_API_VERSION,
                dependencies=dependencies,
            ),
            loader=lambda m=module_name, b=blueprint_name, p=policy_key, c=callbacks:
                _BlueprintAdapter(app, m, b, p, c),
            initialize_on_startup=initialize_on_startup,
        ))

    activity_source = _activity_source(app, package_root=package_root)
    if activity_source is not None:
        if not initialize_on_startup:
            activity_source = PluginSource(
                manifest=activity_source.manifest,
                loader=activity_source.loader,
                port_keys=activity_source.port_keys,
                initialize_on_startup=False,
            )
        sources.append(activity_source)

    sources.append(PluginSource(
        manifest=PluginManifest(
            name="legacy-account-backfills", version="1.0.0",
            entrypoint="legacy_dashboard_composition:_LegacyAccountBackfills",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION,
            dependencies=_MODULE_DEPENDENCIES["legacy-account-backfills"],
        ),
        loader=lambda: _LegacyAccountBackfills(app),
        initialize_on_startup=initialize_on_startup,
    ))

    sources.append(PluginSource(
        manifest=PluginManifest(
            name="legacy-dashboard-state", version="1.0.0",
            entrypoint="legacy_dashboard_composition:_DashboardState",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION,
            dependencies=_MODULE_DEPENDENCIES["legacy-dashboard-state"],
        ),
        loader=lambda: _DashboardState(app),
        initialize_on_startup=initialize_on_startup,
    ))
    return tuple(sources)


def mount_legacy_dashboard(app, *, csrf_protector=None, _package_root=None,
                           additional_sources=(), additional_enabled_plugins=(),
                           additional_trusted_plugins=(), plugin_ports=None,
                           plugin_config=None, initialize_on_startup=True,
                           services=None):
    """Mount the mandatory host foundation and configured legacy modules."""
    selected = _configured_modules(app.config.get("LEGACY_DASHBOARD_MODULES"))
    enabled = set(_validate_selection(selected))
    legacy_plugin_config = app.config.get("LEGACY_DASHBOARD_PLUGIN_CONFIG", {})
    if not isinstance(legacy_plugin_config, Mapping):
        raise ValueError("LEGACY_DASHBOARD_PLUGIN_CONFIG must be a mapping")
    if plugin_config is not None and not isinstance(plugin_config, CoreConfig):
        raise ValueError("plugin_config must be a CoreConfig")
    if services is None:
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
            plugin_ports={"legacy-activity": LegacyActivityReadService(),
                          **dict(plugin_ports or {})},
        )
    else:
        if not isinstance(services, CoreServices):
            raise ValueError("services must implement the CoreServices contract")
        ports = {"legacy-activity": LegacyActivityReadService(),
                 **dict(services.plugin_ports), **dict(plugin_ports or {})}
        services = replace(services, plugin_ports=ports)
        sessions = services.sessions
    sources = legacy_dashboard_sources(
        app, package_root=_package_root,
        initialize_on_startup=initialize_on_startup) + tuple(additional_sources)
    extra_enabled = set(additional_enabled_plugins)
    extra_trusted = set(additional_trusted_plugins)
    if extra_enabled - extra_trusted:
        raise ValueError("additional enabled plugins must be explicitly trusted")
    enabled.update(extra_enabled)
    trusted = frozenset(set(_MODULE_DEPENDENCIES) | extra_trusted)
    module_names = {"clients"}  # mandatory client identity/session routes
    for item in _MODULES:
        if item[0] in enabled:
            module_names.add("client_admin" if item[0] == "legacy-clients"
                             else item[1].split(".")[0])

    # The old Dashboard consistently answers anonymous blueprint requests with
    # 403. Keep that external contract before the Core guard's general 401.
    @app.before_request
    def legacy_blueprint_anonymous_status():
        endpoint = request.endpoint or ""
        if endpoint.partition(".")[0] not in module_names:
            return None
        if (endpoint == "clients.client_dashboard"
                and not (session.get("user_id") or session.get("client_id"))):
            return redirect("/dashboard/client/login")
        if LegacySessionIdentity().current_identity() is None:
            abort(403)
        return None

    if sessions is not None:
        app.extensions["47flare.core.sessions"] = sessions
    manager = mount_core_plugins(
        app, services=services, sources=sources, enabled_plugins=enabled,
        trusted_plugins=trusted,
        config=CoreConfig(values={**dict(legacy_plugin_config),
                                  **(dict(plugin_config.values)
                                     if plugin_config is not None else {})}),
        csrf_protector=csrf_protector or _LegacyDashboardCSRFGuard(),
    )
    def client_module_resource_check(client_id, module):
        # Transitional adapter: optional modules own their resource query, while
        # the Core client authority depends only on this host capability.
        plugin_id = {"databases": "legacy-databases", "email": "legacy-email"}.get(module)
        if plugin_id is None or manager.states.get(plugin_id) != "enabled":
            return False
        try:
            if module == "databases":
                implementation = importlib.import_module("databases")
                return bool(implementation.client_rows(client_id))
            implementation = importlib.import_module("email_manager")
            domains, _rows = implementation.client_domains(client_id)
            return bool(domains)
        except (ImportError, AttributeError, KeyError):
            return False

    app.extensions["47flare.client_module_resource_check"] = client_module_resource_check
    app.extensions["47flare.dashboard.enabled_legacy_modules"] = selected
    return manager


def legacy_support_event_label(*args, **kwargs):
    import support
    return support.event_label(*args, **kwargs)


def legacy_support_context_permission(context, operation):
    import support
    return support.context_permission(context, operation)


def legacy_support_unread_count(*, admin=False, context=None):
    import support
    return support.unread_count(admin=admin, context=context)
