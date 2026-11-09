"""Declarative catalogue and selection rules for legacy Dashboard modules.

This module contains only trusted composition metadata. It does not import
feature handlers, register routes, or run feature initializers.
"""
from __future__ import annotations


# Each route and method is explicitly covered. These host-side policies are an
# additional check; legacy handlers retain their existing resource checks.
ROUTES = {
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
        # This endpoint is classified as hosting by the existing module guard;
        # its handler separately checks hosting ownership.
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

# id, feature module, blueprint, route-policy key, initializers, dependencies
MODULES = (
    ("legacy-clients", "clients", "bp", "clients", (),
     ("legacy-core-foundation",)),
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

CORE_SOURCES = frozenset({"legacy-core-foundation", "legacy-dashboard-state"})
MANDATORY_SOURCES = CORE_SOURCES | frozenset({"legacy-client-portal"})
ROUTE_MODULE_IDS = frozenset(
    item[0] for item in MODULES if item[0] != "legacy-client-portal")
PLUGIN_REPLACEMENTS = {
    "filer": frozenset({"legacy-files"}),
    "maily": frozenset({"legacy-email", "legacy-settings"}),
}
MODULE_DEPENDENCIES = {item[0]: item[5] for item in MODULES}
MODULE_DEPENDENCIES.update({
    "legacy-core-foundation": (),
    "legacy-dashboard-state": ("legacy-core-foundation",),
    "legacy-account-backfills": (
        "legacy-core-foundation", "legacy-hosting", "legacy-servers",
        "legacy-databases", "legacy-email"),
})


def _configured_modules(raw):
    """Validate host-owned selection before importing optional legacy modules."""
    if raw is None:
        return frozenset(ROUTE_MODULE_IDS)
    if isinstance(raw, str):
        values = [] if not raw.strip() else [part.strip() for part in raw.split(",")]
    elif isinstance(raw, (tuple, list, set, frozenset)):
        values = list(raw)
    else:
        raise ValueError(
            "LEGACY_DASHBOARD_MODULES must be a comma-separated string or collection")
    if any(not isinstance(value, str) or not value for value in values):
        raise ValueError("LEGACY_DASHBOARD_MODULES contains an invalid module id")
    if len(values) != len(set(values)):
        raise ValueError("LEGACY_DASHBOARD_MODULES contains duplicate module ids")
    selected = frozenset(values)
    unknown = selected - ROUTE_MODULE_IDS
    if unknown:
        raise ValueError("LEGACY_DASHBOARD_MODULES contains unknown or Core-owned ids")
    return selected


def modular_default_legacy_modules(enabled_plugins):
    """Select legacy screens not replaced by explicitly enabled Core plugins."""
    selected = set(ROUTE_MODULE_IDS)
    for plugin_id in enabled_plugins:
        selected.difference_update(PLUGIN_REPLACEMENTS.get(plugin_id, ()))
    return frozenset(selected)


def _validate_selection(selected):
    """Include mandatory sources and reject selections with missing dependencies."""
    enabled = set(selected) | set(MANDATORY_SOURCES)
    # Backfills are separate and only available if every source schema is active.
    if set(MODULE_DEPENDENCIES["legacy-account-backfills"]).issubset(enabled):
        enabled.add("legacy-account-backfills")
    for plugin_id in selected:
        missing = set(MODULE_DEPENDENCIES[plugin_id]) - enabled
        if missing:
            raise ValueError(
                f"legacy module {plugin_id} requires explicit module(s): "
                + ", ".join(sorted(missing)))
    return frozenset(enabled)
