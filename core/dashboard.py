"""Modular Dashboard composition root over the Core API 1.1 plugin manager.

The caller supplies session, identity, authorization, audit and feature services.
This factory does not import ``auth.py``, initialize schemas, read credentials,
or enable plugins implicitly. Source-tree plugin loading is disabled unless
the host explicitly selects the development-only option.
"""
from __future__ import annotations

from datetime import timedelta

from .app import create_core_app, create_core_host_app, mount_core_plugins
from .contracts import CoreServices
from .csrf import SessionCSRF
from .legacy_adapters import (LegacyAudit, LegacyAuthorization, LegacyCSRFGuard,
                              LegacySessionIdentity, LegacySessionLifecycle, legacy_client_context,
                              legacy_hosting_context, legacy_support_source)
from .plugin_sources import TRUSTED_CORE_PLUGINS, core_plugin_sources


def create_modular_dashboard_app(*, secret_key, services, enabled_plugins=(),
                                 config=None, template_folder=None,
                                 include_legacy_support=False, csrf_protector=None,
                                 oauth_flow=None, host_config=None,
                                 include_legacy_dashboard=False,
                                 initialize_legacy_modules=False,
                                 legacy_modules=None, allow_source_tree=False,
                                 include_legacy_monitoring=False):
    """Compose an unpublished Dashboard app; activation is explicit and fail-closed.

    Plugin sources are the static Core catalog. ``legacy-support`` is included
    only when requested. Maily requires the caller to supply its typed service
    bundle, while Filer/SQL adapters remain unavailable unless explicitly
    injected by the host. Legacy monitoring is a separate, read-only lab source:
    it is never selected implicitly and requires a synthetic host port.
    No operational configuration is inferred here.
    """
    enabled = set(enabled_plugins)
    if type(allow_source_tree) is not bool:
        raise ValueError("allow_source_tree must be an explicit boolean")
    if type(include_legacy_monitoring) is not bool:
        raise ValueError("include_legacy_monitoring must be an explicit boolean")
    sources = core_plugin_sources(allow_source_tree=allow_source_tree)
    trusted = set(TRUSTED_CORE_PLUGINS)
    host_values = dict(host_config or {})
    if include_legacy_support:
        trusted.add("legacy-support")
        if not include_legacy_dashboard:
            sources += (legacy_support_source(),)
    if include_legacy_monitoring:
        if not include_legacy_dashboard or host_values.get("FLAREBO_LAB") != "1":
            raise ValueError(
                "legacy monitoring is restricted to an explicit modular lab host")
        port_name = "legacy-monitoring-monitor"
        provider = services.plugin_ports.get(port_name)
        required = ("get_status", "get_history", "get_domain_context", "get_incident")
        if provider is None or any(not callable(getattr(provider, name, None))
                                   for name in required):
            raise ValueError("legacy monitoring requires an explicit synthetic read port")
        from legacy_dashboard_composition import legacy_monitoring_sources
        sources += legacy_monitoring_sources(initialize_on_startup=False)
        enabled.add("legacy-monitoring")
        trusted.add("legacy-monitoring")
    if "maily" in enabled and "maily" not in services.plugin_ports:
        raise ValueError("Maily activation requires an explicit host service bundle")
    if oauth_flow is not None and not all(
            callable(getattr(oauth_flow, name, None))
            for name in ("start", "callback", "logout", "renew", "expire")):
        # Validate host composition before creating or initializing any plugins.
        raise ValueError("OAuth flow must implement the Core host contract")
    # Match the established legacy cookie policy: a four-hour absolute
    # permanent-session lifetime, refreshed only when the session changes.
    # Hosts may override either value explicitly through host_config.
    host_values.setdefault("PERMANENT_SESSION_LIFETIME", timedelta(hours=4))
    host_values.setdefault("SESSION_REFRESH_EACH_REQUEST", False)
    if include_legacy_dashboard:
        if initialize_legacy_modules and host_values.get("FLAREBO_LAB") != "1":
            raise ValueError("legacy module initialization is restricted to explicit lab mode")
        from legacy_dashboard_composition import modular_default_legacy_modules
        host_values["LEGACY_DASHBOARD_MODULES"] = (
            legacy_modules if legacy_modules is not None
            else modular_default_legacy_modules(enabled))
        app = create_core_host_app(
            secret_key=secret_key, config=host_values, template_folder=template_folder)
        from flask import jsonify
        app.add_url_rule("/core/health", "core_health",
                         lambda: jsonify({"status": "ok"}))
        from legacy_dashboard_composition import mount_legacy_dashboard
        manager = mount_legacy_dashboard(
            app,
            csrf_protector=csrf_protector or SessionCSRF(
                session_token_key="csrf", form_token_fields=("csrf", "csrf_token")),
            additional_sources=sources,
            additional_enabled_plugins=enabled,
            additional_trusted_plugins=trusted,
            plugin_config=config,
            initialize_on_startup=initialize_legacy_modules,
            services=services,
        )
        from .dashboard_shell import install_modular_dashboard_shell
        install_modular_dashboard_shell(app)
        app.extensions["47flare.dashboard.bootstrap"] = "modular-core-dashboard"
        if oauth_flow is not None:
            app.extensions["47flare.identity.oauth_flow"] = oauth_flow
        return app
    app = create_core_app(
        secret_key=secret_key,
        services=services,
        sources=sources,
        enabled_plugins=enabled,
        trusted_plugins=trusted,
        config=config,
        host_config=host_values,
        csrf_protector=csrf_protector or SessionCSRF(
            session_token_key="csrf", form_token_fields=("csrf", "csrf_token")),
        template_folder=template_folder,
    )
    app.extensions["47flare.dashboard.bootstrap"] = "modular-core"
    if oauth_flow is not None:
        app.extensions["47flare.identity.oauth_flow"] = oauth_flow
    return app


def mount_legacy_support(app, *, csrf_protector=None):
    """Register the existing Support handlers through Core on a composing host app.

    This compatibility composition delegates to the same ``clients.py`` and
    ``support.py`` authorities as the legacy Dashboard. Call before serving the
    host; callers must discard the app if plugin composition fails.
    """
    services = CoreServices(
        identity=LegacySessionIdentity(),
        authorization=LegacyAuthorization(),
        audit=LegacyAudit(),
        sessions=LegacySessionLifecycle(),
        client_context=legacy_client_context,
        hosting_context=legacy_hosting_context,
    )
    return mount_core_plugins(
        app,
        services=services,
        sources=(legacy_support_source(),),
        enabled_plugins={"legacy-support"},
        trusted_plugins={"legacy-support"},
        csrf_protector=csrf_protector or LegacyCSRFGuard(),
    )
