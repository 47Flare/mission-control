"""Modular Dashboard composition root over the Core API 1.1 plugin manager.

The caller supplies session, identity, authorization, audit and feature services.
This factory does not import ``auth.py``, initialize schemas, read credentials,
or enable plugins implicitly. Source-tree plugin loading is disabled unless
the host explicitly selects the development-only option.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from .app import (create_core_app, create_core_host_app, finalize_core_plugin_state,
                  mount_core_plugins, register_core_plugin_admin_routes,
                  prepare_core_plugin_lifecycle_admin,
                  register_core_plugin_lifecycle_admin_routes)
from .contracts import CoreServices
from .csrf import SessionCSRF
from .plugin_sources import TRUSTED_CORE_PLUGINS, core_plugin_sources


def _legacy_local_time(value):
    """Preserve the existing Lisbon timestamp presentation for legacy views."""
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


def create_modular_dashboard_app(*, secret_key, services, enabled_plugins=(),
                                 additional_plugin_specs=(),
                                 config=None, template_folder=None,
                                 include_legacy_support=False, csrf_protector=None,
                                 oauth_flow=None, account_selection=None, host_config=None,
                                 include_legacy_dashboard=False,
                                 initialize_legacy_modules=False,
                                 legacy_modules=None, allow_source_tree=False,
                                 include_legacy_monitoring=False,
                                 include_core_dashboard_shell=False,
                                 include_core_client_auth_routes=False,
                                 dashboard_read_model=None,
                                 dashboard_preferences_port=None,
                                 dashboard_preferences_store=None,
                                 plugin_state_store=None,
                                 acknowledge_plugin_state=True,
                                 synchronize_resource_registry_lifecycle=None,
                                  standalone_root=None,
                                  local_auth_components=None,
                                 plugin_lifecycle_store=None,
                                 approved_plugin_artifacts=(),
                                 lifecycle_installed_provider=None):
    """Compose an unpublished Dashboard app; activation is explicit and fail-closed.

    Plugin sources come from the static Core catalog plus any explicit,
    host-owned PluginDistributionSpec values. Specs extend the existing verified
    loader and are never inferred from arbitrary installed entry points.
    ``legacy-support`` is included only when requested. Maily requires the caller to supply its typed service
    bundle, while Filer/SQL adapters remain unavailable unless explicitly
    injected by the host. Legacy monitoring is a separate, read-only lab source:
    it is never selected implicitly and requires a synthetic host port.
    No operational configuration is inferred here.
    """
    enabled = set(enabled_plugins)
    if synchronize_resource_registry_lifecycle is None:
        synchronize_resource_registry_lifecycle = acknowledge_plugin_state
    additional_plugin_specs = tuple(additional_plugin_specs)
    host_values = dict(host_config or {})
    standalone = standalone_root is not None or local_auth_components is not None
    if standalone:
        if standalone_root is None or local_auth_components is None:
            raise ValueError("standalone composition requires an instance root and local auth blueprint")
        if csrf_protector is None:
            csrf_protector = getattr(local_auth_components, "csrf", None)
        elif csrf_protector is not getattr(local_auth_components, "csrf", None):
            raise ValueError("standalone Core and login routes must share one CSRF protector")
        root = Path(standalone_root).expanduser()
        if not root.is_absolute() or root.is_symlink() or not root.is_dir():
            raise ValueError("standalone instance root must be an existing absolute directory")
        if (host_values.get("FLAREBO_LAB") == "1" or oauth_flow is not None
                or (account_selection is not None and account_selection is not getattr(local_auth_components, "client_access", None))
                or include_legacy_dashboard
                or initialize_legacy_modules or include_legacy_support
                or include_legacy_monitoring or include_core_client_auth_routes
                or enabled or allow_source_tree
                or plugin_lifecycle_store is not None or approved_plugin_artifacts
                or lifecycle_installed_provider is not None):
            raise ValueError("standalone composition forbids laboratory, legacy, and optional plugins")
        if plugin_state_store is None:
            raise ValueError("standalone composition requires its own plugin-state store")
        session_service = getattr(services, "sessions", None)
        if any(not callable(getattr(session_service, method, None))
               for method in ("establish", "rotate_csrf", "renew", "expire", "invalidate")):
            raise ValueError("standalone composition requires Core session lifecycle services")
        if not include_core_dashboard_shell:
            raise ValueError("standalone composition requires the Core Dashboard shell")
        sources = core_plugin_sources(additional_plugin_specs=additional_plugin_specs)
        # The fixed Core catalog is also a host-owned approval boundary. In a
        # standalone deployment, trust only sources returned by that catalog
        # (plus the host-supplied external specs), never arbitrary metadata.
        trusted = {source.manifest.name for source in sources}
    else:
        sources = core_plugin_sources(
            allow_source_tree=allow_source_tree,
            additional_plugin_specs=additional_plugin_specs)
        trusted = set(TRUSTED_CORE_PLUGINS)
        trusted.update(spec.name for spec in additional_plugin_specs)
    if type(allow_source_tree) is not bool:
        raise ValueError("allow_source_tree must be an explicit boolean")
    if type(include_legacy_monitoring) is not bool:
        raise ValueError("include_legacy_monitoring must be an explicit boolean")
    if type(include_core_dashboard_shell) is not bool:
        raise ValueError("include_core_dashboard_shell must be an explicit boolean")
    if type(include_core_client_auth_routes) is not bool:
        raise ValueError("include_core_client_auth_routes must be an explicit boolean")
    if include_core_dashboard_shell and include_legacy_dashboard:
        raise ValueError("Core dashboard shell opt-in requires a Core-only composition")
    if include_core_client_auth_routes:
        if (not include_legacy_dashboard or host_values.get("FLAREBO_LAB") != "1"
                or oauth_flow is None or account_selection is None):
            raise ValueError(
                "Core client auth with legacy routes requires an explicit synthetic lab host")
        if initialize_legacy_modules:
            raise ValueError(
                "Core client auth composition must not initialize legacy modules")
        if legacy_modules is None:
            raise ValueError(
                "Core client auth composition requires an explicit legacy module selection")
        from legacy_dashboard_composition import _configured_modules
        if _configured_modules(legacy_modules) != frozenset({"legacy-hosting"}):
            raise ValueError(
                "Core client auth composition may mount only legacy-hosting")
        if not callable(host_values.get("HOSTING_INVENTORY")):
            raise ValueError(
                "Core client auth composition requires a synthetic hosting inventory port")
    elif include_legacy_dashboard and account_selection is not None:
        raise ValueError(
            "Core account selection with legacy routes requires explicit client auth composition")
    if (include_core_dashboard_shell and host_values.get("FLAREBO_LAB") != "1"
            and not standalone):
        raise ValueError("Core dashboard shell opt-in is restricted to the laboratory")
    if (include_core_dashboard_shell and not standalone
            and (oauth_flow is None or account_selection is None)):
        raise ValueError(
            "Core client home requires Core authentication and account-selection routes")
    if include_legacy_support:
        from .legacy_adapters import legacy_support_source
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
    csrf_guard = csrf_protector or SessionCSRF(
        session_token_key="csrf", form_token_fields=("csrf", "csrf_token"))
    if standalone and (
            getattr(local_auth_components, "services", None) is not services
            or getattr(local_auth_components, "csrf", None) is not csrf_guard
            or not callable(getattr(getattr(local_auth_components, "store", None),
                                   "admin_exists", None))
            or not callable(getattr(getattr(local_auth_components, "login_blueprint", None),
                                    "register", None))):
        raise ValueError("standalone auth components do not match the Core host")
    auth_blueprint = None
    if oauth_flow is not None:
        from .auth_routes import create_auth_blueprint
        auth_blueprint = create_auth_blueprint(
            oauth_flow=oauth_flow,
            identity_service=services.identity,
            sessions=services.sessions,
            csrf=csrf_guard,
            account_selection=account_selection,
            include_client_routes=(account_selection is not None
                                   and (not include_legacy_dashboard
                                        or include_core_client_auth_routes)),
        )
    elif standalone:
        if local_auth_components.store.admin_exists() is not True:
            raise ValueError("standalone Superadmin bootstrap is required before composition")
        auth_blueprint = local_auth_components.login_blueprint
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
        _register_user_preferences_api(app, services, csrf_guard)
        prepare_core_plugin_lifecycle_admin(
            app, store=plugin_lifecycle_store,
            approved_artifacts=approved_plugin_artifacts,
            installed_provider=lifecycle_installed_provider)
        if plugin_state_store is not None:
            app.extensions["47flare.plugin_state.store"] = plugin_state_store
            app.extensions["47flare.plugin_state.defer"] = True
        from flask import jsonify
        app.add_url_rule("/core/health", "core_health",
                         lambda: jsonify({"status": "ok"}))
        from legacy_dashboard_composition import mount_legacy_dashboard
        manager = mount_legacy_dashboard(
            app,
            csrf_protector=csrf_guard,
            additional_sources=sources,
            additional_enabled_plugins=enabled,
            additional_trusted_plugins=trusted,
            plugin_config=config,
            initialize_on_startup=initialize_legacy_modules,
            services=services,
            include_legacy_client_portal=not include_core_client_auth_routes,
        )
        if include_core_client_auth_routes:
            # The Core client landing route consumes this same selection port;
            # do not construct a second selector or rely on lab-wrapper wiring.
            app.extensions["47flare.account_selection"] = account_selection
            # The existing hosting detail template uses this host presentation
            # filter. Keep the legacy format without importing auth.py.
            app.jinja_env.filters.setdefault("local_time", _legacy_local_time)
        if auth_blueprint is not None:
            _register_core_auth_blueprint(
                app, auth_blueprint,
                include_client_routes=(account_selection is not None
                                        and (not include_legacy_dashboard
                                             or include_core_client_auth_routes)))
        _install_dashboard_shell(
            app, dashboard_read_model=dashboard_read_model,
            dashboard_preferences_port=dashboard_preferences_port,
            dashboard_preferences_store=dashboard_preferences_store,
            include_client_home=include_core_client_auth_routes)
        app.extensions["47flare.dashboard.bootstrap"] = (
            "modular-core-dashboard-client-auth" if include_core_client_auth_routes
            else "modular-core-dashboard")
        if oauth_flow is not None:
            app.extensions["47flare.identity.oauth_flow"] = oauth_flow
        register_core_plugin_admin_routes(app, plugin_state_store)
        register_core_plugin_lifecycle_admin_routes(app)
        if acknowledge_plugin_state:
            finalize_core_plugin_state(app)
        else:
            from .app import discard_pending_core_plugin_state
            discard_pending_core_plugin_state(app)
        return app
    app = create_core_app(
        secret_key=secret_key,
        services=services,
        sources=sources,
        enabled_plugins=enabled,
        trusted_plugins=trusted,
        config=config,
        host_config=host_values,
        csrf_protector=csrf_guard,
        template_folder=template_folder,
        plugin_state_store=plugin_state_store,
        plugin_lifecycle_store=plugin_lifecycle_store,
        approved_plugin_artifacts=approved_plugin_artifacts,
        lifecycle_installed_provider=lifecycle_installed_provider,
        synchronize_resource_registry_lifecycle=synchronize_resource_registry_lifecycle,
        _defer_plugin_state_apply=True,
        _standalone_root=standalone_root,
    )
    _register_user_preferences_api(app, services, csrf_guard)
    if standalone:
        app.extensions["47flare.standalone.plugin_catalog"] = tuple(
            source.manifest.name for source in sources)
    if auth_blueprint is not None:
        if standalone:
            _register_standalone_auth_blueprint(app, auth_blueprint)
            app.extensions["47flare.identity.local_auth"] = local_auth_components
        else:
            _register_core_auth_blueprint(
                app, auth_blueprint,
                include_client_routes=(account_selection is not None
                                       and not include_legacy_dashboard))
    if include_core_dashboard_shell:
        # The modular client-home route resolves the already validated
        # selection port from the host app, whether or not legacy blueprints
        # are mounted. The legacy composition path wires this above; keep the
        # Core-only composition on the same authenticated selection service.
        if account_selection is not None:
            app.extensions["47flare.account_selection"] = account_selection
        _install_dashboard_shell(
            app, dashboard_read_model=dashboard_read_model,
            dashboard_preferences_port=dashboard_preferences_port,
            dashboard_preferences_store=dashboard_preferences_store,
            include_client_home=(account_selection is not None))
    app.extensions["47flare.dashboard.bootstrap"] = "modular-core"
    if oauth_flow is not None:
        app.extensions["47flare.identity.oauth_flow"] = oauth_flow
    register_core_plugin_admin_routes(app, plugin_state_store)
    if acknowledge_plugin_state:
        finalize_core_plugin_state(app)
    else:
        from .app import discard_pending_core_plugin_state
        discard_pending_core_plugin_state(app)
    return app


def _register_user_preferences_api(app, services, csrf_guard):
    provider = getattr(services, "user_preferences", None)
    if provider is None:
        return
    from .user_preferences_routes import register_user_preferences_routes
    register_user_preferences_routes(
        app, provider=provider, identity_service=services.identity, csrf=csrf_guard)
    from flask import g

    @app.before_request
    def _resolve_core_user_preferences_for_request():
        try:
            snapshot = provider.current()
            g.core_preferences_language = "en" if snapshot.language == "en" else "pt"
            g.core_preferences_theme = snapshot.theme
        except Exception:
            # Anonymous routes and older host compositions retain browser locale.
            g.core_preferences_language = None

    @app.context_processor
    def _core_user_preferences_template_context():
        try:
            snapshot = provider.current()
            return {"core_user_preferences": {
                "language": snapshot.language,
                "language_preference": snapshot.language_preference,
                "theme": snapshot.theme,
            }}
        except Exception:
            return {"core_user_preferences": None}


def _install_dashboard_shell(app, *, dashboard_read_model=None,
                              dashboard_preferences_port=None,
                              dashboard_preferences_store=None,
                              include_client_home=False):
    """Inject the host's Dashboard read port before installing Core routes.

    The transitional adapter is selected only at this composition boundary.
    Independent hosts can supply their own implementation without importing
    legacy handlers into ``core.dashboard_shell``.
    """
    read_model = dashboard_read_model
    if read_model is None:
        from .legacy_modules.dashboard_read_model import LegacyDashboardReadModel
        read_model = LegacyDashboardReadModel()
    if not callable(getattr(read_model, "read", None)):
        raise ValueError("Dashboard composition requires a read-model port")
    if dashboard_preferences_port is not None and dashboard_preferences_store is not None:
        raise ValueError("provide a Dashboard preferences port or store, not both")
    preferences_port = dashboard_preferences_port
    if preferences_port is None:
        from .legacy_modules.dashboard_preferences import LegacyDashboardPreferences
        # The adapter owns a lazy Core SQLite factory by default. Composition
        # does not import the legacy clients module or open a database.
        preferences_port = (LegacyDashboardPreferences()
                            if dashboard_preferences_store is None else
                            LegacyDashboardPreferences(store=dashboard_preferences_store))
    if not all(callable(getattr(preferences_port, method, None))
               for method in ("read", "update")):
        raise ValueError("Dashboard composition requires a preferences port")
    app.extensions["47flare.dashboard.read_model"] = read_model
    app.extensions["47flare.dashboard.preferences"] = preferences_port
    from .dashboard_shell import install_modular_dashboard_shell
    install_modular_dashboard_shell(app, include_client_home=include_client_home)


def _register_core_auth_blueprint(app, blueprint, *, include_client_routes):
    """Register host authentication only after checking route collisions."""
    existing = {(rule.rule, method) for rule in app.url_map.iter_rules()
                for method in rule.methods if method not in {"HEAD", "OPTIONS"}}
    proposed = {
        ("/dashboard/login", "GET"),
        ("/dashboard/login/google", "GET"),
        ("/auth/google/callback", "GET"),
        ("/dashboard/logout", "POST"),
    }
    if include_client_routes:
        proposed.update({
            ("/dashboard/client/login", "GET"),
            ("/dashboard/client/login/google", "GET"),
            ("/dashboard/select-account", "GET"),
            ("/dashboard/select-account", "POST"),
        })
    collisions = existing & proposed
    if collisions:
        raise ValueError("Core authentication routes collide with existing routes")
    app.register_blueprint(blueprint)


def _register_standalone_auth_blueprint(app, blueprint):
    """Register host-owned local login routes after strict collision checks."""
    proposed = {
        ("/dashboard/login", "GET"),
        ("/dashboard/login", "POST"),
        ("/dashboard/client/login", "GET"),
        ("/dashboard/client/login", "POST"),
        ("/dashboard/activate", "GET"),
        ("/dashboard/activate", "POST"),
        ("/dashboard/client-activation.js", "GET"),
        ("/dashboard/select-account", "GET"),
        ("/dashboard/select-account", "POST"),
        ("/dashboard/client/password", "GET"),
        ("/dashboard/client/password", "POST"),
        ("/dashboard/client/resources", "GET"),
        ("/dashboard/client/resources/<resource_id>", "GET"),
        ("/dashboard/logout", "POST"),
        ("/dashboard/account/password", "GET"),
        ("/dashboard/account/password", "POST"),
        # Account-user administration is session-authenticated but separately
        # enforces the selected account manager role on every request.
        ("/dashboard/client/account/users", "GET"),
        ("/dashboard/client/account/users", "POST"),
    }
    before = {(rule.rule, method) for rule in app.url_map.iter_rules()
              for method in rule.methods if method not in {"HEAD", "OPTIONS"}}
    if not isinstance(getattr(blueprint, "name", None), str) or not blueprint.name:
        raise ValueError("standalone authentication requires a named Flask blueprint")
    existing = before
    if existing.intersection(proposed):
        raise ValueError("standalone authentication routes collide with the Core application")
    app.register_blueprint(blueprint)
    actual = {(rule.rule, method) for rule in app.url_map.iter_rules()
              for method in rule.methods if method not in {"HEAD", "OPTIONS"}}
    registered = actual - before
    required = {("/dashboard/login", "GET"), ("/dashboard/login", "POST"),
                ("/dashboard/logout", "POST")}
    if not required.issubset(registered) or not registered.issubset(proposed):
        raise ValueError("standalone authentication blueprint exposes unexpected routes")


def mount_legacy_support(app, *, csrf_protector=None):
    """Register the existing Support handlers through Core on a composing host app.

    This compatibility composition delegates to the same ``clients.py`` and
    ``support.py`` authorities as the legacy Dashboard. Call before serving the
    host; callers must discard the app if plugin composition fails.
    """
    from .legacy_adapters import (LegacyAudit, LegacyAuthorization, LegacyCSRFGuard,
                                  LegacySessionIdentity, LegacySessionLifecycle,
                                  legacy_client_context, legacy_hosting_context,
                                  legacy_support_source)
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
