"""Side-effect-free Core app factory; legacy dashboard bootstrap is not imported."""
from collections.abc import Mapping
from dataclasses import replace
from types import MappingProxyType

from flask import Flask, jsonify, current_app
from werkzeug.exceptions import HTTPException
from uuid import uuid4
from pathlib import Path

from .contracts import CoreConfig
from .csrf import SessionCSRF
from .plugins import PluginManager


def _core_path_available(path):
    """Return whether a safe Dashboard path currently resolves in this app."""
    if not isinstance(path, str) or not path.startswith("/dashboard/"):
        return False
    try:
        current_app.url_map.bind("localhost").match(path, method="GET")
        return True
    except HTTPException:
        return False


def create_core_host_app(*, secret_key, config=None, import_name=None, template_folder=None):
    """Create the shared Flask host foundation without discovering plugins."""
    if not isinstance(secret_key, (str, bytes)):
        raise ValueError("Core requires a session signing key")
    key_size = len(secret_key.encode("utf-8")) if isinstance(secret_key, str) else len(secret_key)
    if key_size < 32:
        raise ValueError("Core session signing key must contain at least 32 bytes")
    import_name = import_name or __name__
    app = Flask(import_name) if template_folder is None else Flask(
        import_name, template_folder=template_folder)
    app.secret_key = secret_key
    app.config.update(TESTING=False, SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax")
    if config is not None:
        if not isinstance(config, dict):
            raise ValueError("Core host config must be a dictionary")
        app.config.update(config)
    return app


def create_core_app(*, secret_key, services, sources=(), enabled_plugins=(), trusted_plugins=(),
                    config=None, host_config=None, csrf_protector=None, template_folder=None,
                    plugin_state_store=None, plugin_lifecycle_store=None,
                    approved_plugin_artifacts=(), lifecycle_installed_provider=None,
                    _defer_plugin_state_apply=False, _standalone_root=None,
                    mail_service=None, mail_plugin_bindings=None,
                    event_lifecycle_store=None,
                    settings_access=None, settings_plugin_bindings=None,
                    settings_routes=False, event_subscription_store=None,
                    approved_event_subscriptions=None, event_publisher_store=None,
                    event_publisher_bindings=None, approved_plugin_event_types=None):
    """Build a fresh host app and mount its plugins before returning it.

    ``host_config`` is Flask/application configuration. ``config`` remains the
    namespaced, non-secret CoreConfig consumed by plugins. Keeping these inputs
    separate prevents plugin settings from silently becoming host settings.
    """
    app = create_core_host_app(secret_key=secret_key, config=host_config,
                               template_folder=template_folder)
    if ((event_subscription_store is None)
            != (approved_event_subscriptions is None)):
        raise ValueError("Core event administration requires both store and host allowlist")
    if event_subscription_store is not None:
        from .event_admin import validate_event_subscription_admin_config
        approved_event_subscriptions = validate_event_subscription_admin_config(
            event_subscription_store, approved_event_subscriptions)
    if _standalone_root is not None:
        root = Path(_standalone_root).expanduser()
        if not root.is_absolute() or root.is_symlink() or not root.is_dir():
            raise ValueError("standalone instance root must be an existing absolute directory")
        app.extensions["47flare.standalone.root"] = root.resolve(strict=True)
    sources = tuple(sources)
    trusted_plugins = frozenset(trusted_plugins)
    services = _with_mail_plugin_ports(
        services, sources=sources, trusted_plugins=trusted_plugins,
        mail_service=mail_service, bindings=mail_plugin_bindings)
    services = _with_settings_plugin_ports(
        services, sources=sources, trusted_plugins=trusted_plugins,
        settings_access=settings_access, bindings=settings_plugin_bindings)
    services = _with_event_publisher_plugin_ports(
        services, sources=sources, trusted_plugins=trusted_plugins,
        event_store=event_publisher_store, bindings=event_publisher_bindings,
        approved_event_types=approved_plugin_event_types)
    app.add_url_rule("/core/health", "core_health", lambda: jsonify({"status": "ok"}))
    prepare_core_plugin_lifecycle_admin(
        app, store=plugin_lifecycle_store,
        approved_artifacts=approved_plugin_artifacts,
        installed_provider=lifecycle_installed_provider,
        event_subscription_store=(event_lifecycle_store or event_subscription_store))
    mount_core_plugins(
        app, services=services, sources=sources, enabled_plugins=enabled_plugins,
        trusted_plugins=trusted_plugins, config=config, csrf_protector=csrf_protector,
        plugin_state_store=plugin_state_store,
        _defer_plugin_state_apply=_defer_plugin_state_apply,
    )
    if not _defer_plugin_state_apply:
        register_core_plugin_admin_routes(app, plugin_state_store)
        finalize_core_plugin_state(app)
    if event_subscription_store is not None:
        from .event_admin import register_core_event_subscription_admin_routes
        register_core_event_subscription_admin_routes(
            app, event_store=event_subscription_store,
            approved_event_subscriptions=approved_event_subscriptions)
    if type(settings_routes) is not bool:
        raise ValueError("Core settings route opt-in must be boolean")
    if settings_routes:
        if settings_access is None:
            raise ValueError("Core settings routes require an explicit settings adapter")
        from .configuration_routes import register_core_settings_routes
        register_core_settings_routes(app, settings_access)
    register_core_plugin_lifecycle_admin_routes(app)
    return app


def _with_mail_plugin_ports(services, *, sources, trusted_plugins,
                            mail_service, bindings):
    """Opt-in host composition of producer-scoped enqueue-only mail ports."""
    if mail_service is None and bindings is None:
        return services
    if mail_service is None or not isinstance(bindings, Mapping) or not bindings:
        raise ValueError("Core mail composition requires a service and explicit bindings")
    factory = getattr(mail_service, "scoped_plugin_ports", None)
    if not callable(factory):
        raise ValueError("Core mail service does not provide scoped plugin ports")

    existing = getattr(services, "plugin_ports", {})
    if not isinstance(existing, Mapping):
        raise ValueError("Core plugin capabilities must be a mapping")
    mail_ports = factory(bindings)
    if not isinstance(mail_ports, Mapping) or set(mail_ports) != set(bindings):
        raise ValueError("Core mail service returned invalid scoped ports")

    approved_keys = {
        key
        for source in sources
        if getattr(getattr(source, "manifest", None), "name", None) in trusted_plugins
        for key in getattr(source, "port_keys", ())
    }
    merged = dict(existing)
    for key, port in mail_ports.items():
        if key not in approved_keys:
            raise ValueError("Core mail capability is not allowlisted by a trusted plugin")
        if key in merged:
            raise ValueError("Core mail capability conflicts with an existing host port")
        merged[key] = port
    try:
        return replace(services, plugin_ports=MappingProxyType(merged))
    except (TypeError, ValueError) as exc:
        raise ValueError("Core mail composition requires immutable CoreServices") from exc


def _with_settings_plugin_ports(services, *, sources, trusted_plugins,
                                settings_access, bindings):
    """Compose fixed-identity settings ports only for trusted allowlisted plugins."""
    if settings_access is None and bindings is None:
        return services
    if settings_access is None or not isinstance(bindings, Mapping) or not bindings:
        raise ValueError("Core settings composition requires explicit bindings")
    factory = getattr(settings_access, "scoped_plugin_ports", None)
    if not callable(factory):
        raise ValueError("Core settings access does not provide scoped plugin ports")
    settings_ports = factory(bindings)
    if not isinstance(settings_ports, Mapping) or set(settings_ports) != set(bindings):
        raise ValueError("Core settings access returned invalid scoped ports")

    approved_bindings = {}
    trusted_sources = []
    for source in sources:
        plugin_id = getattr(getattr(source, "manifest", None), "name", None)
        if plugin_id not in trusted_plugins:
            continue
        trusted_sources.append(source)
        for key in getattr(source, "port_keys", ()):
            if key in approved_bindings:
                raise ValueError("Core settings capability is allowlisted by multiple plugins")
            approved_bindings[key] = plugin_id
    from types import SimpleNamespace
    from .plugin_registry import PluginRegistry
    registry = PluginRegistry(trusted_sources)
    expected_schemas = registry.settings_schemas_for_enabled(SimpleNamespace(
        states={plugin_id: "enabled" for plugin_id in bindings.values()}))
    actual_schemas = getattr(settings_access, "schemas", {})
    existing = getattr(services, "plugin_ports", {})
    if not isinstance(existing, Mapping):
        raise ValueError("Core plugin capabilities must be a mapping")
    merged = dict(existing)
    for key, port in settings_ports.items():
        if approved_bindings.get(key) != bindings[key]:
            raise ValueError("Core settings capability is not allowlisted for its plugin")
        if (bindings[key] not in expected_schemas
                or actual_schemas.get(bindings[key]) != expected_schemas[bindings[key]]):
            raise ValueError("Core settings schema does not match the approved plugin manifest")
        if key in merged:
            raise ValueError("Core settings capability conflicts with an existing host port")
        merged[key] = port
    try:
        return replace(services, plugin_ports=MappingProxyType(merged))
    except (TypeError, ValueError) as exc:
        raise ValueError("Core settings composition requires immutable CoreServices") from exc


def _with_event_publisher_plugin_ports(services, *, sources, trusted_plugins,
                                       event_store, bindings, approved_event_types):
    """Inject host-approved, producer-scoped event publishers into trusted plugins.

    The plugin receives only a publisher for globally scoped events. Account
    scope is deliberately absent until Core can derive it from authenticated
    request context rather than plugin-supplied data.
    """
    supplied = (event_store is not None, bindings is not None,
                approved_event_types is not None)
    if not any(supplied):
        return services
    if (not all(supplied) or not isinstance(bindings, Mapping) or not bindings
            or not isinstance(approved_event_types, Mapping)):
        raise ValueError("Core event publisher composition requires store, bindings, and host allowlist")
    factory = getattr(event_store, "scoped_publisher", None)
    if not callable(factory):
        raise ValueError("Core event store does not provide scoped publishers")
    if any(not isinstance(key, str) or not key for key in bindings):
        raise ValueError("Core event publisher binding key is invalid")
    if any(not isinstance(plugin_id, str) or not plugin_id
           for plugin_id in bindings.values()):
        raise ValueError("Core event publisher plugin binding is invalid")

    from .events import _EVENT_TYPE
    approved_by_plugin = {}
    for plugin_id, event_types in approved_event_types.items():
        if (not isinstance(plugin_id, str) or not isinstance(event_types, (set, frozenset, tuple, list))
                or not event_types or len(event_types) > 100
                or any(not isinstance(item, str) or _EVENT_TYPE.fullmatch(item) is None
                       or not item.startswith(plugin_id + ".") for item in event_types)
                or len(set(event_types)) != len(event_types)):
            raise ValueError("Core event publisher host allowlist is invalid")
        approved_by_plugin[plugin_id] = frozenset(event_types)
    if set(approved_by_plugin) != set(bindings.values()):
        raise ValueError("Core event publisher allowlist must match bound plugins")

    source_by_plugin = {}
    port_owners = {}
    for source in sources:
        manifest = getattr(source, "manifest", None)
        plugin_id = getattr(manifest, "name", None)
        if plugin_id in source_by_plugin:
            raise ValueError("Core event publisher source is ambiguous")
        source_by_plugin[plugin_id] = source
        for key in getattr(source, "port_keys", ()):
            if key in port_owners:
                raise ValueError("Core event publisher port is owned by multiple plugins")
            port_owners[key] = plugin_id

    existing = getattr(services, "plugin_ports", {})
    if not isinstance(existing, Mapping):
        raise ValueError("Core plugin capabilities must be a mapping")
    merged = dict(existing)
    if len(set(bindings.values())) != len(bindings):
        raise ValueError("Core event publisher bindings cannot reuse a plugin")
    for key, plugin_id in bindings.items():
        source = source_by_plugin.get(plugin_id)
        if (source is None or plugin_id not in trusted_plugins
                or port_owners.get(key) != plugin_id or key in merged):
            raise ValueError("Core event publisher binding is not owned by a trusted plugin")
        declared = frozenset(getattr(source.manifest, "event_types", ()))
        approved = approved_by_plugin.get(plugin_id, frozenset())
        if not declared or not approved or not approved.issubset(declared):
            raise ValueError("Core event publisher types are not declared and host-approved")
        merged[key] = factory(plugin_id, approved_event_types=approved)
    try:
        return replace(services, plugin_ports=MappingProxyType(merged))
    except (TypeError, ValueError) as exc:
        raise ValueError("Core event publisher composition requires immutable CoreServices") from exc


def mount_core_plugins(app, *, services, sources=(), enabled_plugins=(), trusted_plugins=(),
                       config=None, csrf_protector=None, plugin_state_store=None,
                       _defer_plugin_state_apply=False):
    """Mount the existing Plugin Manager into a host app that is not yet serving.

    Flask cannot roll back blueprint registrations. If discovery/activation fails,
    the host must discard this app instance; callers must mount during composition,
    before exposing the application to requests.
    """
    if "47flare.plugin_manager" in app.extensions:
        raise ValueError("a Core Plugin Manager is already mounted")
    csrf = csrf_protector or SessionCSRF()
    if not callable(getattr(csrf, "validate_current_request", None)):
        raise ValueError("Core requires a valid CSRF protector")
    app.jinja_env.globals["core_csrf_token"] = csrf.token
    # Shared template capability used to hide navigation for absent/disabled
    # optional route packages. It answers only from this app's route map.
    app.jinja_env.globals["core_path_available"] = _core_path_available
    app.extensions["47flare.csrf"] = csrf
    plugin_state_store = (plugin_state_store or
                          app.extensions.get("47flare.plugin_state.store"))
    _defer_plugin_state_apply = (_defer_plugin_state_apply or
                                 app.extensions.get("47flare.plugin_state.defer", False))
    if (plugin_state_store is not None and app.config.get("FLAREBO_LAB") != "1"
            and "47flare.standalone.root" not in app.extensions):
        raise ValueError("plugin state store requires an explicit lab host or standalone host")
    if plugin_state_store is not None:
        from .plugin_admin import validate_plugin_state_lab_path
        validate_plugin_state_lab_path(app, plugin_state_store)
    sources = tuple(sources)
    snapshot = None
    if plugin_state_store is not None:
        catalog_ids = tuple(sorted(
            set(trusted_plugins) | {source.manifest.name for source in sources}))
        snapshot = plugin_state_store.snapshot(
            catalog_ids, default_enabled=enabled_plugins)
        enabled_plugins = {name for name, desired in snapshot.desired.items() if desired}
    manager = PluginManager(app, services, config or CoreConfig(),
                            trusted_plugins=trusted_plugins, csrf_protector=csrf)
    manager.discover(sources)
    manager.activate(enabled_plugins)
    app.extensions["47flare.plugin_manager"] = manager
    if snapshot is not None:
        actual_states = {}
        for plugin_id in catalog_ids:
            state = manager.states.get(plugin_id, "missing")
            actual_states[plugin_id] = (
                state if state in {"enabled", "missing"} else "disabled")
        app.extensions["47flare.plugin_state.pending"] = (
            plugin_state_store, snapshot, catalog_ids, actual_states, uuid4().hex)
        if not _defer_plugin_state_apply:
            finalize_core_plugin_state(app)
    return manager


def finalize_core_plugin_state(app):
    """CAS-acknowledge a desired snapshot after the complete app composition."""
    pending = app.extensions.pop("47flare.plugin_state.pending", None)
    if pending is None:
        return None
    store, snapshot, _catalog_ids, actual_states, composition_id = pending
    # A failed/partial manager composition never reaches this function. Keep
    # only terminal manager states; the state store validates coverage and CAS.
    applied = store.record_applied_snapshot(snapshot, actual_states, composition_id)
    if applied is not True:
        raise RuntimeError("plugin state changed during composition; discard this app")
    app.extensions["47flare.plugin_state.composition_id"] = composition_id
    return True


def register_core_plugin_admin_routes(app, plugin_state_store):
    """Expose Plugin Manager routes only in a lab or explicit standalone host."""
    if plugin_state_store is None:
        return False
    if (app.config.get("FLAREBO_LAB") != "1"
            and "47flare.standalone.root" not in app.extensions):
        return False
    from .plugin_admin import register_core_plugin_admin_routes as register_routes
    register_routes(app, state_store=plugin_state_store)
    return True


def register_core_plugin_lifecycle_admin_routes(
        app):
    """Register the opt-in, lab-only lifecycle request API after Core setup."""
    if "47flare.plugin_lifecycle.store" not in app.extensions:
        return False
    from .plugin_lifecycle_admin import register_core_plugin_lifecycle_routes
    return register_core_plugin_lifecycle_routes(app)


def prepare_core_plugin_lifecycle_admin(
        app, *, store=None, approved_artifacts=(), installed_provider=None,
        event_subscription_store=None):
    """Validate optional lifecycle setup before any plugin factory is loaded."""
    if store is None:
        if approved_artifacts or installed_provider is not None:
            raise ValueError("plugin lifecycle inputs require an explicit host-owned journal")
        return False
    from .plugin_lifecycle_admin import prepare_core_plugin_lifecycle_admin as prepare
    return prepare(
        app, store=store, approved_artifacts=approved_artifacts,
        installed_provider=installed_provider,
        event_subscription_store=event_subscription_store)
