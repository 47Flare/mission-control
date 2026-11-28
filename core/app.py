"""Side-effect-free Core app factory; legacy dashboard bootstrap is not imported."""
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
                    synchronize_resource_registry_lifecycle=True,
                    _defer_plugin_state_apply=False, _standalone_root=None):
    """Build a fresh host app and mount its plugins before returning it.

    ``host_config`` is Flask/application configuration. ``config`` remains the
    namespaced, non-secret CoreConfig consumed by plugins. Keeping these inputs
    separate prevents plugin settings from silently becoming host settings.
    """
    app = create_core_host_app(secret_key=secret_key, config=host_config,
                               template_folder=template_folder)
    if _standalone_root is not None:
        root = Path(_standalone_root).expanduser()
        if not root.is_absolute() or root.is_symlink() or not root.is_dir():
            raise ValueError("standalone instance root must be an existing absolute directory")
        app.extensions["47flare.standalone.root"] = root.resolve(strict=True)
    app.add_url_rule("/core/health", "core_health", lambda: jsonify({"status": "ok"}))
    prepare_core_plugin_lifecycle_admin(
        app, store=plugin_lifecycle_store,
        approved_artifacts=approved_plugin_artifacts,
        installed_provider=lifecycle_installed_provider)
    mount_core_plugins(
        app, services=services, sources=sources, enabled_plugins=enabled_plugins,
        trusted_plugins=trusted_plugins, config=config, csrf_protector=csrf_protector,
        plugin_state_store=plugin_state_store,
        synchronize_resource_registry_lifecycle=synchronize_resource_registry_lifecycle,
        _defer_plugin_state_apply=_defer_plugin_state_apply,
    )
    if not _defer_plugin_state_apply:
        register_core_plugin_admin_routes(app, plugin_state_store)
        finalize_core_plugin_state(app)
    register_core_plugin_lifecycle_admin_routes(app)
    return app


def mount_core_plugins(app, *, services, sources=(), enabled_plugins=(), trusted_plugins=(),
                       config=None, csrf_protector=None, plugin_state_store=None,
                       synchronize_resource_registry_lifecycle=True,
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
    # Report a mismatch at the serving boundary even when it originates in
    # discovery or dependency resolution rather than plugin registration.
    # Only enum values controlled by Core enter the private service log.
    safe_states = {"enabled", "disabled", "missing", "failed", "untrusted",
                   "incompatible", "dependency_failed", "discovered"}
    safe_codes = {"enabled", "compatible", "initialization_failed", "plugin_not_found",
                  "plugin_not_allowlisted", "core_api_incompatible", "dependency_not_enabled",
                  "dependency_unavailable", "dependency_failed", "disabled_by_configuration"}
    for plugin_id in sorted(enabled_plugins):
        state = manager.states.get(plugin_id, "missing")
        if state != "enabled":
            diagnostic = manager.diagnostics.get(plugin_id, {})
            code = diagnostic.get("code") if isinstance(diagnostic, dict) else None
            app.logger.error("plugin_composition_mismatch plugin=%s state=%s diagnostic=%s",
                             plugin_id, state if state in safe_states else "unknown",
                             code if code in safe_codes else "unknown")
    app.extensions["47flare.plugin_manager"] = manager
    resource_registry = getattr(services, "resource_registry", None)
    if resource_registry is not None and synchronize_resource_registry_lifecycle:
        resource_registry.synchronize_lifecycle({
            plugin_id: state == "enabled" for plugin_id, state in manager.states.items()
        })
        app.extensions["47flare.resource_registry"] = resource_registry
    elif resource_registry is not None:
        # Auxiliary compositions share the Registry database but are not
        # authoritative about provider lifecycle. Their partial composition
        # must never deactivate providers or advance their epochs.
        app.extensions["47flare.resource_registry"] = resource_registry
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
    manager = app.extensions.get("47flare.plugin_manager")
    if manager is not None:
        manager.applied_composition_id = composition_id
    app.extensions["47flare.plugin_state.composition_id"] = composition_id
    return True


def discard_pending_core_plugin_state(app):
    """Drop a non-serving composition's pending applied-state acknowledgement.

    Background workers may compose plugins to obtain approved task handlers,
    but only the serving Dashboard owns the applied-state record.
    """
    return app.extensions.pop("47flare.plugin_state.pending", None) is not None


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
        app, *, store=None, approved_artifacts=(), installed_provider=None):
    """Validate optional lifecycle setup before any plugin factory is loaded."""
    if store is None:
        if approved_artifacts or installed_provider is not None:
            raise ValueError("plugin lifecycle inputs require an explicit host-owned journal")
        return False
    from .plugin_lifecycle_admin import prepare_core_plugin_lifecycle_admin as prepare
    return prepare(
        app, store=store, approved_artifacts=approved_artifacts,
        installed_provider=installed_provider)
