"""Side-effect-free Core app factory; legacy dashboard bootstrap is not imported."""
from flask import Flask, jsonify, current_app
from werkzeug.exceptions import HTTPException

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
                    config=None, host_config=None, csrf_protector=None, template_folder=None):
    """Build a fresh host app and mount its plugins before returning it.

    ``host_config`` is Flask/application configuration. ``config`` remains the
    namespaced, non-secret CoreConfig consumed by plugins. Keeping these inputs
    separate prevents plugin settings from silently becoming host settings.
    """
    app = create_core_host_app(secret_key=secret_key, config=host_config,
                               template_folder=template_folder)
    app.add_url_rule("/core/health", "core_health", lambda: jsonify({"status": "ok"}))
    mount_core_plugins(
        app, services=services, sources=sources, enabled_plugins=enabled_plugins,
        trusted_plugins=trusted_plugins, config=config, csrf_protector=csrf_protector,
    )
    return app


def mount_core_plugins(app, *, services, sources=(), enabled_plugins=(), trusted_plugins=(),
                       config=None, csrf_protector=None):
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
    manager = PluginManager(app, services, config or CoreConfig(),
                            trusted_plugins=trusted_plugins, csrf_protector=csrf)
    manager.discover(sources)
    manager.activate(enabled_plugins)
    app.extensions["47flare.plugin_manager"] = manager
    return manager
