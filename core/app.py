"""Side-effect-free Core app factory; legacy dashboard bootstrap is not imported."""
from flask import Flask, jsonify

from .contracts import CoreConfig
from .csrf import SessionCSRF
from .plugins import PluginManager


def create_core_app(*, secret_key, services, sources=(), enabled_plugins=(), trusted_plugins=(), config=None):
    if not isinstance(secret_key, (str, bytes)):
        raise ValueError("Core requires a session signing key")
    key_size = len(secret_key.encode("utf-8")) if isinstance(secret_key, str) else len(secret_key)
    if key_size < 32:
        raise ValueError("Core session signing key must contain at least 32 bytes")
    app = Flask(__name__)
    app.secret_key = secret_key
    app.config.update(TESTING=False, SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax")
    csrf = SessionCSRF()
    app.jinja_env.globals["core_csrf_token"] = csrf.token
    app.extensions["47flare.csrf"] = csrf
    app.add_url_rule("/core/health", "core_health", lambda: jsonify({"status": "ok"}))
    manager = PluginManager(app, services, config or CoreConfig(),
                            trusted_plugins=trusted_plugins, csrf_protector=csrf)
    manager.discover(sources)
    manager.activate(enabled_plugins)
    app.extensions["47flare.plugin_manager"] = manager
    return app
