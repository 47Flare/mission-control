"""Side-effect-free Core app factory; legacy dashboard bootstrap is not imported."""
from flask import Flask, jsonify

from .contracts import CoreConfig
from .plugins import PluginManager


def create_core_app(*, services, sources=(), enabled_plugins=(), config=None):
    app = Flask(__name__)
    app.config.update(TESTING=False)
    app.add_url_rule("/core/health", "core_health", lambda: jsonify({"status": "ok"}))
    manager = PluginManager(app, services, config or CoreConfig())
    manager.discover(sources)
    manager.activate(enabled_plugins)
    app.extensions["47flare.plugin_manager"] = manager
    return app
