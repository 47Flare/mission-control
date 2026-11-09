"""Minimal external plugin example; it does not import the Core package."""
from importlib.resources import files

from flask import Blueprint, jsonify


class ExamplePlugin:
    def register(self, context):
        # The verified importer deliberately doesn't emulate SourceFileLoader.
        # Flask needs an explicit resource root; Core exposes it through the
        # standard importlib.resources protocol for package-owned assets.
        blueprint = Blueprint(
            "flare_example_plugin", __name__,
            root_path=str(files(__package__)),
        )

        @blueprint.get("/example")
        def index():
            return jsonify({
                "plugin": "example",
                "status": "ok",
            })

        @blueprint.post("/example/action")
        def action():
            return jsonify({"plugin": "example", "result": "accepted"})

        context.add_blueprint(blueprint, policies={
            "index": {"GET": "example:view"},
            "action": {"POST": "example:manage"},
        })
        context.add_menu_item({
            "key": "example.home",
            "label": {"pt": "Exemplo", "en": "Example"},
            "endpoint": "flare_example_plugin.index",
            "permission": "example:view",
        })

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


def create_plugin():
    """Entry point required by the Core distribution contract."""
    return ExamplePlugin()
