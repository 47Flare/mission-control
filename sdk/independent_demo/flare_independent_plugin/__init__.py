"""Independent example package; imports no 47Flare Core modules."""
from importlib.resources import files
from importlib.metadata import version

from flask import Blueprint, jsonify


class IndependentDemoPlugin:
    def register(self, context):
        blueprint = Blueprint(
            "flare_independent_plugin", __name__,
            root_path=str(files(__package__)),
        )

        @blueprint.get("/independent-demo")
        def index():
            return jsonify({
                "plugin": "independent-demo",
                "version": version("47flare-independent-demo"),
                "status": "ok",
            })

        @blueprint.post("/independent-demo/action")
        def action():
            return jsonify({"plugin": "independent-demo", "result": "accepted"})

        context.add_blueprint(blueprint, policies={
            "index": {"GET": "independent-demo:view"},
            "action": {"POST": "independent-demo:manage"},
        })
        context.add_menu_item({
            "key": "independent-demo.home",
            "label": {"pt": "Demonstração independente", "en": "Independent demo"},
            "endpoint": "flare_independent_plugin.index",
            "permission": "independent-demo:view",
        })

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


def create_plugin():
    """Factory declared by the distribution's public Core entry point."""
    return IndependentDemoPlugin()
