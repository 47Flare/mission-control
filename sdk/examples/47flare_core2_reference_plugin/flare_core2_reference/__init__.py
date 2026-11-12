"""Minimal reference plugin; all route policy is enforced by the Core host."""
from importlib.resources import files

from flask import Blueprint, jsonify


class Core2ReferencePlugin:
    def register(self, context):
        blueprint = Blueprint(
            "core2_reference", __name__, root_path=str(files(__package__)))

        @blueprint.get("/reference/status")
        def status():
            return jsonify({"plugin": "core2-reference", "status": "ok"})

        # Uses the Core authenticated-account policy; it owns no permissions.
        context.add_blueprint(blueprint, permission="core:authenticated")
        context.add_menu_item({
            "key": "reference.status",
            "label": {"pt": "Estado de referência", "en": "Reference status"},
            "endpoint": "core2_reference.status",
        })

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


def create_plugin():
    return Core2ReferencePlugin()
