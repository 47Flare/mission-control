"""Complete, inert example of a Core API v1.1.0 plugin and host composition."""
from flask import Blueprint, render_template_string

from core import CORE_API_VERSION, create_core_app
from core.contracts import (AuthorizationDecision, CoreConfig, Identity,
                            PluginManifest)
from core.plugins import PluginSource


class _Services:
    def current_identity(self):
        return Identity("synthetic-user", "synthetic-account", "user")

    def authorize(self, request):
        return AuthorizationDecision(request.permission in {"sample:view", "sample:manage"})

    def emit(self, event, fields):
        return None


class SamplePlugin:
    def register(self, context):
        blueprint = Blueprint("sample_plugin", __name__)
        blueprint.add_url_rule("/sample", "index", self.index, methods=["GET"])
        blueprint.add_url_rule("/sample/mutate", "mutate", self.mutate, methods=["POST"])
        context.add_blueprint(blueprint, permission="sample:view")
        context.add_permission("sample:manage")
        context.add_menu_item({
            "key": "sample-plugin.home",
            "label": {"pt": "Exemplo", "en": "Example"},
            "endpoint": "sample_plugin.index",
            "permission": "sample:view",
        })

    def initialize(self, context):
        return None

    def shutdown(self, context):
        return None

    @staticmethod
    def index():
        return render_template_string(
            '<form method="post" action="/sample/mutate">'
            '<input name="csrf_token" value="{{ core_csrf_token() }}">'
            '<button>Save</button></form>')

    @staticmethod
    def mutate():
        return "saved"


def create_plugin():
    return SamplePlugin()


def create_app():
    services = _Services()
    services.identity = services
    services.authorization = services
    services.audit = services
    services.client_context = None
    services.hosting_context = None
    services.secrets = None
    manifest = PluginManifest(
        name="sample-plugin",
        version="1.0.0",
        entrypoint="tests.core_contract.example_plugin:create_plugin",
        api_min=CORE_API_VERSION,
        api_max=CORE_API_VERSION,
    )
    return create_core_app(
        secret_key="synthetic-example-session-key-never-use-in-deployment",
        services=services,
        sources=(PluginSource(manifest, create_plugin),),
        trusted_plugins={"sample-plugin"},
        enabled_plugins={"sample-plugin"},
        config=CoreConfig({"sample-plugin": {"mode": "synthetic"}}),
    )
