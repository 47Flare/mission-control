"""Transitional Core API sources for the legacy resource/domain catalogs.

The route handlers and their templates remain host-owned legacy code. This
package owns only their trusted source metadata, policies and lifecycle bridge.
"""
from __future__ import annotations

import importlib

from ..contracts import CORE_API_VERSION, PluginManifest
from ..plugins import PluginSource


_CATALOGS = (
    {
        "id": "legacy-resources",
        "module": "resources",
        "blueprint": "bp",
        "policies": {
            "admin_list": {"GET": "resources:view"},
            "update": {"POST": "resources:manage"},
            "client_list": {"GET": "resources:view"},
        },
    },
    {
        "id": "legacy-domains",
        "module": "domain_manager",
        "blueprint": "bp",
        "policies": {
            "admin_list": {"GET": "domains:view"},
            "update": {"POST": "domains:manage"},
            "client_list": {"GET": "domains:view"},
        },
    },
)


class _CatalogAdapter:
    def __init__(self, app, specification):
        self.app = app
        self.specification = specification

    def register(self, context):
        module = importlib.import_module(self.specification["module"])
        context.add_blueprint(
            getattr(module, self.specification["blueprint"]),
            policies=self.specification["policies"],
        )

    def initialize(self, _context):
        module = importlib.import_module(self.specification["module"])
        with self.app.app_context():
            module.initialise()

    def shutdown(self, _context):
        return None


def catalog_sources(app, *, initialize_on_startup=True):
    """Return trusted sources for these optional interfaces only."""
    return tuple(
        PluginSource(
            manifest=PluginManifest(
                name=item["id"], version="1.0.0",
                entrypoint="core.legacy_modules.catalogs:_CatalogAdapter",
                api_min=CORE_API_VERSION, api_max=CORE_API_VERSION,
                dependencies=("legacy-core-foundation", "legacy-hosting"),
            ),
            loader=lambda spec=item: _CatalogAdapter(app, spec),
            initialize_on_startup=initialize_on_startup,
        )
        for item in _CATALOGS
    )
