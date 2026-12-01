"""Atlas Core 1.1 adapter using the official manifest parser and host ports."""
from importlib import import_module
import json
from pathlib import Path


PORT_KEYS = (
    "core.plugin_storage",
    "core.account_context",
    "core.platform_context",
    "core.service_entitlements",
    "core.resource_authorization",
    "core.events",
)


def load_manifest():
    return json.loads((Path(__file__).parent / "manifest.json").read_text(encoding="utf-8"))


def create_core_source(*, module_name="accounting_manager", platform_contexts=None):
    registry = import_module("core.plugin_registry")
    manager = import_module("core.plugins")
    manifest = registry.manifest_from_mapping(load_manifest())

    def lazy_loader():
        return import_module(module_name).create_plugin()

    return manager.PluginSource(manifest=manifest, loader=lazy_loader,
        port_keys=PORT_KEYS, initialize_on_startup=True,
        approved_assistant_actions=(),
        resource_read_types=("financial-ledger",),
        platform_contexts=platform_contexts or {})
