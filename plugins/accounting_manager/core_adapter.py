"""Lazy adapter from the standalone package manifest to Atlas Core API 1.1."""
from importlib import import_module
import json
from pathlib import Path


def load_manifest():
    return json.loads((Path(__file__).parent / "manifest.json").read_text(encoding="utf-8"))


def create_core_source(*, module_name="accounting_manager"):
    contracts = import_module("core.contracts")
    manager = import_module("core.plugins")
    data = load_manifest()
    manifest = contracts.PluginManifest(
        name=data["name"], version=data["version"], entrypoint=data["entrypoint"],
        api_min=data["api_min"], api_max=data["api_max"],
        dependencies=tuple(data["dependencies"]),
        features=tuple(data["features"]), permissions=tuple(data["permissions"]),
        services=tuple(data["services"]),
        service_entitlements={key: tuple((item["capability"], item["resource_type"])
            for item in values) for key, values in data["service_entitlements"].items()},
        configuration=tuple(data["configuration"]),
        configuration_schema_version=data["configuration_schema_version"],
        configuration_schema=data["configuration_schema"],
        event_types=tuple(data["event_types"]),
        event_subscriptions=tuple(data["event_subscriptions"]),
        integration_contract=True,
    )

    def lazy_loader():
        return import_module(module_name).create_plugin()

    return manager.PluginSource(manifest=manifest, loader=lazy_loader,
        port_keys=("accounting-manager",), initialize_on_startup=True)
