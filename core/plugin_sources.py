"""Fixed Core allowlist and verified plugin distribution loaders.

Installed packages are selected by their distribution metadata and declared
entry point. A source checkout remains available as an explicit development
path, with the same fixed module-origin check; it is not described as an
installed or authenticated distribution.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from .contracts import PluginManifest
from .plugin_distributions import (PluginDistributionError,
                                   read_verified_manifest,
                                   resolve_installed_plugin,
                                   verify_loaded_module)
from .plugins import PluginSource


# name, distribution, installed manifest, source manifest, entrypoint name,
# entrypoint value, installed module, source module, port keys, init flag.
_CATALOG = (
    ("filer", "47flare-filer-plugin", "filer_plugin/plugin.json",
     "filer_plugin/plugin.json", "filer", "filer_plugin:create_plugin",
     "filer_plugin", "filer_plugin", ("filer",), True),
    ("maily", "47flare-maily-plugin", "maily/plugin-manifest.json",
     "maily/plugin-manifest.json", "maily", "maily.plugin:create_plugin",
     "maily.plugin", "maily.plugin", ("maily",), False),
    ("sql-eler", "47flare-database-manager", "sql_eler/manifest.json",
     "plugins/sql_eler/manifest.json", "sql-eler", "sql_eler:create_plugin",
     "sql_eler", "plugins.sql_eler", ("sql-eler",), True),
    ("ticker", "47flare-ticker-plugin", "ticker_gateway/manifest.json",
     "ticker_gateway/manifest.json", "ticker", "ticker_gateway:create_plugin",
     "ticker_gateway", "ticker_gateway", ("ticker",), True),
)

_SOURCE_ROOT = Path(__file__).resolve().parent.parent


def _source_loader(module_name, factory_name, expected_file, source_root):
    """Load the trusted checkout module only if import resolution matches it."""
    def load():
        import importlib
        import importlib.machinery
        import os

        top_level = module_name.split(".", 1)[0]
        expected_path = Path(expected_file).resolve()
        if not expected_path.is_file():
            raise PluginDistributionError("trusted source package is absent")
        found = set()
        for raw_entry in sys.path:
            root = Path(raw_entry or os.getcwd())
            if not root.is_dir():
                continue
            spec = importlib.machinery.PathFinder.find_spec(top_level, [str(root.resolve())])
            if spec is None:
                continue
            if spec.submodule_search_locations:
                found.update(Path(item).resolve() for item in spec.submodule_search_locations)
            elif spec.origin:
                found.add(Path(spec.origin).resolve())
        expected_top = Path(source_root).resolve() / top_level
        if not expected_top.is_dir() or found != {expected_top.resolve()}:
            raise PluginDistributionError("trusted source package is shadowed or duplicated")
        spec = importlib.util.find_spec(module_name)
        if spec is None or not spec.origin or Path(spec.origin).resolve() != expected_path:
            raise PluginDistributionError("loaded source module is outside the trusted checkout")
        module = importlib.import_module(module_name)
        if Path(module.__spec__.origin).resolve() != expected_path:
            raise PluginDistributionError("source module origin changed during import")
        factory = getattr(module, factory_name, None)
        if not callable(factory):
            raise PluginDistributionError("trusted plugin factory is missing")
        return factory()
    return load


def _distribution_loader(specification):
    def load():
        import sys as runtime_sys
        verified = resolve_installed_plugin(
            distribution_name=specification[1],
            entry_point_name=specification[4],
            entry_point_value=specification[5],
            module_name=specification[6],
            manifest_path=specification[2],
        )
        factory = verified.entry_point.load()
        module = runtime_sys.modules.get(verified.entry_point.module)
        if module is None:
            raise PluginDistributionError("entry point did not load its declared module")
        verify_loaded_module(module, verified)
        if not callable(factory):
            raise PluginDistributionError("distribution entry point is not callable")
        return factory()
    return load


def _manifest_for_source(data, expected_name, expected_entrypoint):
    if not isinstance(data, dict) or data.get("name") != expected_name:
        return None
    if data.get("entrypoint") != expected_entrypoint:
        return None
    dependencies = data.get("dependencies", [])
    if not isinstance(dependencies, list) or any(not isinstance(item, str) for item in dependencies):
        return None
    return PluginManifest(
        name=expected_name,
        version=data.get("version"),
        entrypoint=expected_entrypoint,
        api_min=data.get("api_min"),
        api_max=data.get("api_max"),
        dependencies=tuple(dependencies),
    )


def core_plugin_sources(*, package_root=None, allow_source_tree=False):
    """Return only allowlisted sources whose metadata and loader agree.

    ``package_root`` is a test-only source manifest override. Source-tree
    fallback is disabled unless the host explicitly opts into development mode.
    Installed mode requires a unique distribution, RECORD-listed files, and a
    declared Core entrypoint.
    """
    sources = []
    for item in _CATALOG:
        (name, dist_name, installed_manifest, source_manifest, ep_name,
         ep_value, module_name, source_module_name, port_keys,
         initialize_on_startup) = item
        if package_root is not None:
            manifest_file = Path(package_root).joinpath(*source_manifest.split("/"))
            try:
                data = json.loads(manifest_file.read_text(encoding="utf-8"))
            except (FileNotFoundError, OSError, ValueError):
                continue
            module_file = Path(package_root).joinpath(*source_module_name.split("."))
            module_file = module_file / "__init__.py" if module_file.is_dir() else module_file.with_suffix(".py")
            loader = _source_loader(source_module_name, "create_plugin", module_file, package_root)
        else:
            try:
                verified = resolve_installed_plugin(
                    distribution_name=dist_name,
                    entry_point_name=ep_name,
                    entry_point_value=ep_value,
                    module_name=module_name,
                    manifest_path=installed_manifest,
                )
            except PluginDistributionError as exc:
                # A present but invalid distribution must not fall back to code
                # from the checkout or another sys.path location.
                if not str(exc).startswith("plugin distribution is missing:"):
                    continue
                if not allow_source_tree:
                    continue
                manifest_file = _SOURCE_ROOT.joinpath(*source_manifest.split("/"))
                try:
                    data = json.loads(manifest_file.read_text(encoding="utf-8"))
                except (FileNotFoundError, OSError, ValueError):
                    continue
                module_file = _SOURCE_ROOT.joinpath(*source_module_name.split("."))
                module_file = module_file / "__init__.py" if module_file.is_dir() else module_file.with_suffix(".py")
                loader = _source_loader(source_module_name, "create_plugin", module_file, _SOURCE_ROOT)
            else:
                try:
                    data = read_verified_manifest(verified)
                except PluginDistributionError:
                    continue
                loader = _distribution_loader(item)

        manifest = _manifest_for_source(data, name, ep_value)
        if manifest is None:
            continue
        sources.append(PluginSource(
            manifest=manifest,
            loader=loader,
            port_keys=port_keys,
            initialize_on_startup=initialize_on_startup,
        ))
    return tuple(sources)


def activity_plugin_source(*, package_root=None, allow_source_tree=False):
    """Build the legacy Activity source through the same provenance checks."""
    spec = (
        "legacy-activity", "47flare-legacy-activity-plugin",
        "activity_plugin/manifest.json", "activity_plugin/manifest.json",
        "legacy-activity", "activity_plugin:create_plugin",
        "activity_plugin", ("legacy-activity",), True,
    )
    name, dist_name, installed_manifest, source_manifest, ep_name, ep_value, module_name, port_keys, initialize = spec
    expected_dependencies = ("legacy-core-foundation", "legacy-hosting", "legacy-servers")
    if package_root is not None:
        manifest_file = Path(package_root).joinpath(*source_manifest.split("/"))
        try:
            data = json.loads(manifest_file.read_text(encoding="utf-8"))
        except (FileNotFoundError, OSError, ValueError):
            return None
        module_file = Path(package_root) / "activity_plugin" / "__init__.py"
        loader = _source_loader(module_name, "create_plugin", module_file, package_root)
    else:
        try:
            verified = resolve_installed_plugin(
                distribution_name=dist_name, entry_point_name=ep_name,
                entry_point_value=ep_value, module_name=module_name,
                manifest_path=installed_manifest,
            )
        except PluginDistributionError as exc:
            if not str(exc).startswith("plugin distribution is missing:"):
                return None
            if not allow_source_tree:
                return None
            manifest_file = _SOURCE_ROOT.joinpath(*source_manifest.split("/"))
            try:
                data = json.loads(manifest_file.read_text(encoding="utf-8"))
            except (FileNotFoundError, OSError, ValueError):
                return None
            module_file = _SOURCE_ROOT / "activity_plugin" / "__init__.py"
            loader = _source_loader(module_name, "create_plugin", module_file, _SOURCE_ROOT)
        else:
            try:
                data = read_verified_manifest(verified)
            except PluginDistributionError:
                return None
            loader = _distribution_loader(spec)

    manifest = _manifest_for_source(data, name, ep_value)
    if manifest is None or manifest.dependencies != expected_dependencies:
        return None
    return PluginSource(manifest=manifest, loader=loader, port_keys=port_keys,
                        initialize_on_startup=initialize)


TRUSTED_CORE_PLUGINS = frozenset(item[0] for item in _CATALOG)
