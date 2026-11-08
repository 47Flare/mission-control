"""Trusted Core plugin catalogue with package-owned, lazy manifests.

The catalogue fixes which distribution, manifest path and Python entry point are
trusted. Version and Core compatibility metadata live with each package. Reading
the JSON manifest does not import the plugin; the manager still checks the
manifest before calling its lazy factory.
"""
import json
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path

from .contracts import PluginManifest
from .plugins import PluginSource, lazy_module_factory


# name, distribution, installed manifest path, source manifest path,
# entry point, module, port keys, startup initialization. These are trusted
# package locations, not discovery.
_CATALOG = (
    ("filer", "47flare-filer-plugin", "filer_plugin/plugin.json",
     "filer_plugin/plugin.json",
     "filer_plugin:create_plugin", "filer_plugin", ("filer",), True),
    ("maily", "47flare-maily-plugin", "maily/plugin-manifest.json",
     "maily/plugin-manifest.json",
     "maily.plugin:create_plugin", "maily.plugin", ("maily",), False),
    ("sql-eler", "47flare-database-manager", "sql_eler/manifest.json",
     "plugins/sql_eler/manifest.json",
     "plugins.sql_eler:create_plugin", "plugins.sql_eler", ("sql-eler",), True),
    ("ticker", "47flare-ticker-plugin", "ticker_gateway/manifest.json",
     "ticker_gateway/manifest.json",
     "ticker_gateway:create_plugin", "ticker_gateway", ("ticker",), True),
)

_SOURCE_ROOT = Path(__file__).resolve().parent.parent


def _read_manifest(distribution_name, installed_path, source_path, *, package_root=None):
    """Read package metadata without importing its Python package.

    ``package_root`` is a test/development override. In an installed
    environment, ``Distribution.read_text`` finds package data without running
    ``__init__.py``. The source-tree fallback uses only the fixed path from the
    trusted catalogue.
    """
    if package_root is not None:
        path = Path(package_root).joinpath(*source_path.split("/"))
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None

    try:
        installed = distribution(distribution_name)
    except PackageNotFoundError:
        installed = None
    if installed is not None:
        raw = installed.read_text(installed_path)
        if raw is None:
            return None
        return json.loads(raw)

    path = _SOURCE_ROOT.joinpath(*source_path.split("/"))
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def core_plugin_sources(*, package_root=None):
    """Return sources for physically available trusted packages only.

    Missing packages are omitted before any plugin import. The static trusted
    ID set remains available to the host, so an explicitly enabled but absent
    plugin is reported by the existing Plugin Manager as ``missing``.
    """
    sources = []
    for (name, dist_name, installed_manifest_path, source_manifest_path,
         entrypoint, module_name,
         port_keys, initialize_on_startup) in _CATALOG:
        try:
            data = _read_manifest(
                dist_name, installed_manifest_path, source_manifest_path,
                package_root=package_root,
            )
        except (OSError, ValueError, json.JSONDecodeError):
            # A broken optional artifact is unavailable; never let its metadata
            # prevent the host from composing unrelated plugins.
            continue
        if data is None:
            continue
        if not isinstance(data, dict):
            continue
        # Identity and code location are fixed by the host allowlist. A package
        # may publish versions/API bounds/dependencies, but cannot redirect its
        # factory or claim another plugin's identity.
        if data.get("name") != name or data.get("entrypoint") != entrypoint:
            continue
        dependencies = data.get("dependencies", [])
        if not isinstance(dependencies, list):
            continue
        manifest = PluginManifest(
            name=name,
            version=data.get("version"),
            entrypoint=entrypoint,
            api_min=data.get("api_min"),
            api_max=data.get("api_max"),
            dependencies=tuple(dependencies),
        )
        sources.append(PluginSource(
            manifest=manifest,
            loader=lazy_module_factory(module_name),
            port_keys=port_keys,
            initialize_on_startup=initialize_on_startup,
        ))
    return tuple(sources)


TRUSTED_CORE_PLUGINS = frozenset(item[0] for item in _CATALOG)
