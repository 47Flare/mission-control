"""Static trusted plugin catalog for the Mission Control composition root.

Factories are created by one generic lazy loader. Importing this module does not
import any plugin package; the manager imports a package only after allowlist,
compatibility and explicit enablement checks pass.
"""
from .contracts import CORE_API_VERSION, PluginManifest
from .plugins import PluginSource, lazy_module_factory


_CATALOG = (
    ("filer", "1.0.0", "filer_plugin:create_plugin", "filer_plugin"),
    ("maily", "1.1.0", "maily.plugin:create_plugin", "maily.plugin"),
    ("sql-eler", "1.0.0", "plugins.sql_eler:create_plugin", "plugins.sql_eler"),
    ("ticker", "1.0.0", "ticker_gateway:create_plugin", "ticker_gateway"),
)


def core_plugin_sources():
    """Return the one statically trusted, lazy source list for this Core."""
    return tuple(
        PluginSource(
            manifest=PluginManifest(
                name=name,
                version=version,
                entrypoint=entrypoint,
                api_min=CORE_API_VERSION,
                api_max=CORE_API_VERSION,
                dependencies=(),
            ),
            loader=lazy_module_factory(module_name),
            port_keys=(name,),
            initialize_on_startup=name != "maily",
        )
        for name, version, entrypoint, module_name in _CATALOG
    )


TRUSTED_CORE_PLUGINS = frozenset(item[0] for item in _CATALOG)
