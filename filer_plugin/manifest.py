"""Core Plugin Manager API v1 compatible metadata."""
PLUGIN_MANIFEST = {
    'name': 'filer',
    'version': '1.0.0',
    'entrypoint': 'filer_plugin:create_plugin',
    'api_min': '1.1.0',
    'api_max': '1.1.0',
    'dependencies': [],
}


def core_manifest(manifest_type=None):
    """Build the host's public manifest type without importing Core at import time."""
    if manifest_type is None:
        from core.contracts import PluginManifest
        manifest_type = PluginManifest
    return manifest_type(name=PLUGIN_MANIFEST['name'], version=PLUGIN_MANIFEST['version'],
                         entrypoint=PLUGIN_MANIFEST['entrypoint'],
                         api_min=PLUGIN_MANIFEST['api_min'], api_max=PLUGIN_MANIFEST['api_max'],
                         dependencies=tuple(PLUGIN_MANIFEST['dependencies']))
