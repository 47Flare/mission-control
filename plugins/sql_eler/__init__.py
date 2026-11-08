"""Independent Database Manager plugin package.

Importing exposes a loader only; it does not import host Core modules, Flask,
PyMySQL, register routes, or open connections.
"""
from .plugin import SqlElerCorePlugin, create_plugin, load_manifest, load_plugin
from .core_adapter import CoreSecretFileCredentialsProvider, create_core_source

__all__ = [
    "CoreSecretFileCredentialsProvider", "SqlElerCorePlugin", "create_core_source",
    "create_plugin", "load_manifest", "load_plugin",
]
