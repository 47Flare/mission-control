"""Security Watcher plugin package.

Keep the domain package importable without Flask so feed adapters and persistence
can be exercised independently of the Core runtime.
"""

__all__ = ["SecurityWatcherPlugin", "create_plugin", "load_manifest"]


def __getattr__(name):
    if name in __all__:
        from . import plugin
        return getattr(plugin, name)
    raise AttributeError(name)
