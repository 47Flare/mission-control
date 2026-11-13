"""Versioned, opt-in Mission Control Core contracts and plugin runtime."""

from .app import create_core_app
from .contracts import CORE_API_VERSION, ResourceRegistryView
from .plugins import PluginManager
from .plugin_sources import PluginDistributionSpec

__all__ = ["CORE_API_VERSION", "PluginManager", "PluginDistributionSpec",
           "ResourceRegistryView",
           "create_core_app"]
