"""Versioned, opt-in Mission Control Core contracts and plugin runtime."""

from .app import create_core_app
from .contracts import CORE_API_VERSION
from .plugins import PluginManager

__all__ = ["CORE_API_VERSION", "PluginManager", "create_core_app"]
