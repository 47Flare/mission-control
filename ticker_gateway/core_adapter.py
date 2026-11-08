"""Adapter from the public Core Plugin Manager v1 lifecycle to Ticker.

This module depends only on the structural Core v1 context contract. It does
not import Core, Maily, Support Center, or perform work during import.
"""


class TickerCoreV1Adapter:
    """Expose TickerPlugin through the Core v1 lifecycle protocol."""

    def __init__(self, plugin_factory):
        self._plugin = plugin_factory()

    @property
    def plugin(self):
        """Return the wrapped Ticker instance for host composition/testing."""
        return self._plugin

    def register(self, context):
        self._plugin.register(context)

    def initialize(self, context):
        self._plugin.initialize(context)

    def shutdown(self, context):
        self._plugin.shutdown(context)
