"""47Flare SSL Manager plugin package."""

__all__ = ["SslManagerPlugin", "create_plugin"]


def create_plugin():
    """Load the optional web integration only when the host activates the plugin."""
    from .plugin import SslManagerPlugin

    return SslManagerPlugin()
