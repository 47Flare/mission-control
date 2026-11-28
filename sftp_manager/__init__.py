"""47Flare Atlas SFTP Manager plugin package."""

__version__ = "0.3.1"


def create_plugin():
    """Public lazy entry point named by the package manifest."""
    from .plugin import create_plugin as factory
    return factory()
