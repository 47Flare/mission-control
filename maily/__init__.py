"""Public package boundary for the independently loaded Maily plugin."""
from .contracts import EmailMailbox, MailyPublicAPI, MailyServices, EmailRepositoryPort
from .api import PublicEmailAPI
from .plugin import CoreMailyPlugin, MailyCompatibilityError, create_plugin, manifest_data

__all__ = [
    "EmailMailbox", "MailyPublicAPI", "MailyServices", "EmailRepositoryPort",
    "PublicEmailAPI", "CoreMailyPlugin", "MailyCompatibilityError",
    "create_plugin", "manifest_data",
]
