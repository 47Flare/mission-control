"""Public package boundary for the independently loaded Maily plugin."""
__version__ = "1.7.7"
from .contracts import EmailMailbox, MailyPublicAPI, MailyServices, EmailRepositoryPort
from .api import PublicEmailAPI
from .plugin import CoreMailyPlugin, MailyCompatibilityError, create_plugin, manifest_data
from .compatibility import (create_email_blueprints, create_settings_blueprints,
                            email_manager_module, settings_module,
                            mail_engine_module, stalwart_write_module)

__all__ = [
    "EmailMailbox", "MailyPublicAPI", "MailyServices", "EmailRepositoryPort",
    "PublicEmailAPI", "CoreMailyPlugin", "MailyCompatibilityError",
    "create_plugin", "manifest_data",
    "create_email_blueprints", "create_settings_blueprints",
    "email_manager_module", "settings_module", "mail_engine_module",
    "stalwart_write_module",
    "__version__",
]
