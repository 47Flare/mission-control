"""Host-owned typed Core Settings schema for the transactional mail adapter."""
from __future__ import annotations

from .configuration import ConfigurationSchema
from .transactional_mail import (
    PUBLIC_BASE_URL, SMTP_HOST, SMTP_PORT, SUPPORT_ADDRESS,
)


def core_mail_settings_schema() -> ConfigurationSchema:
    """Return the explicitly registerable global Core mail settings schema.

    Existing transport defaults are preserved. Registering this schema and
    enabling Core Settings remain explicit host provisioning steps; this
    module never initializes a store or sends mail.
    """
    return ConfigurationSchema.from_mapping("core", 1, {
        "version": 1,
        "fields": [
            {"key": "mail.smtp_host", "type": "hostname", "scopes": ["core"],
             "default": SMTP_HOST,
             "label": {"pt": "Servidor SMTP", "en": "SMTP host"}},
            {"key": "mail.smtp_port", "type": "port", "scopes": ["core"],
             "default": SMTP_PORT,
             "label": {"pt": "Porta SMTP", "en": "SMTP port"}},
            {"key": "mail.smtp_security", "type": "select", "scopes": ["core"],
             "options": ["ssl", "starttls"], "default": "ssl",
             "label": {"pt": "Segurança SMTP", "en": "SMTP security"}},
            {"key": "mail.smtp_username", "type": "text", "scopes": ["core"],
             "default": SUPPORT_ADDRESS,
             "label": {"pt": "Utilizador SMTP", "en": "SMTP username"}},
            {"key": "mail.sender_email", "type": "text", "scopes": ["core"],
             "default": SUPPORT_ADDRESS,
             "pattern": r"[^\s@<>]+@[^\s@<>]+",
             "label": {"pt": "Endereço remetente", "en": "Sender address"}},
            {"key": "mail.sender_name", "type": "text", "scopes": ["core"],
             "default": "47Flare Mission Control",
             "label": {"pt": "Nome remetente", "en": "Sender name"}},
            {"key": "mail.public_base_url", "type": "url", "scopes": ["core"],
             "default": PUBLIC_BASE_URL,
             "label": {"pt": "URL pública", "en": "Public URL"}},
            {"key": "mail.smtp_password", "type": "secret", "scopes": ["core"],
             "label": {"pt": "Password SMTP", "en": "SMTP password"}},
        ],
    })


def has_core_mail_settings_schema(schema: ConfigurationSchema | None) -> bool:
    """Allow a host Core schema to include unrelated Core settings fields."""
    if not isinstance(schema, ConfigurationSchema) or schema.plugin_id != "core":
        return False
    expected = {field.key: field for field in core_mail_settings_schema().fields}
    actual = {field.key: field for field in schema.fields}
    return all(actual.get(key) == field for key, field in expected.items())
