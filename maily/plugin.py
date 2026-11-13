"""Core API v1 plugin entry point. Core controls discovery and activation."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from typing import Any

from collections.abc import Mapping

from .core_adapter import bind_request_services
from .contracts import MailyServices
from .compatibility import create_email_blueprints, create_settings_blueprints


class MailyCompatibilityError(RuntimeError):
    """Raised when the host has not supplied the public Maily ports."""


class _CoreConfigurationAdapter:
    """Keep ordinary config and secrets on their separate Core v1 ports."""
    _config_aliases = {
        "STALWART_API_URL": "stalwart.api_url",
        "MAIL_CONNECTION_TEST_ENABLED": "mail.connection_test_enabled",
    }
    _secret_aliases = {"STALWART_API_KEY": "stalwart.api_key"}

    def __init__(self, values, secrets):
        self._values = values if isinstance(values, Mapping) else {}
        self._secrets = secrets

    def get(self, name, default=None):
        key = self._config_aliases.get(name, name)
        if key in self._values:
            return self._values[key]
        return self._values.get(name, default)

    def get_secret(self, name, default=""):
        if self._secrets is None:
            return default
        key = self._secret_aliases.get(name, name)
        value = self._secrets.get_secret(key)
        return value if isinstance(value, str) and value else default


class _CoreAuditAdapter:
    """Adapt the Maily audit port to Core's structured AuditSink."""
    def __init__(self, sink):
        self._sink = sink

    def record(self, actor, action, resource, detail=""):
        self._sink.emit("maily." + str(action), {
            "actor": str(actor), "resource": str(resource), "detail": str(detail),
        })


class CoreMailyPlugin:
    """Lifecycle object loaded only by Core's explicitly enabled PluginManager.

    Core v1 supplies lifecycle and staged registration. The trusted composition
    root supplies the Maily feature adapter through CoreServices.plugin_ports;
    CoreConfig remains limited to non-secret settings. Missing/incompatible
    ports fail before any route is staged.
    """

    def __init__(self):
        self._services = None

    def register(self, context) -> None:
        plugin_ports = getattr(context.services, "plugin_ports", None)
        feature_services = plugin_ports.get("maily") if isinstance(plugin_ports, Mapping) else None
        _validate_services(feature_services)
        core_audit = getattr(context.services, "audit", None)
        if not callable(getattr(core_audit, "emit", None)):
            raise MailyCompatibilityError("Core AuditSink incompatível")
        if getattr(context, "secrets", None) is None:
            core_secrets = getattr(context.services, "secrets", None)
        else:
            core_secrets = context.secrets
        services = replace(
            feature_services,
            audit=_CoreAuditAdapter(core_audit),
            configuration=_CoreConfigurationAdapter(context.config, core_secrets),
        )
        self._services = services

        # Import feature code only after Core decided to activate us and after
        # the complete service contract passed validation.
        email_read, email_manage = create_email_blueprints()
        settings_read, settings_manage = create_settings_blueprints()
        for blueprint, permission in (
            (email_read, "email:view"),
            (email_manage, "email:manage"),
            (settings_read, "settings:infrastructure-view"),
            (settings_manage, "settings:infrastructure-manage"),
        ):
            bind_request_services(blueprint, services)
            context.add_blueprint(blueprint, permission=permission)
        context.add_menu_item({
            "key": "maily.email", "label": {"pt": "Email", "en": "Email"},
            "endpoint": "maily_email_read.admin_list", "permission": "email:view",
        })
        context.add_menu_item({
            "key": "maily.settings.mail",
            "label": {"pt": "Servidor de email", "en": "Mail server"},
            "endpoint": "maily_settings_read.mail_server",
            "permission": "settings:infrastructure-view",
        })

    def initialize(self, context) -> None:
        # No schema, network, worker or operational side effects at initialize.
        # Schema lifecycle is explicitly owned by the host composition root.
        return None

    def shutdown(self, context) -> None:
        self._services = None


def create_plugin() -> CoreMailyPlugin:
    """Factory expected by Core's ``lazy_module_factory``."""
    return CoreMailyPlugin()


def _validate_services(services: Any) -> None:
    if not isinstance(services, MailyServices):
        raise MailyCompatibilityError("plugin_ports['maily'] deve implementar MailyServices")
    required = {
        "identity": ("current_user", "current_account_context", "current_client",
                     "is_superadmin", "admin_subject", "value", "csrf_token"),
        "authorization": ("require_superadmin", "require_module", "has_current_permission",
                           "authorize_user", "require_csrf", "authorize_mailbox"),
        "clients": ("current_client", "active_clients", "is_active", "is_active_account"),
        "hosting": ("explicit_email_domains", "email_domain_assigned",
                    "domain_email_authorized"),
        "repository": ("transaction", "resolve_active_mailbox"),
    }
    if services is None:
        raise MailyCompatibilityError("CoreServices.plugin_ports['maily'] não fornecido")
    missing = []
    for name, methods in required.items():
        value = getattr(services, name, None)
        missing.extend(f"{name}.{method}" for method in methods
                       if value is None or not callable(getattr(value, method, None)))
    if missing:
        raise MailyCompatibilityError("Contratos Maily ausentes: " + ", ".join(missing))


def manifest_data() -> dict[str, Any]:
    """Load packaged metadata; Core discovery should read JSON directly."""
    return json.loads(Path(__file__).with_name("plugin-manifest.json").read_text(encoding="utf-8"))
