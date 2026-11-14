"""Core API v1 plugin entry point. Core controls discovery and activation."""
from __future__ import annotations

import json
from importlib.resources import files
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
        "STALWART_API_URL": ("maily.stalwart.api_url", "stalwart.api_url"),
        "MAIL_CONNECTION_TEST_ENABLED": (
            "maily.mail.connection_test_enabled", "mail.connection_test_enabled"),
    }
    _secret_aliases = {"STALWART_API_KEY": ("maily.stalwart.api_key", "stalwart.api_key")}

    def __init__(self, values, secrets, scoped_settings=None):
        self._values = values if isinstance(values, Mapping) else {}
        self._secrets = secrets
        self._settings = scoped_settings

    def get(self, name, default=None):
        aliases = self._config_aliases.get(name)
        if aliases is None:
            aliases = (name,)
        settings_get = getattr(self._settings, "get", None)
        if callable(settings_get):
            missing = object()
            for key in aliases:
                value = settings_get(key, missing)
                if value is not missing:
                    return value
        for key in aliases:
            if key in self._values:
                return self._values[key]
        return self._values.get(name, default)

    def get_secret(self, name, default=""):
        aliases = self._secret_aliases.get(name, (name,))
        scoped_get = getattr(self._settings, "get_secret", None)
        if self._settings is not None:
            # A scoped settings view is authoritative. Never fall back to the
            # unscoped Core SecretProvider when it cannot resolve this key.
            if not callable(scoped_get):
                return default
            for key in aliases:
                value = scoped_get(key)
                if isinstance(value, str) and value:
                    return value
            return default
        if self._secrets is None:
            return default
        for key in aliases:
            value = self._secrets.get_secret(key)
            if isinstance(value, str) and value:
                return value
        return default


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
        services = MailyServices(
            identity=feature_services.identity,
            authorization=feature_services.authorization,
            clients=feature_services.clients,
            hosting=feature_services.hosting,
            repository=feature_services.repository,
            audit=_CoreAuditAdapter(core_audit),
            configuration=_CoreConfigurationAdapter(
                context.config, core_secrets, getattr(context, "settings", None)),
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
    if services is None:
        raise MailyCompatibilityError("CoreServices.plugin_ports['maily'] não fornecido")
    for field in ("identity", "authorization", "clients", "hosting", "repository"):
        if getattr(services, field, None) is None:
            raise MailyCompatibilityError(f"Contratos Maily ausentes: {field}")
    required = {
        "identity": ("current_user", "current_account_context", "current_client",
                     "is_superadmin", "admin_subject", "value", "csrf_token"),
        "authorization": ("require_superadmin", "require_module", "has_current_permission",
                           "authorize_user", "require_csrf", "authorize_mailbox"),
        "clients": ("current_client", "active_clients", "is_active", "is_active_account"),
        "hosting": ("explicit_email_domains", "domain_email_authorized",
                    "domain_has_any_assignment", "email_service_id"),
        "repository": ("transaction", "resolve_active_mailbox"),
    }
    missing = []
    for name, methods in required.items():
        value = getattr(services, name, None)
        missing.extend(f"{name}.{method}" for method in methods
                       if value is None or not callable(getattr(value, method, None)))
    if missing:
        raise MailyCompatibilityError("Contratos Maily ausentes: " + ", ".join(missing))


def manifest_data() -> dict[str, Any]:
    """Load packaged metadata; Core discovery should read JSON directly."""
    return json.loads(files(__package__).joinpath("plugin-manifest.json").read_text(encoding="utf-8"))
