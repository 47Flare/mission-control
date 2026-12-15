"""Core API v1 plugin entry point. Core controls discovery and activation."""
from __future__ import annotations

import json
import hashlib
import logging
import re
from importlib.resources import files
from typing import Any
from flask import abort, current_app

from collections.abc import Mapping

from .core_adapter import bind_request_services
from .contracts import MailyServices
from .migrations import migrate as migrate_private_schema
from .compatibility import create_email_blueprints, create_settings_blueprints


class MailyCompatibilityError(RuntimeError):
    """Raised when the host has not supplied the public Maily ports."""


class _CoreConfigurationAdapter:
    """Keep ordinary config and secrets on their separate Core v1 ports."""
    _config_aliases = {
        "STALWART_API_URL": ("maily.stalwart.api_url", "stalwart.api_url"),
        "MAIL_CONNECTION_TEST_ENABLED": (
            "maily.mail.connection_test_enabled", "mail.connection_test_enabled"),
        "STALWART_WRITE_SCOPE": ("maily.stalwart.write_scope",),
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
    """Translate legacy Maily audit calls to the Core MC-LOGS-02 contract."""
    _EVENTS = {
        "stalwart_diagnostic": ("stalwart.connection_diagnostic", "operations"),
        "domain.associated": ("domain.associated", "administration"),
        "domain.removed": ("domain.association_revoked", "administration"),
        "domain.created": ("domain.created", "administration"),
        "domain.deleted": ("domain.deleted", "administration"),
        "mailbox.associated": ("mailbox.associated", "administration"),
        "mailbox.removed": ("mailbox.association_revoked", "administration"),
        "account_create.failed": ("mailbox.creation_refused", "authorization"),
        "operation_refused": ("mailbox.operation_refused", "authorization"),
        "account_create.confirmed": ("mailbox.created", "administration"),
        "remote_email_operation_requested": ("mailbox.operation_requested", "administration"),
        "remote_email_quota": ("mailbox.quota_changed", "administration"),
        "remote_email_suspend": ("mailbox.deactivated", "administration"),
        "remote_email_reactivate": ("mailbox.reactivated", "administration"),
    }

    def __init__(self, sink):
        self._sink = sink

    def record(self, actor, action, resource, detail=""):
        action = str(action)
        event, category = self._EVENTS.get(action, (None, None))
        if event is None and action.startswith("remote_email_"):
            operation = action.removeprefix("remote_email_")
            if operation in {"quota", "suspend", "reactivate", "alias_add", "alias_remove", "delete", "password_reset"}:
                event, category = "mailbox." + operation + ".completed", "administration"
        if event is None:
            # Unknown legacy actions are deliberately not copied as free text.
            return False
        detail = detail if isinstance(detail, str) else ""
        result = "success"
        severity = "info"
        reason = None
        if action == "stalwart_diagnostic":
            success = detail.startswith("ready;")
            result = "success" if success else "unavailable"
            severity = "info" if success else "warning"
            reason = None if success else "provider_unavailable"
            metadata = {"service": "maily.email", "feature": "stalwart"}
        elif action in {"account_create.failed", "operation_refused"}:
            result, severity, reason = "denied", "warning", "operation_not_approved"
            metadata = {"resource_type": "mailbox", "operation": "create" if action == "account_create.failed" else "manage"}
        elif action == "remote_email_operation_requested":
            operation = (re.search(r"(?:^|; )operation=([a-z_]{1,32})", detail).group(1)
                         if re.search(r"(?:^|; )operation=([a-z_]{1,32})", detail) else detail)
            operation = operation if operation in {
                "quota", "suspend", "reactivate", "alias_add", "alias_remove", "delete",
                "password_reset",
            } else "manage"
            result = "accepted"
            metadata = {"resource_type": "mailbox", "operation": operation,
                        "service": "maily.email"}
        else:
            operation = {
                "account_create.confirmed": "create",
                "remote_email_quota": "quota",
                "remote_email_suspend": "suspend",
                "remote_email_reactivate": "reactivate",
                "domain.associated": "associate",
                "domain.removed": "revoke",
                "mailbox.associated": "associate",
                "mailbox.removed": "revoke",
                "domain.created": "create", "domain.deleted": "delete",
            }.get(action, "manage")
            if "uncertain" in detail:
                result, severity = "uncertain", "warning"
            elif "accepted_unverified" in detail:
                result = "accepted"
            elif action in {"domain.deleted", "mailbox.removed"}:
                result = "deleted"
            elif action in {"domain.associated", "mailbox.associated", "account_create.confirmed", "domain.created"}:
                result = "created"
            elif action in {"domain.removed"}:
                result = "revoked"
            elif action in {"remote_email_suspend"}:
                result = "disabled"
            elif action in {"remote_email_reactivate"}:
                result = "enabled"
            elif action == "remote_email_quota":
                result = "updated"
            metadata = {"resource_type": "domain" if action.startswith("domain.") else "mailbox",
                        "operation": operation, "service": "maily.email"}
        if action in {"operation_refused", "remote_email_operation_requested"} or action.startswith("remote_email_"):
            for field in ("phase", "reason_code", "operation"):
                match = re.search(r"(?:^|; )" + field + r"=([a-z0-9_]{1,64})", detail)
                if match:
                    metadata[field] = match.group(1)
            if action == "operation_refused":
                reason = metadata.get("reason_code", reason)
        resource_text = str(resource or "")
        if resource_text:
            metadata["resource_hash"] = "sha256/" + hashlib.sha256(
                resource_text.encode("utf-8", "replace")).hexdigest()
        try:
            self._sink.emit(event, {"category": category, "result": result,
                                    "severity": severity, "reason_code": reason,
                                    "metadata": metadata})
            return True
        except Exception:
            # A logging failure must not replace the operation result. Never log
            # exception text, resource IDs, addresses, or caller-supplied detail.
            logging.getLogger("maily.audit").warning(
                "core_audit_event_unavailable event=%s", event)
            return False

    def technical(self, event, *, reason_code="upstream_unavailable", status_code=None):
        fields = {"category": "operations", "result": "unavailable",
                  "severity": "warning", "reason_code": reason_code,
                  "metadata": {"service": "maily.email", "feature": "stalwart"}}
        if type(status_code) is int and 100 <= status_code <= 599:
            fields["metadata"]["status_code"] = status_code
        try:
            return bool(self._sink.emit_log(event, fields))
        except Exception:
            return False


class _CoreIdentityAdapter:
    def __init__(self, identity, client_context=None):
        self._identity, self._client_context = identity, client_context

    def current_identity(self):
        return self._identity.current_identity()

    def is_superadmin(self):
        identity = self.current_identity()
        return bool(identity and identity.authenticated and identity.role == "superadmin")

    def admin_subject(self):
        identity = self.current_identity()
        return identity.subject_id if identity and identity.authenticated else None

    def csrf_token(self):
        token = current_app.jinja_env.globals.get("core_csrf_token")
        return token() if callable(token) else ""

    def current_user(self):
        identity = self.current_identity()
        return {"id": identity.subject_id, "role": identity.role} if identity else {}

    def current_account_context(self, required=True):
        context = self._identity_context()
        if required and context is None:
            abort(403)
        return context

    def current_client(self):
        context = self._identity_context()
        return {"id": context.access_account_id} if context else {}

    def value(self, key, default=None):
        return self.current_user().get(key, default)

    def _identity_context(self):
        return self._client_context() if callable(self._client_context) else None


class _CoreAuthorizationAdapter:
    def __init__(self, authorization, identity, client_context):
        self._authorization, self._identity, self._client_context = authorization, identity, client_context

    def _allowed(self, permission):
        from core.contracts import AuthorizationRequest
        identity = self._identity.current_identity()
        if identity is None or identity.authenticated is not True:
            return False
        decision = self._authorization.authorize(AuthorizationRequest(
            identity=identity, permission=permission,
            client=self._client_context() if self._client_context else None))
        return getattr(decision, "allowed", False) is True

    def require_superadmin(self):
        identity = self._identity.current_identity()
        if not identity or identity.authenticated is not True or identity.role != "superadmin":
            abort(403)

    def require_module(self, module, operation="view"):
        if not self._allowed(f"{module}:{operation}"):
            abort(403)

    def has_current_permission(self, module, operation="view"):
        return self._allowed(f"{module}:{operation}")

    def authorize_resource(self, permission, resource_id, resource_type):
        """Ask Core to authorize this client's exact Registry resource."""
        from core.contracts import AuthorizationRequest
        identity = self._identity.current_identity()
        context = self._client_context() if self._client_context else None
        if (identity is None or identity.authenticated is not True
                or identity.role != "client" or context is None
                or not isinstance(resource_id, str) or not resource_id
                or not isinstance(resource_type, str) or not resource_type):
            return False
        decision = self._authorization.authorize(AuthorizationRequest(
            identity=identity, permission=permission, client=context,
            resource_id=resource_id, resource_type=resource_type))
        return getattr(decision, "allowed", False) is True

    def require_csrf(self):
        # Core's plugin route guard validates the active request before dispatch.
        return None


class CoreMailyPlugin:
    """Lifecycle object loaded only by Core's explicitly enabled PluginManager.

    Core v1 supplies lifecycle and staged registration. The trusted composition
    root supplies the Maily feature adapter through CoreServices.plugin_ports;
    CoreConfig remains limited to non-secret settings. Missing/incompatible
    ports fail before any route is staged.
    """

    def __init__(self):
        self._services = None
        self._plugin_storage = None
        self._core_context = None

    def register(self, context) -> None:
        plugin_ports = getattr(context.services, "plugin_ports", None)
        feature_services = plugin_ports.get("maily") if isinstance(plugin_ports, Mapping) else None
        storage_provider = (plugin_ports.get("core.plugin_storage")
                            if isinstance(plugin_ports, Mapping) else None)
        storage_factory = getattr(storage_provider, "for_plugin", None)
        storage = storage_factory("maily") if callable(storage_factory) else storage_provider
        if not callable(getattr(storage, "migrate", None)):
            raise MailyCompatibilityError(
                "Core capability core.plugin_storage não autorizada")
        resources = getattr(context, "resources", None)
        entitlements = (plugin_ports.get("core.service_entitlements")
                        if isinstance(plugin_ports, Mapping) else None)
        account_context = (plugin_ports.get("core.account_context")
                           if isinstance(plugin_ports, Mapping) else None)
        account_directory_provider = (plugin_ports.get("core.account_directory")
                                      if isinstance(plugin_ports, Mapping) else None)
        customer_storage = (plugin_ports.get("core.customer_storage")
                            if isinstance(plugin_ports, Mapping) else None)
        account_directory_factory = getattr(account_directory_provider, "for_plugin", None)
        account_directory = (account_directory_factory("maily")
                             if callable(account_directory_factory) else account_directory_provider)
        if (resources is None or not callable(getattr(resources, "own_services", None))
                or not callable(getattr(resources, "resolve_service_id", None))):
            raise MailyCompatibilityError("Core Resource Registry service lookup unavailable")
        if not callable(getattr(entitlements, "limits_for_service", None)):
            raise MailyCompatibilityError("Core capability core.service_entitlements unavailable")
        if not callable(account_context):
            raise MailyCompatibilityError("Core capability core.account_context unavailable")
        if not callable(getattr(account_directory, "list_active", None)):
            raise MailyCompatibilityError("Core capability core.account_directory unavailable")
        self._plugin_storage = storage
        self._core_context = context
        core_audit = getattr(context.services, "audit", None)
        if not callable(getattr(core_audit, "emit", None)):
            raise MailyCompatibilityError("Core AuditSink incompatível")
        if getattr(context, "secrets", None) is None:
            core_secrets = getattr(context.services, "secrets", None)
        else:
            core_secrets = context.secrets
        services = MailyServices(
            identity=_CoreIdentityAdapter(
                context.services.identity, getattr(context.services, "client_context", None)),
            authorization=_CoreAuthorizationAdapter(
                context.services.authorization, context.services.identity,
                getattr(context.services, "client_context", None)),
            clients=getattr(feature_services, "clients", None),
            hosting=getattr(feature_services, "hosting", None),
            repository=getattr(feature_services, "repository", None),
            audit=_CoreAuditAdapter(core_audit),
            configuration=_CoreConfigurationAdapter(
                context.config, core_secrets, getattr(context, "settings", None)),
            resource_context=resources,
            account_context=account_context,
            entitlements=entitlements,
            plugin_context=context,
            account_directory=account_directory,
            plugin_storage=storage,
            client_context=getattr(context.services, "client_context", None),
            customer_storage=customer_storage,
        )
        self._services = services

        # Import feature code only after Core decided to activate us and after
        # the complete service contract passed validation.
        preferences_provider = getattr(context, "preferences", None)
        email_read, email_manage = create_email_blueprints(preferences_provider)
        settings_read, settings_manage = create_settings_blueprints(preferences_provider)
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
            "roles": ["superadmin"],
        })
        context.add_menu_item({
            "key": "maily.client-email",
            "label": {"pt": "O meu email", "en": "My email"},
            "endpoint": "maily_email_read.client_list", "permission": "email:view",
            "roles": ["client"],
        })
        context.add_menu_item({
            "key": "maily.settings.mail",
            "label": {"pt": "Servidor de email", "en": "Mail server"},
            "endpoint": "maily_settings_read.mail_server",
            "permission": "settings:infrastructure-view",
            "roles": ["superadmin"],
        })

    def initialize(self, context) -> None:
        # Explicit, transactional schema evolution; never connect to Stalwart.
        if context is not self._core_context:
            raise MailyCompatibilityError("Core lifecycle context mismatch")
        migrate_private_schema(self._plugin_storage)

    def shutdown(self, context) -> None:
        self._services = None
        self._plugin_storage = None
        self._core_context = None


def create_plugin() -> CoreMailyPlugin:
    """Factory expected by Core's ``lazy_module_factory``."""
    return CoreMailyPlugin()


def _validate_services(services: Any) -> None:
    if services is None:
        return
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
