"""Core API v1 plugin entry point. Core controls discovery and activation."""
from __future__ import annotations

from importlib import import_module
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

from .core_adapter import attach_core_services


class MailyCompatibilityError(RuntimeError):
    """Raised when the host has not supplied the public Maily ports."""


class CoreMailyPlugin:
    """Lifecycle object loaded only by Core's explicitly enabled PluginManager.

    Core v1 supplies lifecycle, staged registration, identity, authorization,
    audit and optional secrets. The host supplies the explicitly namespaced
    Maily feature ports in CoreConfig because the public Core contract does not
    define email repository, client-directory or hosting-directory services.
    Missing/incompatible ports fail before any route is staged.
    """

    def __init__(self):
        self._services = None

    def register(self, context) -> None:
        # Feature ports are injected by the host through the common CoreServices
        # extension point; they are never smuggled through ordinary config.
        ports = getattr(context.services, "plugin_ports", {})
        services = ports.get("maily") if hasattr(ports, "get") else None
        _validate_services(services)
        self._services = services

        # Import feature code only after Core decided to activate us and after
        # the complete service contract passed validation.
        email_manager = import_module("maily.email_manager")
        settings = import_module("maily.settings")
        email_bp = _clone_blueprint(email_manager.bp, "maily_email")
        settings_bp = _clone_blueprint(settings.bp, "maily_settings")
        for blueprint, permission in (
            (email_bp, "email:manage"),
            (settings_bp, "settings:manage"),
        ):
            attach_core_services(blueprint, services)
            context.add_blueprint(blueprint, permission=permission)
        context.add_permission("email:view")
        context.add_permission("email:manage")
        context.add_permission("settings:manage")
        context.add_menu_item({
            "key": "maily.email", "label": {"pt": "Email", "en": "Email"},
            "endpoint": f"{email_bp.name}.admin_list", "permission": "email:manage",
        })
        context.add_menu_item({
            "key": "maily.settings", "label": {"pt": "Email e infraestrutura", "en": "Email and infrastructure"},
            "endpoint": f"{settings_bp.name}.index", "permission": "settings:manage",
        })

    def initialize(self, context) -> None:
        # Schema lifecycle is intentionally owned by the host/repository port.
        self._services.repository.initialize_plugin("maily")

    def shutdown(self, context) -> None:
        self._services = None


def create_plugin() -> CoreMailyPlugin:
    """Factory expected by Core's ``lazy_module_factory``."""
    return CoreMailyPlugin()


def _validate_services(services: Any) -> None:
    required = {
        "identity": ("current_user", "current_account_context", "current_client",
                     "is_superadmin", "admin_subject", "value", "csrf_token"),
        "authorization": ("require_superadmin", "require_module", "has_current_permission",
                           "authorize_user", "require_csrf", "authorize_mailbox"),
        "clients": ("current_client", "active_clients", "is_active", "is_active_account"),
        "hosting": ("explicit_email_domains", "email_domain_assigned",
                    "domain_email_authorized"),
        "audit": ("record",),
        "configuration": ("get", "get_secret"),
        "repository": ("transaction", "resolve_active_mailbox", "initialize_plugin"),
    }
    if services is None:
        raise MailyCompatibilityError("Core não forneceu plugin_ports['maily']")
    missing = []
    for name, methods in required.items():
        value = getattr(services, name, None)
        missing.extend(f"{name}.{method}" for method in methods
                       if value is None or not callable(getattr(value, method, None)))
    if missing:
        raise MailyCompatibilityError("Contratos Maily ausentes: " + ", ".join(missing))


def _clone_blueprint(source, prefix: str):
    """Create an app-local blueprint from legacy route declarations.

    The Dashboard modules expose singleton blueprints. Registering those
    singletons in more than one Core app binds services to the first app and
    Flask refuses later setup callbacks. Copy only their staged route setup
    functions before attaching this instance's service bundle.
    """
    from flask import Blueprint

    clone = Blueprint(f"{prefix}_{uuid4().hex}", __name__)
    clone.deferred_functions = list(source.deferred_functions)
    return clone


def manifest_data() -> dict[str, Any]:
    """Load packaged metadata; Core discovery should read JSON directly."""
    return json.loads(Path(__file__).with_name("plugin-manifest.json").read_text(encoding="utf-8"))
