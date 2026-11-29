"""Public, optional compatibility surface for the former Dashboard modules.

New integrations should use the Core plugin lifecycle. The legacy Dashboard
imports are kept here as explicit adapters so the root modules never own Maily
behavior and the plugin itself never imports those root modules.
"""
from __future__ import annotations

from importlib import import_module


def email_manager_module():
    """Return the plugin-owned Email handler module for legacy adapters."""
    return import_module("maily.handlers.email_manager")


def settings_module():
    """Return the plugin-owned Settings handler module for legacy adapters."""
    return import_module("maily.handlers.settings")


def mail_engine_module():
    """Return the plugin-owned transactional engine for legacy imports."""
    return import_module("maily.services.mail_lab_engine")


def stalwart_write_module():
    """Return the plugin-owned, operationally locked write transport."""
    return import_module("maily.adapters.stalwart_write")


def create_email_blueprints(preferences_provider=None):
    return email_manager_module().create_plugin_blueprints(preferences_provider)


def create_settings_blueprints(preferences_provider=None):
    return settings_module().create_plugin_blueprints(preferences_provider)
