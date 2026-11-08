"""Request-scoped access to the explicitly injected Maily host contract.

This module intentionally has no Core, Dashboard, SQLite, or legacy imports.
The Core plugin lifecycle binds services to a blueprint request; isolated tests
may inject a synthetic service bundle into ``app.extensions``.
"""
from __future__ import annotations

from flask import current_app, has_app_context


class MailyHostUnavailable(RuntimeError):
    pass


def attach_core_services(blueprint, services) -> None:
    """Attach explicitly injected services when Core commits the blueprint.

    Core owns Flask registration through ``PluginContext.add_blueprint``. A
    blueprint setup callback stores the already validated adapter bundle on
    the resulting app; it does not add a second route registry or request hook.
    """
    def bind(setup_state):
        existing = setup_state.app.extensions.get("maily.core")
        if existing is not None and existing is not services:
            raise RuntimeError("conflicting Maily service bundles")
        setup_state.app.extensions["maily.core"] = services

    blueprint.record_once(bind)


def require_injected_core():
    if has_app_context():
        services = current_app.extensions.get("maily.core")
        if services is not None:
            return services
    raise MailyHostUnavailable("Maily requer portas Core explicitamente injetadas")


def get_core():
    return require_injected_core()


class _CoreProxy:
    def __getattr__(self, name):
        return getattr(get_core(), name)


core = _CoreProxy()
