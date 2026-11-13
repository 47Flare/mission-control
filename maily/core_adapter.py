"""Request-scoped access to the explicitly injected Maily host contract.

This module intentionally has no Core, Dashboard, SQLite, or legacy imports.
The Core plugin lifecycle binds services to a blueprint request; isolated tests
may inject a synthetic service bundle into ``app.extensions``.
"""
from __future__ import annotations

from flask import current_app, g, has_app_context, has_request_context


class MailyHostUnavailable(RuntimeError):
    pass


def bind_request_services(blueprint, services) -> None:
    """Bind the trusted feature port after Core's app-level guards run.

    This hook only places the already validated, host-injected services in
    request-local ``g``. Core's app-level authentication, authorization and
    CSRF guards run first; this hook cannot allow or short-circuit a request.
    """
    @blueprint.before_request
    def _bind_maily_services():
        g.maily_services = services


def require_injected_core():
    if has_request_context():
        services = getattr(g, "maily_services", None)
        if services is not None:
            return services
    # Explicit host injection for the standalone plugin lifecycle or the
    # still-supported legacy Flask composition. In the standalone runtime the
    # Core binds the Maily feature ports to each blueprint request above; the
    # legacy composition root installs its adapter in app.extensions before
    # plugin initialization. Neither path lets request data supply services.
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
