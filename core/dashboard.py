"""Modular Dashboard composition root over the Core API 1.1 plugin manager.

The caller supplies session, identity, authorization, audit and feature services.
This factory does not import ``auth.py``, initialize schemas, read credentials,
or enable plugins implicitly.
"""
from __future__ import annotations

from .app import create_core_app
from .csrf import SessionCSRF
from .legacy_adapters import legacy_support_source
from .plugin_sources import TRUSTED_CORE_PLUGINS, core_plugin_sources


def create_modular_dashboard_app(*, secret_key, services, enabled_plugins=(),
                                 config=None, template_folder=None,
                                 include_legacy_support=False, csrf_protector=None,
                                 oauth_flow=None):
    """Compose an unpublished Dashboard app; activation is explicit and fail-closed.

    Plugin sources are the static Core catalog. ``legacy-support`` is included
    only when requested. Maily requires the caller to supply its typed service
    bundle, while Filer/SQL adapters remain unavailable unless explicitly
    injected by the host. No operational configuration is inferred here.
    """
    enabled = set(enabled_plugins)
    sources = core_plugin_sources()
    trusted = set(TRUSTED_CORE_PLUGINS)
    if include_legacy_support:
        sources += (legacy_support_source(),)
        trusted.add("legacy-support")
    if "maily" in enabled and "maily" not in services.plugin_ports:
        raise ValueError("Maily activation requires an explicit host service bundle")
    if oauth_flow is not None and not all(
            callable(getattr(oauth_flow, name, None))
            for name in ("start", "callback", "logout", "renew", "expire")):
        # Validate host composition before creating or initializing any plugins.
        raise ValueError("OAuth flow must implement the Core host contract")
    app = create_core_app(
        secret_key=secret_key,
        services=services,
        sources=sources,
        enabled_plugins=enabled,
        trusted_plugins=trusted,
        config=config,
        csrf_protector=csrf_protector or SessionCSRF(
            session_token_key="csrf", form_token_fields=("csrf", "csrf_token")),
        template_folder=template_folder,
    )
    app.extensions["47flare.dashboard.bootstrap"] = "modular-core"
    if oauth_flow is not None:
        app.extensions["47flare.identity.oauth_flow"] = oauth_flow
    return app
