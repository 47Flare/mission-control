"""Core Plugin Contract v1 entry point."""

from __future__ import annotations

import json
from pathlib import Path
from collections.abc import Mapping

from .service import LogViewerService


def load_manifest():
    return json.loads((Path(__file__).parent / "manifest.json").read_text(encoding="utf-8"))


class LogViewerPlugin:
    def __init__(self):
        self._context = None
        self._service = None

    def register(self, context):
        if context.name != "log-viewer":
            raise ValueError("Core manifest name does not match Log Viewer plugin id")
        self._context = context
        capabilities = getattr(context.services, "plugin_ports", {}) or {}
        log_ports = capabilities.get("log-viewer") if isinstance(capabilities, Mapping) else None
        self._service = LogViewerService(
            resource_registry=getattr(context, "resources", None),
            entitlement_port=capabilities.get("core.service_entitlements"),
            reader=getattr(log_ports, "agent", None),
            source_registry=getattr(log_ports, "source_registry", None),
            audit_port=getattr(context.services, "audit", None),
        )
        from .core_routes import create_blueprint
        identity_service = context.services.identity
        bp = create_blueprint(
            self._service,
            identity_provider=identity_service.current_identity,
            context_provider=lambda: _request_context(context),
            accounts_provider=lambda: _active_accounts(context),
        )
        context.add_menu_item({
            "key": "log-viewer.sites",
            "label": {"pt": "Log Viewer — Logs dos meus sites", "en": "Log Viewer — My site logs"},
            "endpoint": "log_viewer.index", "permission": "log-viewer:view",
        })
        context.add_blueprint(bp, url_prefix="/dashboard/log-viewer", permission="log-viewer:view")

    def initialize(self, _context):
        if self._context is None:
            raise RuntimeError("plugin was not registered")

    def shutdown(self, _context):
        self._service = None
        self._context = None


def _request_context(context):
    identity = context.services.identity.current_identity()
    services = context.services
    if identity is None:
        return None
    if identity.role != "superadmin":
        # Client scope is derived by Core from the authenticated request.
        return None
    capabilities = getattr(services, "plugin_ports", {}) or {}
    directory = capabilities.get("core.account_directory") if isinstance(capabilities, Mapping) else None
    resolve_context = capabilities.get("core.account_context") if isinstance(capabilities, Mapping) else None
    directory = _account_directory_for_plugin(directory)
    list_active = getattr(directory, "list_active", None)
    if not callable(list_active) or not callable(resolve_context):
        return None
    try:
        from flask import request
        account_id = request.args.get("account", "")
        if not account_id or not any(isinstance(item, Mapping) and item.get("id") == account_id
                                     for item in list_active()):
            return None
        return resolve_context(account_id)
    except Exception:
        return None


def _active_accounts(context):
    identity = context.services.identity.current_identity()
    if identity is None or getattr(identity, "role", None) != "superadmin":
        return ()
    ports = getattr(context.services, "plugin_ports", {}) or {}
    directory = ports.get("core.account_directory") if isinstance(ports, Mapping) else None
    directory = _account_directory_for_plugin(directory)
    list_active = getattr(directory, "list_active", None)
    if not callable(list_active):
        return ()
    try:
        return tuple({"id": item["id"], "name": item["name"]}
                     for item in list_active()
                     if isinstance(item, Mapping) and isinstance(item.get("id"), str)
                     and isinstance(item.get("name"), str))
    except Exception:
        return ()


def _account_directory_for_plugin(directory):
    for_plugin = getattr(directory, "for_plugin", None)
    if not callable(for_plugin):
        return directory
    try:
        return for_plugin("log-viewer", ("log-viewer:view",))
    except Exception:
        return None


def create_plugin(**ports):
    return LogViewerPlugin(**ports)
