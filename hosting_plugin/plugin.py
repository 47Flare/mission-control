"""Account-scoped client hosting views; all records come from a Core port."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
import re
import sys
from zoneinfo import ZoneInfo

from flask import Blueprint, abort, render_template

from core.contracts import AuthorizationDecision, AuthorizationRequest
from .contracts import HostingReadScope


_HOSTING_ID = re.compile(r"[0-9a-f]{32}\Z")


def _package_root():
    """Resolve package resources without relying on a loader-provided __file__."""
    package = sys.modules.get(__package__)
    spec = getattr(package, "__spec__", None)
    origin = getattr(spec, "origin", None)
    if not isinstance(origin, str) or not origin:
        raise RuntimeError("hosting_package_origin_unavailable")
    return str(Path(origin).resolve().parent)


def _local_time(value):
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return value
        return parsed.astimezone(ZoneInfo("Europe/Lisbon")).strftime(
            "%d/%m/%Y %H:%M:%S %Z")
    except (ValueError, AttributeError):
        return value


def _summary(record, *, expected_owner_account_id):
    if not isinstance(record, Mapping):
        raise ValueError("hosting record is invalid")
    ident = record.get("id")
    owner_account_id = record.get("owner_account_id")
    domain = record.get("domain")
    site_type = "demo" if record.get("site_type") == "demo" else "configured"
    php_version = record.get("php_version")
    size_bytes = record.get("size_bytes")
    if (not isinstance(ident, str) or not _HOSTING_ID.fullmatch(ident)
            or owner_account_id != expected_owner_account_id
            or not isinstance(domain, str) or not domain or len(domain) > 253
            or (php_version is not None
                and (not isinstance(php_version, str) or len(php_version) > 32))
            or (size_bytes is not None
                and (type(size_bytes) is not int or size_bytes < 0))):
        raise ValueError("hosting record is invalid")
    flags = {}
    for key in ("nginx_active", "php_active", "php_configured"):
        value = record.get(key)
        if type(value) is not bool:
            raise ValueError("hosting record is invalid")
        flags[key] = value
    # Copy only fields required by the client view. Never pass through raw
    # inventory fields such as paths, owner names, database names or aliases.
    return {
        "id": ident, "domain": domain, "site_type": site_type,
        "php_version": php_version, "size_bytes": size_bytes, **flags,
    }


def _detail(record, *, expected_owner_account_id):
    if not isinstance(record, Mapping):
        raise ValueError("hosting detail is invalid")
    summary = _summary(record, expected_owner_account_id=expected_owner_account_id)
    collected_at = record.get("collected_at")
    server_name = record.get("server_name")
    if (not isinstance(collected_at, str) or not collected_at or len(collected_at) > 64
            or (server_name is not None
                and (not isinstance(server_name, str) or len(server_name) > 255))):
        raise ValueError("hosting detail is invalid")
    return {**summary, "collected_at": collected_at,
            "server_name": server_name}


def _size_display(value):
    if type(value) is not int or value < 0:
        return "—"
    for unit, scale in (("GiB", 1024 ** 3), ("MiB", 1024 ** 2), ("KiB", 1024)):
        if value >= scale:
            return f"{value / scale:.1f} {unit}"
    return f"{value} B"


class HostingPlugin:
    def __init__(self):
        self._read_port = None

    def register(self, context):
        port = context.services.plugin_ports.get("hosting")
        if (port is None
                or not callable(getattr(port, "list_for_current_account", None))
                or not callable(getattr(port, "get_for_current_account", None))):
            raise RuntimeError("hosting_read_port_unavailable")
        if not callable(getattr(context.services, "hosting_context", None)):
            raise RuntimeError("hosting_context_resolver_unavailable")
        identity_service = context.services.identity
        if not callable(getattr(identity_service, "current_identity", None)):
            raise RuntimeError("hosting_identity_service_unavailable")
        client_context = context.services.client_context
        hosting_context = context.services.hosting_context
        authorization = context.services.authorization
        if (not callable(client_context) or not callable(hosting_context)
                or not callable(getattr(authorization, "authorize", None))):
            raise RuntimeError("hosting_authorization_context_unavailable")
        self._read_port = port
        blueprint = Blueprint(
            "hosting_plugin", __name__, root_path=_package_root(),
            template_folder="templates")

        @blueprint.app_template_filter("hosting_local_time")
        def hosting_local_time(value):
            return _local_time(value)

        @blueprint.get("/dashboard/client/hosting")
        def client_list():
            scope = _capture_authorized_scope(
                identity_service, client_context, hosting_context, authorization)
            if scope is None:
                abort(403)
            try:
                records = self._read_port.list_for_current_account(scope)
                if (not isinstance(records, Sequence)
                        or isinstance(records, (str, bytes, bytearray))):
                    raise ValueError("hosting list is invalid")
                items = [_summary(record,
                                  expected_owner_account_id=scope.owner_account_id)
                         for record in records]
                if len({item["id"] for item in items}) != len(items):
                    raise ValueError("hosting list is invalid")
            except Exception:
                return render_template(
                    "hosting_plugin/client_hosting_list.html",
                    items=(), error=True), 503
            if not _scope_still_authorized(
                    scope, identity_service, client_context, hosting_context,
                    authorization, hosting_id=None):
                abort(403)
            for item in items:
                item["size_display"] = _size_display(item["size_bytes"])
            return render_template(
                "hosting_plugin/client_hosting_list.html",
                items=items, error=False)

        @blueprint.get("/dashboard/client/hosting/<hosting_id>")
        def client_detail(hosting_id):
            if not _HOSTING_ID.fullmatch(hosting_id):
                abort(404)
            scope = _capture_authorized_scope(
                identity_service, client_context, hosting_context, authorization,
                hosting_id=hosting_id)
            if scope is None:
                abort(403)
            try:
                record = self._read_port.get_for_current_account(scope, hosting_id)
                if record is None:
                    abort(404)
                item = _detail(record,
                               expected_owner_account_id=scope.owner_account_id)
                if item["id"] != hosting_id:
                    abort(404)
            except Exception as exc:
                # Preserve intentional HTTP responses while hiding provider
                # errors and their data from the browser.
                from werkzeug.exceptions import HTTPException
                if isinstance(exc, HTTPException):
                    raise
                abort(503)
            if not _scope_still_authorized(
                    scope, identity_service, client_context, hosting_context,
                    authorization, hosting_id=hosting_id):
                abort(403)
            return render_template(
                "hosting_plugin/client_hosting_detail.html",
                item=item, size=_size_display(item["size_bytes"]))

        context.add_blueprint(blueprint, policies={
            "client_list": {"GET": "hosting:view"},
            "client_detail": {"GET": "hosting:view"},
        })
        context.add_menu_item({
            "key": "hosting.client",
            "label": {"pt": "Alojamentos", "en": "Hosting"},
            "endpoint": "hosting_plugin.client_list",
            "permission": "hosting:view",
        })

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        self._read_port = None


def create_plugin():
    return HostingPlugin()


def _capture_authorized_scope(identity_service, client_context, hosting_context,
                              authorization, *, hosting_id=None):
    """Capture an immutable request context and authorize it fail-closed."""
    try:
        identity = identity_service.current_identity()
        client = client_context()
        if (identity is None or identity.authenticated is not True
                or identity.role != "client" or not identity.subject_id
                or client is None or not client.owner_account_id
                or not client.access_account_id or type(client.delegated) is not bool):
            return None
        hosting_owner = None
        hosting = None
        if hosting_id is not None:
            hosting = hosting_context(hosting_id)
            if (hosting is None or hosting.hosting_id != hosting_id
                    or hosting.owner_account_id != client.owner_account_id):
                return None
            hosting_owner = hosting.owner_account_id
        decision = authorization.authorize(AuthorizationRequest(
            identity=identity, permission="hosting:view", client=client,
            hosting=hosting, resource_id=hosting_id))
        if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
            return None
        return HostingReadScope(
            subject_id=identity.subject_id,
            owner_account_id=client.owner_account_id,
            access_account_id=client.access_account_id,
            delegated=client.delegated is True,
            hosting_owner_account_id=hosting_owner,
        )
    except Exception:
        return None


def _scope_still_authorized(scope, identity_service, client_context,
                            hosting_context, authorization, *, hosting_id):
    """Re-resolve and reauthorize after I/O; never return stale-scope data."""
    current = _capture_authorized_scope(
        identity_service, client_context, hosting_context, authorization,
        hosting_id=hosting_id)
    return current == scope
