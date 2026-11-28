"""Host-owned, account-scoped read-only remote log access for Log Viewer.

The host configuration binds Registry resources to fixed agent/source IDs. The
browser and plugin never provide a path, executable, endpoint, or server URL.
"""
from __future__ import annotations

import json
import ipaddress
import os
from pathlib import Path
import re
import stat
from types import MappingProxyType
from urllib.parse import urlsplit
from dataclasses import replace

import requests


MAX_LINES = 500
MAX_BYTES = 256 * 1024
MAX_HISTORY_DAYS = 90
_ACCOUNT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_RESOURCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_SOURCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}\Z")
_AGENT_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_KINDS = frozenset({"access", "error", "php_error", "additional"})
_SERVERS = frozenset({"apache", "nginx", "caddy", "php-fpm"})
_RELATION = "servers-manager.server.hosts_hosting"
_READ_PATH = "/v1/logs/read"
_CURSOR = re.compile(r"[A-Za-z0-9_-]{32,128}\Z")
_SEVERITIES = frozenset({"debug", "info", "warning", "error", "critical"})
_SAFE_REASON = re.compile(r"log_viewer_[a-z0-9_]{1,80}\Z")


class LogViewerHostError(RuntimeError):
    """Stable, sanitized host failure code."""

    def __init__(self, reason):
        self.code = reason if isinstance(reason, str) and _SAFE_REASON.fullmatch(reason) else "log_viewer_host_error"
        super().__init__(self.code)


class LogViewerHostConfigurationError(LogViewerHostError):
    pass


class _LogViewerPortBundle:
    __slots__ = ("agent", "source_registry")

    def __init__(self, reader):
        self.agent = reader
        self.source_registry = reader


def _regular_file(value: object, *, private: bool = False) -> str:
    if not isinstance(value, str) or not os.path.isabs(value):
        raise LogViewerHostConfigurationError("log_viewer_host_path_invalid")
    path = Path(value)
    try:
        info = path.lstat()
    except OSError:
        raise LogViewerHostConfigurationError("log_viewer_host_path_invalid") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise LogViewerHostConfigurationError("log_viewer_host_path_invalid")
    if os.name != "nt":
        mode = stat.S_IMODE(info.st_mode)
        if (private and (info.st_uid != os.geteuid() or mode & 0o077)
                or not private and mode & 0o022):
            raise LogViewerHostConfigurationError("log_viewer_host_file_permissions_invalid")
    return str(path.resolve(strict=True))


def _private_agent_hostname(value: str) -> bool:
    """Only connect to private literals or the host-owned internal DNS zone."""
    hostname = value.lower().rstrip(".")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return hostname.endswith(".internal")
    return ((address.is_private and not address.is_reserved)
            or address.is_loopback or address.is_link_local)


def load_log_viewer_host_config(instance_root: str | Path) -> dict | None:
    """Load the host-owned file; absent config leaves the optional port offline."""
    root = Path(instance_root).resolve(strict=True)
    path = root / "log-viewer-host.json"
    if not path.exists() and not path.is_symlink():
        return None
    _regular_file(str(path), private=True)
    try:
        if path.stat().st_size > 4 * 1024 * 1024:
            raise LogViewerHostConfigurationError("log_viewer_host_configuration_too_large")
        value = json.loads(path.read_text(encoding="utf-8"))
        return validate_log_viewer_host_config(value)
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        if isinstance(exc, LogViewerHostConfigurationError):
            raise
        raise LogViewerHostConfigurationError("log_viewer_host_configuration_invalid") from None


def validate_log_viewer_host_config(value: object) -> dict:
    if not isinstance(value, dict) or set(value) != {"format", "agents", "sources"} or value["format"] != 1:
        raise LogViewerHostConfigurationError("log_viewer_host_configuration_invalid")
    agents, sources = value["agents"], value["sources"]
    if not isinstance(agents, list) or not 1 <= len(agents) <= 64:
        raise LogViewerHostConfigurationError("log_viewer_host_agents_invalid")
    if not isinstance(sources, list) or len(sources) > 10000:
        raise LogViewerHostConfigurationError("log_viewer_host_sources_invalid")
    normalized_agents = {}
    for raw in agents:
        if (not isinstance(raw, dict)
                or set(raw) != {"id", "endpoint", "ca_file", "client_certificate", "client_private_key"}):
            raise LogViewerHostConfigurationError("log_viewer_host_agent_invalid")
        agent_id = raw["id"]
        parts = urlsplit(raw["endpoint"]) if isinstance(raw["endpoint"], str) else None
        hostname = parts.hostname if parts and parts.hostname else ""
        if (not isinstance(agent_id, str) or not _AGENT_ID.fullmatch(agent_id)
                or agent_id in normalized_agents or parts is None or parts.scheme != "https"
                or not _private_agent_hostname(hostname) or parts.username or parts.password or parts.query
                or parts.fragment or parts.path not in {"", "/"}):
            raise LogViewerHostConfigurationError("log_viewer_host_agent_invalid")
        try:
            if parts.port is not None and not 1 <= parts.port <= 65535:
                raise ValueError
        except ValueError:
            raise LogViewerHostConfigurationError("log_viewer_host_agent_invalid") from None
        normalized_agents[agent_id] = {
            "endpoint": parts._replace(path="", query="", fragment="").geturl().rstrip("/"),
            "ca_file": _regular_file(raw["ca_file"]),
            "client_certificate": _regular_file(raw["client_certificate"]),
            "client_private_key": _regular_file(raw["client_private_key"], private=True),
        }
    normalized_sources = []
    seen = set()
    for raw in sources:
        expected = {"id", "account_id", "resource_id", "server_resource_id", "agent_id",
                    "kind", "server", "label", "status"}
        if not isinstance(raw, dict) or set(raw) != expected:
            raise LogViewerHostConfigurationError("log_viewer_host_source_invalid")
        if (not isinstance(raw["id"], str) or not _SOURCE_ID.fullmatch(raw["id"])
                or not isinstance(raw["account_id"], str)
                or not _ACCOUNT_ID.fullmatch(raw["account_id"])
                or not isinstance(raw["resource_id"], str)
                or not _RESOURCE_ID.fullmatch(raw["resource_id"])
                or not isinstance(raw["server_resource_id"], str)
                or not _RESOURCE_ID.fullmatch(raw["server_resource_id"])
                or raw["agent_id"] not in normalized_agents
                or raw["kind"] not in _KINDS or raw["server"] not in _SERVERS
                or not isinstance(raw["label"], str) or not 1 <= len(raw["label"].strip()) <= 48
                or any(ord(char) < 32 for char in raw["label"])
                or raw["status"] not in {"active", "disabled"}):
            raise LogViewerHostConfigurationError("log_viewer_host_source_invalid")
        key = (raw["resource_id"], raw["id"])
        if key in seen:
            raise LogViewerHostConfigurationError("log_viewer_host_source_ambiguous")
        seen.add(key)
        normalized_sources.append(MappingProxyType(dict(raw)))
    return {"agents": MappingProxyType(normalized_agents), "sources": tuple(normalized_sources)}


class LogViewerHostPort:
    """One plugin-scoped source registry and mTLS reader; never accepts paths."""
    def __init__(self, *, config_loader, resources, identity, client_context,
                 account_context, entitlements, transport=None,
                 timeout=(2.0, 5.0)):
        self._config_loader = config_loader
        self._resources = resources
        self._identity = identity
        self._client_context = client_context
        self._account_context = account_context
        self._entitlements = entitlements
        self._transport = transport
        self._timeout = timeout

    def for_plugin(self, plugin_id: str):
        if plugin_id != "log-viewer":
            raise PermissionError("log_viewer_port_forbidden")
        return _LogViewerPortBundle(self)

    def sources_for_resource(self, resource):
        config = self._load_config()
        account_id = getattr(resource, "account_id", None)
        resource_id = getattr(resource, "id", None)
        if (getattr(resource, "type", None) != "hosting"
                or getattr(resource, "status", None) != "active"
                or not isinstance(account_id, str) or not isinstance(resource_id, str)):
            return ()
        return tuple({"id": item["id"], "kind": item["kind"], "server": item["server"],
                      "label": item["label"], "resource_id": item["resource_id"]}
                     for item in config["sources"]
                     if item["status"] == "active" and item["account_id"] == account_id
                     and item["resource_id"] == resource_id)

    def read_page(self, *, resource_id, source_id, cursor=None, max_lines=100,
                  max_bytes=MAX_BYTES, max_history_days=MAX_HISTORY_DAYS,
                  account_context=None):
        config = self._load_config()
        source = self._find_source(config, resource_id, source_id)
        context = self._authorized_context(account_context)
        account_id = getattr(context, "access_account_id", None)
        if account_id != source["account_id"]:
            raise PermissionError("log_viewer_resource_denied")
        permission = "log-viewer:view"
        resource = self._resources.get(resource_id, permission=permission, context=context)
        server = self._resources.get(source["server_resource_id"], permission=permission, context=context)
        if (resource is None or resource.type != "hosting" or resource.status != "active"
                or resource.account_id != account_id or server is None
                or server.type != "server" or server.status != "active"
                or server.account_id != account_id):
            raise PermissionError("log_viewer_resource_denied")
        hosted = self._resources.related(server.id, _RELATION, permission=permission, context=context)
        if not any(item.id == resource.id and item.account_id == account_id for item in hosted):
            raise PermissionError("log_viewer_resource_denied")
        limits = self._entitlements.limits_for_service(
            "log-viewer.logs", permission=permission, context=context)
        normalized_limits = {key: entry.get("value") for key, entry in limits.items()
                             if isinstance(entry, dict) and type(entry.get("value")) is int}
        if (type(normalized_limits.get("max_lines")) is not int
                or normalized_limits["max_lines"] < 1
                or type(normalized_limits.get("history_days")) is not int
                or normalized_limits["history_days"] < 1):
            raise PermissionError("log_viewer_entitlement_denied")
        lines = min(_int(max_lines, 1, MAX_LINES),
                    _int(normalized_limits.get("max_lines"), 1, MAX_LINES))
        history = min(_int(max_history_days, 1, MAX_HISTORY_DAYS),
                      _int(normalized_limits.get("history_days"), 1, MAX_HISTORY_DAYS))
        byte_limit = min(_int(max_bytes, 1, MAX_BYTES), MAX_BYTES)
        if cursor is not None and (not isinstance(cursor, str) or not _CURSOR.fullmatch(cursor)):
            raise PermissionError("log_viewer_cursor_invalid")
        agent = config["agents"].get(source["agent_id"])
        if agent is None:
            raise LogViewerHostError("log_viewer_agent_unavailable")
        payload = {"account_id": account_id, "resource_id": resource_id,
                   "server_resource_id": source["server_resource_id"],
                   "source_id": source_id, "cursor": cursor,
                   "max_lines": lines, "max_bytes": byte_limit,
                   "max_history_days": history}
        try:
            request = {
                "json": payload,
                "cert": (agent["client_certificate"], agent["client_private_key"]),
                "verify": agent["ca_file"], "timeout": self._timeout,
                "allow_redirects": False, "stream": True,
                "headers": {"Accept": "application/json"},
            }
            endpoint = agent["endpoint"] + _READ_PATH
            if self._transport is not None:
                response = self._transport(endpoint, **request)
                return _read_response(response, lines, byte_limit)
            # Ignore ambient proxy environment variables: the host-owned mTLS
            # route must connect to the configured agent endpoint directly.
            with requests.Session() as session:
                session.trust_env = False
                response = session.post(endpoint, **request)
                return _read_response(response, lines, byte_limit)
        except PermissionError:
            raise
        except LogViewerHostError:
            raise
        except Exception:
            raise LogViewerHostError("log_viewer_agent_unavailable") from None

    def _authorized_context(self, supplied):
        identity = self._identity.current_identity()
        if identity is None or identity.authenticated is not True:
            raise PermissionError("authentication_required")
        if identity.role == "superadmin":
            account_id = getattr(supplied, "access_account_id", None)
            if not isinstance(account_id, str):
                raise PermissionError("administrative_account_context_required")
            resolved = self._account_context(account_id)
            if resolved is None or resolved != supplied:
                raise PermissionError("administrative_account_context_invalid")
            return resolved
        if identity.role != "client":
            raise PermissionError("authenticated_client_required")
        current = self._client_context()
        if current is None or (supplied is not None and supplied != current):
            raise PermissionError("account_context_invalid")
        return current

    def _load_config(self):
        config = self._config_loader()
        if not isinstance(config, dict):
            raise LogViewerHostError("log_viewer_host_unavailable")
        return config

    @staticmethod
    def _find_source(config, resource_id, source_id):
        if (not isinstance(resource_id, str) or not _RESOURCE_ID.fullmatch(resource_id)
                or not isinstance(source_id, str) or not _SOURCE_ID.fullmatch(source_id)):
            raise PermissionError("log_viewer_resource_denied")
        matches = [item for item in config["sources"] if item["status"] == "active"
                   and item["resource_id"] == resource_id and item["id"] == source_id]
        if len(matches) != 1:
            raise PermissionError("log_viewer_source_denied")
        return matches[0]


def _int(value, minimum, maximum):
    if type(value) is not int:
        return minimum
    return max(minimum, min(value, maximum))


def _read_response(response, max_lines, max_bytes):
    try:
        if response.status_code != 200:
            raise LogViewerHostError("log_viewer_agent_unavailable")
        content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise LogViewerHostError("log_viewer_agent_response_invalid")
        length = response.headers.get("Content-Length")
        if length is not None and (not length.isdigit() or int(length) > max_bytes):
            raise LogViewerHostError("log_viewer_agent_response_too_large")
        chunks, size = [], 0
        for chunk in response.iter_content(chunk_size=8192):
            size += len(chunk)
            if size > max_bytes:
                raise LogViewerHostError("log_viewer_agent_response_too_large")
            chunks.append(chunk)
        try:
            value = json.loads(b"".join(chunks))
        except (ValueError, UnicodeDecodeError):
            raise LogViewerHostError("log_viewer_agent_response_invalid") from None
        if (not isinstance(value, dict) or set(value) != {"entries", "next_cursor", "has_more"}
                or not isinstance(value["entries"], list) or len(value["entries"]) > max_lines
                or (value["next_cursor"] is not None and
                    (not isinstance(value["next_cursor"], str)
                     or not _CURSOR.fullmatch(value["next_cursor"])))
                or type(value["has_more"]) is not bool):
            raise LogViewerHostError("log_viewer_agent_response_invalid")
        if value["has_more"] != (value["next_cursor"] is not None):
            raise LogViewerHostError("log_viewer_agent_response_invalid")
        for item in value["entries"]:
            if (not isinstance(item, dict)
                    or set(item) != {"timestamp", "severity", "status_code", "message"}
                    or not isinstance(item["timestamp"], str) or len(item["timestamp"]) > 32
                    or not isinstance(item["severity"], str)
                    or item["severity"] not in _SEVERITIES
                    or (item["status_code"] is not None and
                        (type(item["status_code"]) is not int
                         or not 100 <= item["status_code"] <= 599))
                    or not isinstance(item["message"], str) or len(item["message"]) > 512):
                raise LogViewerHostError("log_viewer_agent_response_invalid")
        return value
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            close()


def compose_log_viewer_host_port(instance_root, *, approved_sources, resource_registry,
                                 identity, client_context, account_context,
                                 authorization, service_entitlements,
                                 active_plugin, transport=None):
    """Compose only when the host-approved Log Viewer source and config exist."""
    from pathlib import Path

    root = Path(instance_root).resolve(strict=True)
    initial = load_log_viewer_host_config(root)
    if initial is None:
        return None
    source = next((item for item in approved_sources
                   if item.manifest.name == "log-viewer"), None)
    if source is None:
        raise LogViewerHostConfigurationError("log_viewer_plugin_not_approved")
    if ("log-viewer" not in source.port_keys
            or "core.account_context" not in source.port_keys
            or "core.account_directory" not in source.port_keys
            or "core.service_entitlements" not in source.port_keys
            or "hosting" not in source.resource_read_types
            or "log-viewer.logs" not in source.manifest.services
            or "log-viewer:view" not in source.manifest.permissions):
        raise LogViewerHostConfigurationError("log_viewer_host_contract_not_approved")
    servers_source = next((item for item in approved_sources
                           if item.manifest.name == "servers-manager"), None)
    server_types = {item.get("id") for item in getattr(
        servers_source.manifest, "resource_types", ())} if servers_source else set()
    server_relations = {item.get("id"): item for item in getattr(
        servers_source.manifest, "resource_relations", ())} if servers_source else {}
    relation = server_relations.get(_RELATION)
    if ("server" not in server_types or relation != {
            "id": _RELATION, "source_type": "server", "target_type": "hosting"}):
        raise LogViewerHostConfigurationError("log_viewer_registry_contract_unavailable")
    # This widened Registry view remains private to this host adapter. The
    # plugin receives only its own manifest scope and cannot list server data.
    types = {item["id"]: item for item in source.manifest.resource_types}
    types.update({item["id"]: item for item in servers_source.manifest.resource_types
                  if item.get("id") == "server"})
    relations = {item["id"]: item for item in source.manifest.resource_relations}
    relations[_RELATION] = relation
    host_manifest = replace(source.manifest,
        resource_types=tuple(types.values()),
        resource_relations=tuple(relations.values()))
    resources = resource_registry.for_plugin(
        "log-viewer", host_manifest,
        readable_types=("hosting", "server"),
        readable_relations=(_RELATION,),
        identity=identity, client_context=client_context,
        authorization=authorization,
        account_context_resolver=account_context,
        active_plugin=active_plugin)
    scoped_entitlements = service_entitlements.for_plugin(
        "log-viewer", source.manifest.permissions)
    return LogViewerHostPort(
        config_loader=lambda: load_log_viewer_host_config(root), resources=resources,
        identity=identity, client_context=client_context,
        account_context=account_context, entitlements=scoped_entitlements,
        transport=transport)


__all__ = ["LogViewerHostError", "LogViewerHostConfigurationError",
           "LogViewerHostPort", "load_log_viewer_host_config",
           "validate_log_viewer_host_config", "compose_log_viewer_host_port"]
