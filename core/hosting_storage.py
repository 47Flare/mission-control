"""Host-owned resolver and caller for read-only Filer storage measurements.

Only private host configuration maps canonical Registry IDs to an already
deployed Filer agent. Requesters provide a Registry resource ID, never a path,
URL, server address, hosting-agent ID, or credential.
"""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

from file_service import StorageMeasureContext


_CONFIG_NAME = "hosting-storage-agents.json"
_CONFIG_KEYS = {"format", "agents", "bindings"}
_AGENT_KEYS = {"endpoint", "ca_bundle", "key_file", "hosting_ids"}
_BINDING_KEYS = {"account_id", "resource_id", "server_resource_id",
                 "agent_id", "agent_hosting_id", "status"}
_RELATIONS = {
    "servers-manager.server.hosts_hosting": {"server"},
    "servers-manager.virtual_machine.hosts_hosting": {"virtual_machine"},
    "servers-manager.container.hosts_hosting": {"container"},
}
_IDENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$")
_AGENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_HOSTING_ID = re.compile(r"^[0-9a-f]{32}$")


class HostingStorageError(RuntimeError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _private_file(path):
    if path.is_symlink() or not path.is_file():
        raise HostingStorageError("hosting_storage_config_invalid")
    if os.name != "nt":
        info = path.stat()
        if (stat.S_IMODE(info.st_mode) & 0o077
                or hasattr(os, "geteuid") and info.st_uid != os.geteuid()):
            raise HostingStorageError("hosting_storage_config_permissions_invalid")


def _private_https_endpoint(value):
    if not isinstance(value, str) or len(value) > 255:
        return False
    try:
        parts = urlsplit(value)
        address = ipaddress.ip_address(parts.hostname or "")
        return (parts.scheme == "https" and not parts.username and not parts.password
                and not parts.query and not parts.fragment and parts.path == "/v1/files"
                and parts.port is not None and 1 <= parts.port <= 65535
                and address.is_private and not (address.is_loopback or address.is_link_local
                    or address.is_multicast or address.is_unspecified))
    except (ValueError, TypeError):
        return False


def load_hosting_storage_configuration(instance_root):
    path = Path(instance_root) / _CONFIG_NAME
    if not path.exists() and not path.is_symlink():
        return None
    _private_file(path)
    try:
        if path.stat().st_size > 64 * 1024:
            raise HostingStorageError("hosting_storage_config_too_large")
        config = json.loads(path.read_text(encoding="utf-8"))
    except HostingStorageError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise HostingStorageError("hosting_storage_config_invalid") from exc
    if (not isinstance(config, dict) or set(config) != _CONFIG_KEYS
            or type(config.get("format")) is not int or config["format"] != 1
            or not isinstance(config.get("agents"), dict)
            or not 1 <= len(config["agents"]) <= 32
            or not isinstance(config.get("bindings"), list)
            or len(config["bindings"]) > 2048):
        raise HostingStorageError("hosting_storage_config_invalid")
    agents = {}
    for agent_id, item in config["agents"].items():
        if (not isinstance(agent_id, str) or not _AGENT.fullmatch(agent_id)
                or not isinstance(item, dict) or set(item) != _AGENT_KEYS
                or not _private_https_endpoint(item.get("endpoint"))
                or not isinstance(item.get("hosting_ids"), list)
                or not item["hosting_ids"] or len(item["hosting_ids"]) > 256
                or any(not isinstance(x, str) or not _HOSTING_ID.fullmatch(x)
                       for x in item["hosting_ids"])
                or len(set(item["hosting_ids"])) != len(item["hosting_ids"])):
            raise HostingStorageError("hosting_storage_agent_invalid")
        ca_bundle = item.get("ca_bundle")
        key_file = item.get("key_file")
        if (not isinstance(ca_bundle, str) or not os.path.isabs(ca_bundle)
                or not isinstance(key_file, str) or not os.path.isabs(key_file)):
            raise HostingStorageError("hosting_storage_agent_invalid")
        _private_file(Path(key_file))
        if not Path(ca_bundle).is_file() or Path(ca_bundle).is_symlink():
            raise HostingStorageError("hosting_storage_agent_invalid")
        agents[agent_id] = dict(item)
    bindings = {}
    bound_roots = set()
    for row in config["bindings"]:
        if (not isinstance(row, dict) or set(row) != _BINDING_KEYS
                or row.get("status") not in {"active", "revoked"}
                or any(not isinstance(row.get(key), str) or not _IDENT.fullmatch(row[key])
                       for key in ("account_id", "resource_id", "server_resource_id"))
                or not isinstance(row.get("agent_id"), str)
                or not _AGENT.fullmatch(row["agent_id"])
                or not isinstance(row.get("agent_hosting_id"), str)
                or not _HOSTING_ID.fullmatch(row["agent_hosting_id"])
                or row["agent_id"] not in agents
                or row["agent_hosting_id"] not in agents[row["agent_id"]]["hosting_ids"]):
            raise HostingStorageError("hosting_storage_binding_invalid")
        key = (row["account_id"], row["resource_id"], row["server_resource_id"])
        root_key = (row["agent_id"], row["agent_hosting_id"])
        if key in bindings or root_key in bound_roots:
            raise HostingStorageError("hosting_storage_binding_duplicate")
        bindings[key] = dict(row)
        bound_roots.add(root_key)
    return {"agents": agents, "bindings": bindings}


class HostingStorageMeasurementResolver:
    """Resolve current Registry ownership and invoke one pinned Filer agent."""
    def __init__(self, *, registry_path, instance_root, plugin_is_active,
                 service_is_active, account_is_active):
        self.registry_path = Path(registry_path)
        self.instance_root = Path(instance_root)
        self._plugin_is_active = plugin_is_active
        self._service_is_active = service_is_active
        self._account_is_active = account_is_active

    def measure(self, account_id, resource_id):
        if (self._plugin_is_active("servers-manager") is not True
                or self._account_is_active(account_id) is not True):
            raise HostingStorageError("hosting_storage_resource_unavailable")
        try:
            config = load_hosting_storage_configuration(self.instance_root)
        except HostingStorageError:
            raise
        if config is None:
            raise HostingStorageError("hosting_storage_agent_unavailable")
        try:
            import sqlite3
            db = sqlite3.connect(str(self.registry_path), timeout=2)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            row = db.execute("""SELECT r.id,r.account_id,r.resource_type,r.provider_id,
                    r.service_id,r.provider_epoch,r.status,p.epoch,p.active
                FROM core_resources r JOIN resource_registry_providers p
                  ON p.plugin_id=r.provider_id
                WHERE r.id=? AND r.account_id=?""", (resource_id, account_id)).fetchone()
            if (row is None or row["resource_type"] != "hosting"
                    or row["provider_id"] != "servers-manager"
                    or row["status"] != "active" or row["active"] != 1
                    or row["provider_epoch"] != row["epoch"]
                    or self._service_is_active(account_id, row["service_id"],
                                               "servers-manager") is not True):
                raise HostingStorageError("hosting_storage_resource_unavailable")
            relation_rows = db.execute("""SELECT x.source_id,x.target_id,x.relation_type,
                    s.resource_type AS source_type,s.provider_id AS source_provider,
                    s.provider_epoch AS source_epoch,sp.epoch AS source_current_epoch,
                    sp.active AS source_provider_active
                FROM core_resource_relations x JOIN resource_registry_providers p
                  ON p.plugin_id=x.provider_id
                JOIN core_resources s ON s.id=x.source_id AND s.account_id=x.account_id
                JOIN core_resources t ON t.id=x.target_id AND t.account_id=x.account_id
                JOIN resource_registry_providers sp ON sp.plugin_id=s.provider_id
                WHERE x.account_id=? AND x.provider_id='servers-manager'
                  AND x.status='active' AND x.provider_epoch=p.epoch AND p.active=1
                  AND t.id=? AND t.status='active' AND s.status='active'
                  AND sp.active=1 AND s.provider_epoch=sp.epoch""",
                (account_id, resource_id)).fetchall()
        except HostingStorageError:
            raise
        except Exception as exc:
            raise HostingStorageError("hosting_storage_registry_unavailable") from exc
        finally:
            try:
                db.close()
            except (UnboundLocalError, AttributeError):
                pass
        candidates = []
        for relation in relation_rows:
            expected_types = _RELATIONS.get(relation["relation_type"])
            if expected_types is None or relation["source_type"] not in expected_types:
                continue
            candidates.append((relation["source_id"], relation["relation_type"]))
        if len(candidates) != 1:
            raise HostingStorageError("hosting_storage_server_binding_ambiguous")
        server_id, _relation_type = candidates[0]
        binding = config["bindings"].get((account_id, resource_id, server_id))
        if binding is None or binding["status"] != "active":
            raise HostingStorageError("hosting_storage_binding_unavailable")
        agent = config["agents"][binding["agent_id"]]
        try:
            from file_transport import SignedHTTPTransport
            key_path = Path(agent["key_file"])
            _private_file(key_path)
            key = key_path.read_bytes()
            if len(key) == 64:
                try:
                    key = bytes.fromhex(key.decode("ascii"))
                except (UnicodeError, ValueError) as exc:
                    raise HostingStorageError("hosting_storage_agent_invalid") from exc
            if len(key) < 32:
                raise HostingStorageError("hosting_storage_agent_invalid")
            client = SignedHTTPTransport(agent["endpoint"], key,
                                         ca_bundle=agent["ca_bundle"], timeout=5)
            context = StorageMeasureContext(
                hosting_id=binding["agent_hosting_id"], resource_id=resource_id,
                account_id=account_id)
            result = client(binding["agent_hosting_id"], "plugin:servers-manager",
                            "measure", "", authorization_context=context.to_claim())
        except HostingStorageError:
            raise
        except Exception as exc:
            raise HostingStorageError("hosting_storage_agent_unavailable") from exc
        return result
