"""Host composition for the optional Application Gateway signon broker.

The broker itself remains in the approved SQL Manager distribution. This
module only binds it to host-owned Registry, provider, storage and mTLS
configuration after the ordinary verified Plugin Manager has composed it.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat

from .application_gateway_broker_client import ApplicationGatewayBrokerClient


_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")
_SQL_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,47}\Z")


class SignonHostConfigurationError(RuntimeError):
    pass


_CONFIG_FIELDS = {
    "format", "broker_id", "bind", "port", "server_certificate",
    "server_private_key", "client_ca", "phpmyadmin_client_sha256",
    "core_client_sha256", "broker_client_endpoint", "broker_client_ca",
    "broker_client_certificate", "broker_client_private_key",
    "gateway_receipt_endpoint", "gateway_ca", "gateway_client_certificate",
    "gateway_client_private_key", "phpmyadmin_sql_host", "lease_seconds",
}


def _file(path_value, *, private=False):
    if not isinstance(path_value, str) or not os.path.isabs(path_value):
        raise SignonHostConfigurationError("signon_host_path_invalid")
    path = Path(path_value)
    if path.is_symlink() or not path.is_file():
        raise SignonHostConfigurationError("signon_host_path_invalid")
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode):
        raise SignonHostConfigurationError("signon_host_path_invalid")
    if os.name != "nt":
        mode = stat.S_IMODE(metadata.st_mode)
        if private and metadata.st_uid != os.geteuid():
            raise SignonHostConfigurationError("signon_host_owner_invalid")
        if private and mode & 0o077:
            raise SignonHostConfigurationError("signon_host_key_permissions_invalid")
        if not private and mode & 0o022:
            raise SignonHostConfigurationError("signon_host_file_permissions_invalid")
    return str(path.resolve(strict=True))


def _certificate_fingerprint(path):
    import ssl
    try:
        der = ssl.PEM_cert_to_DER_cert(Path(path).read_text(encoding="ascii"))
        return hashlib.sha256(der).hexdigest()
    except Exception:
        raise SignonHostConfigurationError("signon_host_certificate_invalid") from None


def load_signon_host_config(instance_root):
    root = Path(instance_root).resolve(strict=True)
    path = root / "sql-manager-signon.json"
    if path.is_symlink() or not path.is_file():
        return None
    _file(str(path), private=True)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict) or set(value) != _CONFIG_FIELDS or value["format"] != 1:
            raise ValueError("shape")
        address = ipaddress.ip_address(value["bind"])
        if (not address.is_private or address.is_unspecified or address.is_loopback
                or address.is_multicast or address.is_link_local
                or type(value["port"]) is not int or not 1024 <= value["port"] <= 65535
                or value["broker_id"] != "sql-manager-broker"
                or type(value["lease_seconds"]) is not int
                or not 30 <= value["lease_seconds"] <= 900
                or not isinstance(value["phpmyadmin_sql_host"], str)
                or not value["phpmyadmin_sql_host"]):
            raise ValueError("listener")
        for key in ("broker_client_endpoint", "gateway_receipt_endpoint"):
            from urllib.parse import urlsplit
            parsed = urlsplit(value[key]) if isinstance(value[key], str) else None
            if (not parsed or parsed.scheme != "https" or not parsed.hostname
                    or parsed.username or parsed.password or parsed.query or parsed.fragment):
                raise ValueError("endpoint")
        for key in ("server_certificate", "client_ca", "broker_client_ca",
                    "broker_client_certificate", "gateway_ca", "gateway_client_certificate"):
            value[key] = _file(value[key])
        for key in ("server_private_key", "broker_client_private_key",
                    "gateway_client_private_key"):
            value[key] = _file(value[key], private=True)
        for key in ("phpmyadmin_client_sha256", "core_client_sha256"):
            fingerprints = value[key]
            if (not isinstance(fingerprints, list) or not fingerprints
                    or len(fingerprints) > 16
                    or any(not isinstance(item, str) or not _FINGERPRINT.fullmatch(item)
                           for item in fingerprints)
                    or len(set(fingerprints)) != len(fingerprints)):
                raise ValueError("fingerprint")
        if set(value["phpmyadmin_client_sha256"]) & set(value["core_client_sha256"]):
            raise ValueError("fingerprint_role_collision")
        if (_certificate_fingerprint(value["gateway_client_certificate"])
                not in _gateway_broker_fingerprints(root)):
            raise ValueError("gateway_broker_certificate_not_approved")
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise SignonHostConfigurationError("signon_host_configuration_invalid") from exc
    return value


def _gateway_broker_fingerprints(root):
    path = root / "application-gateway.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        return {entry["certificate_sha256"] for entry in doc.get("brokers", [])
                if isinstance(entry, dict) and entry.get("broker_id") == "sql-manager-broker"}
    except Exception:
        return set()


class _BrokerConfigResolver:
    """Expose the account/server resolver protocol required by the SQL provider."""
    def __init__(self, host_port):
        self._host = host_port

    def server_ids_for_account(self, account_id):
        assignment = self._host._read_configuration()["accounts"].get(account_id)
        if not isinstance(assignment, dict):
            raise PermissionError("sql_server_not_authorized")
        return tuple(assignment.get("server_ids", ()))

    def for_server(self, account_id, server_id):
        config = self._host._read_configuration()
        assignment = config["accounts"].get(account_id)
        server = config["servers"].get(server_id)
        if (not isinstance(assignment, dict) or server_id not in assignment.get("server_ids", ())
                or not isinstance(server, dict)):
            raise PermissionError("sql_server_not_authorized")
        return self._host._mariadb_config(server_id, server, assignment)

    def __call__(self, account_id):
        ids = self.server_ids_for_account(account_id)
        if len(ids) != 1:
            raise PermissionError("sql_server_selection_required")
        return self.for_server(account_id, ids[0])


class _BrokerSQLProvider:
    """Host-only provider; it never enters PluginContext.

    Issue calls reach this adapter only after a Gateway receipt is redeemed and
    the host Registry resolver has revalidated the current resource tuple.
    Retained host configuration allows revocation to finish after entitlement
    removal, without reviving access for new leases.
    """
    def __init__(self, host_port, adapter_provider):
        self._host = host_port
        self._provider = adapter_provider

    def for_server(self, account_id, server_id):
        if not isinstance(account_id, str) or not account_id:
            raise PermissionError("sql_account_scope_invalid")
        config = self._host._read_configuration()
        assignment = config["accounts"].get(account_id)
        if not isinstance(assignment, dict) or server_id not in assignment.get("server_ids", ()):
            raise PermissionError("sql_server_not_authorized")
        if server_id not in config["servers"]:
            raise PermissionError("sql_server_not_authorized")
        return self._provider.for_server(account_id, server_id)


def build_signon_broker(instance_root, core_app):
    """Return the verified plugin broker WSGI app, TLS settings and manager."""
    from .application_gateway import create_mtls_server
    from .application_gateway_resource_resolver import (
        HostResourceMetadataResolver, ResourceMetadataScope)
    from .plugin_storage import SQLitePluginStorageProvider

    manager = core_app.extensions.get("47flare.plugin_manager")
    if manager is None or manager.states.get("sql-manager") != "enabled":
        raise SignonHostConfigurationError("sql_manager_not_applied")
    # The source factory above was resolved by PluginDistributionSpec and loaded
    # through its RECORD-verified importer. Do not import the plugin if disabled.
    source = manager.sources.get("sql-manager")
    if source is None or "sql-manager" not in manager.trusted_plugins:
        raise SignonHostConfigurationError("sql_manager_distribution_unapproved")

    config = load_signon_host_config(instance_root)
    if config is None:
        raise SignonHostConfigurationError("signon_host_configuration_missing")

    state_store = core_app.extensions.get("47flare.plugin_state.store")
    catalog_ids = tuple(core_app.extensions.get("47flare.standalone.plugin_catalog", ()))
    if state_store is None or not catalog_ids:
        raise SignonHostConfigurationError("applied_composition_unavailable")
    from .plugin_worker import _assert_applied_composition
    _assert_applied_composition(state_store, catalog_ids, manager.states)

    services = manager.services
    host_port = services.plugin_ports.get("sql-manager.sql")
    storage_provider = services.plugin_ports.get("core.plugin_storage")
    administration = core_app.extensions.get("47flare.administration.store")
    registry = core_app.extensions.get("47flare.resource_registry")
    if (host_port is None or not isinstance(storage_provider, SQLitePluginStorageProvider)
            or administration is None or registry is None):
        raise SignonHostConfigurationError("signon_host_ports_unavailable")

    from flare_sql_manager.mariadb import MariaDBAdapterProvider
    from flare_sql_manager.signon_broker import CredentialBroker, SQLiteLeaseStorage
    from flare_sql_manager.broker_http import GatewayReceiptClient, create_broker_app

    plugin_live = lambda plugin_id: manager.states.get(plugin_id) == "enabled"
    registry_resolver = HostResourceMetadataResolver(
        registry,
        scope=ResourceMetadataScope(
            plugin_id="sql-manager", resource_type="database",
            metadata_keys=("database_name", "server_id"),
            required_metadata_keys=("database_name", "server_id")),
        active_plugin=plugin_live)

    def resolve_database(account_id, resource_id, service_id):
        expected_service = administration.resource_service_id_for_key(
            account_id, "sql-manager.sql", "sql-manager")
        if (not expected_service or expected_service != service_id
                or administration.resource_service_is_active(
                    account_id, service_id, "sql-manager") is not True):
            return None
        resource = registry_resolver(account_id, resource_id, service_id)
        if resource is None:
            return None
        config_doc = host_port._read_configuration()
        assignment = config_doc["accounts"].get(account_id)
        database_name, server_id = resource.get("database_name"), resource.get("server_id")
        if (not isinstance(assignment, dict)
                or server_id not in assignment.get("server_ids", ())
                or server_id not in config_doc["servers"]
                or not isinstance(database_name, str)
                or not _SQL_IDENTIFIER.fullmatch(database_name)
                or not database_name.startswith(assignment["database_prefix"])
                or len(database_name) > 48):
            return None
        return resource

    sql_provider = _BrokerSQLProvider(
        host_port, MariaDBAdapterProvider(_BrokerConfigResolver(host_port)))
    storage = SQLiteLeaseStorage(storage_provider.for_plugin("sql-manager"))
    receipt = GatewayReceiptClient(
        endpoint=config["gateway_receipt_endpoint"], ca_file=config["gateway_ca"],
        certificate=config["gateway_client_certificate"],
        private_key=config["gateway_client_private_key"], timeout=3.0)
    audit = services.audit
    broker = CredentialBroker(
        receipt_redeemer=receipt, database_resolver=resolve_database,
        sql_provider=sql_provider, storage=storage, audit=audit,
        lease_seconds=config["lease_seconds"],
        phpmyadmin_host=config["phpmyadmin_sql_host"])
    broker_app = create_broker_app(
        broker=broker,
        phpmyadmin_fingerprints=config["phpmyadmin_client_sha256"],
        core_fingerprints=config["core_client_sha256"])
    server = create_mtls_server(
        broker_app, host=config["bind"], port=config["port"],
        certificate=config["server_certificate"],
        private_key=config["server_private_key"], client_ca=config["client_ca"],
        client_certificate_fingerprints=(set(config["phpmyadmin_client_sha256"])
                                         | set(config["core_client_sha256"])))
    return broker_app, server, manager


def broker_client_from_config(config):
    if config is None:
        return None
    return ApplicationGatewayBrokerClient(
        endpoint=config["broker_client_endpoint"],
        ca_file=config["broker_client_ca"],
        certificate=config["broker_client_certificate"],
        private_key=config["broker_client_private_key"], timeout=3.0)


__all__ = ["SignonHostConfigurationError", "load_signon_host_config",
           "build_signon_broker", "broker_client_from_config"]
