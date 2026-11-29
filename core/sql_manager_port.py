"""Host-owned, account-scoped SQL Manager capability.

The port reads only a private host configuration and revalidates the caller,
account, service association, package entitlement and authorization on each
resolution. SQL endpoints and credentials never come from plugin requests.
"""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import copy
from collections.abc import Mapping

from .contracts import AuthorizationRequest, ClientContext


class SqlManagerPortDenied(PermissionError):
    def __init__(self, code="sql_service_unavailable"):
        self.code = code
        super().__init__(code)


_PREFIX = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,31}\Z")
_SERVER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_USERNAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")


class SqlManagerHostPort:
    """Base host port; PluginManager scopes it to the approved distribution."""

    def __init__(self, instance_root, *, identity, authorization, client_context,
                 account_context_resolver, service_id_resolver,
                 service_is_active=None, service_is_available=None,
                 service_entitlements, audit=None,
                 adapter_provider_factory=None, mariadb_config_factory=None,
                 gateway_target_ready=None):
        self._root = Path(instance_root).resolve(strict=True)
        self._identity = identity
        self._authorization = authorization
        self._client_context = client_context
        self._account_context = account_context_resolver
        self._service_id = service_id_resolver
        availability = service_is_available or service_is_active
        if not callable(availability):
            raise ValueError("sql_manager_service_availability_unavailable")
        self._service_is_available = availability
        self._entitlements = service_entitlements
        self._audit = audit
        self._adapter_provider_factory = adapter_provider_factory
        self._mariadb_config_factory = mariadb_config_factory
        self._gateway_target_ready = gateway_target_ready

    def for_plugin(self, plugin_id, permissions=(), services=()):
        if (plugin_id != "sql-manager" or "sql-manager.sql" not in services
                or not {"sql-manager:view", "sql-manager:manage",
                        "sql-manager:delete", "sql-manager:admin"}.issubset(
                            set(permissions))):
            raise ValueError("sql_manager_port_manifest_not_approved")
        scoped_host = copy.copy(self)
        scoped_host._entitlements = self._entitlements.for_plugin(
            plugin_id, permissions)
        # PluginManager scopes host capabilities before calling the verified
        # distribution loader. Importing the adapter here would load plugin
        # code outside its RECORD-verified importer and make the loader reject
        # the package as pre-imported. Defer it until an authorized request.
        adapter_provider = _LazyAdapterProvider(
            _SqlManagerConfigResolver(scoped_host),
            self._adapter_provider_factory or self._verified_adapter_provider)
        return _ScopedSqlManagerPort(scoped_host, adapter_provider,
                                     frozenset(permissions))

    @staticmethod
    def _verified_adapter_provider(config_resolver):
        # Called only while an allowlisted, RECORD-verified SQL Manager is
        # being composed. It reuses the plugin's portable MariaDB adapter, not
        # its routes or business logic, and does not install/import a package
        # merely because it exists on disk.
        from flare_sql_manager.mariadb import MariaDBAdapterProvider
        return MariaDBAdapterProvider(config_resolver)

    def _config_resolver(self, account_id, server_id=None):
        context = self._authorized_context(account_id)
        service_id = self._service_id(account_id, "sql-manager.sql", "sql-manager")
        if (not service_id
                or not self._service_is_available(account_id, service_id, "sql-manager")):
            raise SqlManagerPortDenied()
        try:
            limits = self._entitlements.limits_for_service(
                "sql-manager.sql", permission="sql-manager:view", context=context)
        except Exception:
            raise SqlManagerPortDenied() from None
        if not self._valid_entitlements(limits):
            raise SqlManagerPortDenied()

        configuration = self._read_configuration()
        accounts = configuration["accounts"]
        assignment = accounts.get(account_id)
        if not isinstance(assignment, dict):
            raise SqlManagerPortDenied()
        ids = assignment.get("server_ids")
        if (not isinstance(ids, list) or not ids or len(ids) != len(set(ids))
                or any(not isinstance(value, str) or not _SERVER_ID.fullmatch(value)
                       for value in ids)):
            raise SqlManagerPortDenied()
        if server_id is None:
            return tuple(ids)
        if server_id not in ids:
            raise SqlManagerPortDenied("sql_server_not_authorized")
        servers = configuration["servers"]
        server = servers.get(server_id)
        if not isinstance(server, dict):
            raise SqlManagerPortDenied()
        return self._mariadb_config(server_id, server, assignment)

    def _authorized_context(self, account_id):
        if not isinstance(account_id, str) or not account_id:
            raise SqlManagerPortDenied()
        identity = self._identity.current_identity()
        if identity is None or identity.authenticated is not True:
            raise SqlManagerPortDenied("authentication_required")
        try:
            current = self._client_context()
        except Exception:
            current = None
        if identity.role == "superadmin":
            context = self._account_context(account_id)
        else:
            context = current
            if not isinstance(context, ClientContext) or context.access_account_id != account_id:
                raise SqlManagerPortDenied("account_context_invalid")
        if (not isinstance(context, ClientContext)
                or context.access_account_id != account_id):
            raise SqlManagerPortDenied("account_context_invalid")
        service_id = self._service_id(account_id, "sql-manager.sql", "sql-manager")
        if not service_id:
            raise SqlManagerPortDenied()
        try:
            decision = self._authorization.authorize(AuthorizationRequest(
                identity=identity, permission="sql-manager:view", client=context,
                resource_id=service_id, resource_type="service"))
        except Exception:
            raise SqlManagerPortDenied() from None
        if getattr(decision, "allowed", False) is not True:
            raise SqlManagerPortDenied("permission_denied")
        return context

    @staticmethod
    def _valid_entitlements(limits):
        if not isinstance(limits, Mapping):
            return False
        if set(limits) - {"databases", "sql_users"}:
            return False
        for entry in limits.values():
            if (not isinstance(entry, Mapping) or entry.get("unit") != "count"
                    or type(entry.get("value")) is not int or entry["value"] < 0):
                return False
        return True

    def _read_configuration(self):
        path = self._root / "sql-manager-servers.json"
        try:
            self._check_private_file(path, secret=False)
            payload = json.loads(path.read_text(encoding="utf-8"))
            if (not isinstance(payload, dict)
                    or set(payload) != {"format", "servers", "accounts"}
                    or payload.get("format") != 1
                    or not isinstance(payload["servers"], dict)
                    or not isinstance(payload["accounts"], dict)):
                raise ValueError("sql_host_configuration_invalid")
            if any(not isinstance(key, str) or not _SERVER_ID.fullmatch(key)
                   for key in payload["servers"]):
                raise ValueError("sql_host_configuration_invalid")
            self._validate_namespaces(payload)
        except Exception:
            raise SqlManagerPortDenied() from None
        return payload

    def _mariadb_config(self, server_id, server, assignment):
        required = {"host", "port", "username", "password_file", "ca_file"}
        if not required.issubset(server) or set(server) - required - {
                "connect_timeout", "read_timeout", "write_timeout", "max_concurrent", "ssh"}:
            raise SqlManagerPortDenied()
        host = server.get("host")
        try:
            address = ipaddress.ip_address(host)
        except (ValueError, TypeError):
            raise SqlManagerPortDenied() from None
        if not address.is_private or address.is_loopback or address.is_multicast:
            raise SqlManagerPortDenied()
        if (type(server.get("port")) is not int or not 1 <= server["port"] <= 65535
                or not isinstance(server.get("username"), str)
                or not _USERNAME.fullmatch(server["username"])
                or server["username"].lower() == "root"):
            raise SqlManagerPortDenied()
        password_path = self._private_path(server["password_file"], secret=True)
        ca_path = self._private_path(server["ca_file"], secret=False)
        try:
            password = password_path.read_text(encoding="utf-8").strip()
            if not password:
                raise ValueError()
            factory = (self._mariadb_config_factory
                       or self._verified_mariadb_config)
            ssh = self._ssh_configuration(server.get("ssh"))
            return factory(
                server_id=server_id, host=host, port=server["port"],
                username=server["username"], password=password,
                ca_file=str(ca_path), database_prefix=assignment["database_prefix"],
                sql_user_prefix=assignment["sql_user_prefix"],
                sql_user_host=assignment["sql_user_host"],
                max_databases=assignment.get("max_databases"),
                max_sql_users=assignment.get("max_sql_users"),
                protected_databases=tuple(assignment.get("protected_databases", ())),
                connect_timeout=server.get("connect_timeout", 5),
                read_timeout=server.get("read_timeout", 10),
                write_timeout=server.get("write_timeout", 10),
                max_concurrent=server.get("max_concurrent", 4), ssh=ssh)
        except Exception:
            raise SqlManagerPortDenied() from None

    @staticmethod
    def _verified_mariadb_config(**values):
        from flare_sql_manager.mariadb import MariaDBConfig
        return MariaDBConfig(**values)

    def _ssh_configuration(self, value):
        if value is None:
            return None
        if (not isinstance(value, dict) or set(value) - {
                "host", "port", "username", "host_key_fingerprint",
                "private_key_file", "passphrase_file", "connect_timeout",
                "channel_timeout", "max_channels"}):
            raise SqlManagerPortDenied()
        try:
            from flare_sql_manager.ssh_transport import SSHForwardConfig
            key_path = self._private_path(value["private_key_file"], secret=True)
            passphrase = None
            if value.get("passphrase_file"):
                passphrase = self._private_path(
                    value["passphrase_file"], secret=True).read_text(encoding="utf-8").strip()
            return SSHForwardConfig(
                host=value["host"], port=value["port"], username=value["username"],
                host_key_fingerprint=value["host_key_fingerprint"],
                private_key=key_path.read_text(encoding="utf-8"), passphrase=passphrase,
                connect_timeout=value.get("connect_timeout", 5),
                channel_timeout=value.get("channel_timeout", 5),
                max_channels=value.get("max_channels", 4))
        except Exception:
            raise SqlManagerPortDenied() from None

    def _private_path(self, configured, *, secret):
        if not isinstance(configured, str) or not configured:
            raise SqlManagerPortDenied()
        path = Path(configured)
        if not path.is_absolute() or path.is_symlink():
            raise SqlManagerPortDenied()
        resolved = path.resolve(strict=True)
        if self._root not in resolved.parents:
            raise SqlManagerPortDenied()
        self._check_private_file(resolved, secret=secret)
        return resolved

    def _check_private_file(self, path, *, secret):
        if path.is_symlink() or not path.is_file():
            raise ValueError("private_file_invalid")
        st = path.stat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("private_file_invalid")
        if os.name != "nt":
            mode = stat.S_IMODE(st.st_mode)
            if secret and mode & 0o077:
                raise ValueError("private_secret_permissions_invalid")
            if not secret and mode & 0o022:
                raise ValueError("private_config_permissions_invalid")
            if st.st_uid != os.geteuid():
                raise ValueError("private_file_owner_invalid")

    @staticmethod
    def _validate_namespaces(payload):
        namespaces = {}
        for account_id, assignment in payload["accounts"].items():
            if (not isinstance(account_id, str) or not account_id
                    or not isinstance(assignment, dict)
                    or set(assignment) - {"server_ids", "database_prefix", "sql_user_prefix",
                                         "sql_user_host", "max_databases", "max_sql_users",
                                         "protected_databases"}
                    or not {"server_ids", "database_prefix", "sql_user_prefix",
                            "sql_user_host"}.issubset(assignment)):
                raise ValueError("account_sql_assignment_invalid")
            if (not isinstance(assignment["server_ids"], list)
                    or not _PREFIX.fullmatch(assignment["database_prefix"])
                    or not _PREFIX.fullmatch(assignment["sql_user_prefix"])
                    or not isinstance(assignment["sql_user_host"], str)
                    or assignment["sql_user_host"] == "%"):
                raise ValueError("account_sql_assignment_invalid")
            for key in ("max_databases", "max_sql_users"):
                value = assignment.get(key)
                if value is not None and (type(value) is not int or value < 0):
                    raise ValueError("account_sql_assignment_invalid")
            if not isinstance(assignment.get("protected_databases", []), list):
                raise ValueError("account_sql_assignment_invalid")
            for server_id in assignment["server_ids"]:
                if not isinstance(server_id, str) or server_id not in payload["servers"]:
                    raise ValueError("account_sql_server_invalid")
                key = (server_id, "database")
                prefix = assignment["database_prefix"].casefold()
                _assert_non_overlapping(namespaces.setdefault(key, []), prefix)
                namespaces[key].append(prefix)
                key = (server_id, "user")
                prefix = assignment["sql_user_prefix"].casefold()
                _assert_non_overlapping(namespaces.setdefault(key, []), prefix)
                namespaces[key].append(prefix)

    def _audit_result(self, account_id, count, result):
        if self._audit is None:
            return
        try:
            self._audit.emit("plugin.sql_manager_provider.resolve", {
                "plugin_id": "sql-manager", "account_id": account_id,
                "server_count": count, "result": result,
            })
        except Exception:
            # Audit failure is fail closed for this sensitive capability.
            raise SqlManagerPortDenied("audit_unavailable") from None


def _assert_non_overlapping(existing, candidate):
    if any(candidate.startswith(item) or item.startswith(candidate) for item in existing):
        raise ValueError("account_sql_namespace_overlap")


class _ScopedSqlManagerPort:
    def __init__(self, host, provider, permissions):
        self._host = host
        self._provider = provider
        self._permissions = permissions

    def server_ids_for_account(self, account_id):
        try:
            result = tuple(self._host._config_resolver(account_id))
            self._host._audit_result(account_id, len(result), "ok")
            return result
        except Exception as exc:
            self._host._audit_result(account_id, 0, getattr(exc, "code", "denied"))
            raise

    def for_server(self, account_id, server_id):
        if not isinstance(server_id, str) or not server_id:
            raise SqlManagerPortDenied("sql_server_not_authorized")
        # Resolve again immediately before returning an adapter; a service or
        # entitlement revocation therefore blocks the next operation.
        allowed = self.server_ids_for_account(account_id)
        if server_id not in allowed:
            raise SqlManagerPortDenied("sql_server_not_authorized")
        self._host._config_resolver(account_id, server_id)
        return self._provider.for_server(account_id, server_id)

    def for_account(self, account_id):
        ids = self.server_ids_for_account(account_id)
        if len(ids) != 1:
            raise SqlManagerPortDenied("sql_server_selection_required")
        return self.for_server(account_id, ids[0])

    def application_gateway_target_ready(self, *, target_id, account_id,
                                         server_id, resource_id,
                                         permission="sql-manager:view"):
        """Expose only readiness for a host-approved Gateway target.

        This is a presentation hint, not an authorization decision. The
        Gateway launch route still derives the live session context and
        revalidates membership, service, permission and Resource Registry
        immediately before issuing a handoff.
        """
        if ("sql-manager:view" not in self._permissions
                or permission not in {"sql-manager:view", "sql-manager:sql-write"}
                or permission not in self._permissions
                or not isinstance(target_id, str) or not target_id
                or not isinstance(resource_id, str) or not resource_id
                or not callable(self._host._gateway_target_ready)):
            return False
        try:
            # Recheck client identity/account, service association,
            # entitlement, selected SQL server and private server config.
            self._host._config_resolver(account_id, server_id)
            return self._host._gateway_target_ready(
                target_id=target_id, account_id=account_id,
                server_id=server_id, resource_id=resource_id,
                permission=permission) is True
        except Exception:
            return False


class _LazyAdapterProvider:
    """Load the plugin-owned adapter only after verified plugin composition."""

    def __init__(self, resolver, factory):
        self._resolver = resolver
        self._factory = factory
        self._provider = None

    def _get(self):
        if self._provider is None:
            self._provider = self._factory(self._resolver)
        return self._provider

    def for_server(self, account_id, server_id):
        return self._get().for_server(account_id, server_id)

    def for_account(self, account_id):
        return self._get().for_account(account_id)


class _SqlManagerConfigResolver:
    """Adapter-factory resolver with both enumeration and point lookup."""

    def __init__(self, host):
        self._host = host

    def server_ids_for_account(self, account_id):
        return self._host._config_resolver(account_id)

    def for_server(self, account_id, server_id):
        return self._host._config_resolver(account_id, server_id)

    def __call__(self, account_id):
        ids = self.server_ids_for_account(account_id)
        if len(ids) != 1:
            raise SqlManagerPortDenied("sql_server_selection_required")
        return self.for_server(account_id, ids[0])


__all__ = ["SqlManagerHostPort", "SqlManagerPortDenied"]
