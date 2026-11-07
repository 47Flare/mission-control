"""Explicit SQL provider selection and backend-only MariaDB configuration.

There is intentionally no environment-variable lookup here. The default is
disabled and configuration values are passed by server-side application code.
"""
from configparser import ConfigParser, Error as IniError
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import stat

from database_read_service import DatabaseReadService
from mariadb_read_provider import MariaDBReadOnlyAdapter
from sql_read_adapter import SqlReadError


class ProviderUnavailable(SqlReadError):
    pass


class ProviderConfigurationError(SqlReadError):
    pass


@dataclass(frozen=True)
class ProviderLimits:
    connect_timeout: int = 3
    read_timeout: int = 5
    write_timeout: int = 5
    max_rows: int = 200
    max_tables: int = 200
    max_columns: int = 64
    max_page_columns: int = 20
    max_cell_bytes: int = 16 * 1024
    max_result_bytes: int = 1024 * 1024
    max_metadata_bytes: int = 1024 * 1024

    def __post_init__(self):
        for name in ("connect_timeout", "read_timeout", "write_timeout"):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= 30:
                raise ValueError("timeouts must be between 1 and 30 seconds")
        limits = (self.max_rows, self.max_tables, self.max_columns,
                  self.max_page_columns, self.max_cell_bytes,
                  self.max_result_bytes, self.max_metadata_bytes)
        if any(type(value) is not int or value <= 0 for value in limits):
            raise ValueError("result limits must be positive integers")
        ceilings = (200, 200, 64, 20, 16 * 1024, 1024 * 1024, 1024 * 1024)
        if any(value > ceiling for value, ceiling in zip(limits, ceilings)):
            raise ValueError("configured limits exceed the SQL read contract")


@dataclass(frozen=True, repr=False)
class MariaDBCredentials:
    host: str
    port: int
    user: str
    password: str = field(repr=False)
    ca_file: str = field(repr=False)

    def __repr__(self):
        return "MariaDBCredentials(<redacted>)"


def _default_file_permission_check(path, *, secret):
    try:
        if os.name != "posix":
            return False
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            return False
        if secret and stat.S_IMODE(info.st_mode) & 0o077:
            return False
        if not secret and stat.S_IMODE(info.st_mode) & 0o022:
            return False
        return os.access(path, os.R_OK)
    except (OSError, AttributeError):
        return False


class ProtectedCredentialsProvider:
    """Read strict MariaDB [client] files from backend-supplied path maps.

    The SQL name/schema is deliberately absent from the credential file. On
    Windows, callers must inject an ACL verifier; the default fails closed.
    """

    _FIELDS = {"host", "port", "user", "password"}
    _HOST = re.compile(r"[A-Za-z0-9_.:-]{1,253}\Z")

    def __init__(self, credential_files, ca_files, *, permission_check=None):
        if not isinstance(credential_files, dict) or not isinstance(ca_files, dict):
            raise ValueError("backend credential and CA maps are required")
        self._credential_files = dict(credential_files)
        self._ca_files = dict(ca_files)
        self._permission_check = permission_check or _default_file_permission_check

    def _checked_path(self, raw_path, *, secret):
        if not isinstance(raw_path, (str, os.PathLike)):
            raise ProviderConfigurationError("protected file unavailable")
        path = Path(raw_path)
        try:
            if not path.is_absolute() or path.is_symlink():
                raise ProviderConfigurationError("protected file unavailable")
            if self._permission_check(path, secret=secret) is not True:
                raise ProviderConfigurationError("protected file unavailable")
            return path
        except ProviderConfigurationError:
            raise
        except Exception:
            raise ProviderConfigurationError("protected file unavailable") from None

    def __call__(self, server_id):
        credential_path = self._credential_files.get(server_id)
        ca_path = self._ca_files.get(server_id)
        credential_path = self._checked_path(credential_path, secret=True)
        ca_path = self._checked_path(ca_path, secret=False)
        try:
            if credential_path.stat().st_size > 16 * 1024:
                raise ProviderConfigurationError("protected file unavailable")
            parser = ConfigParser(interpolation=None, strict=True)
            parser.read_string(credential_path.read_text(encoding="utf-8"))
            if parser.sections() != ["client"] or parser.defaults():
                raise ProviderConfigurationError("protected file unavailable")
            values = dict(parser.items("client", raw=True))
            if set(values) != self._FIELDS:
                raise ProviderConfigurationError("protected file unavailable")
            host, user, password = values["host"].strip(), values["user"].strip(), values["password"]
            try:
                port = int(values["port"], 10)
            except (ValueError, TypeError):
                raise ProviderConfigurationError("protected file unavailable") from None
            if (not self._HOST.fullmatch(host) or not user or len(user) > 128
                    or not password or len(password) > 4096 or not 1 <= port <= 65535):
                raise ProviderConfigurationError("protected file unavailable")
            return MariaDBCredentials(host, port, user, password, str(ca_path))
        except ProviderConfigurationError:
            raise
        except (OSError, UnicodeError, IniError, ValueError):
            raise ProviderConfigurationError("protected file unavailable") from None


class MariaDBAdapterFactory:
    """Open one TLS-verified read connection for an already authorized context."""

    def __init__(self, credentials_provider, *, connector=None, limits=None):
        if not callable(credentials_provider):
            raise ValueError("backend credentials provider is required")
        self._credentials_provider = credentials_provider
        self._connector = connector
        self._limits = limits or ProviderLimits()

    @staticmethod
    def _pymysql_connect(**kwargs):
        try:
            import pymysql
        except ImportError:
            raise ProviderUnavailable("MariaDB driver unavailable") from None
        return pymysql.connect(cursorclass=pymysql.cursors.SSDictCursor, **kwargs)

    def __call__(self, authorized_context):
        server_id = getattr(authorized_context, "server_id", None)
        schema = getattr(authorized_context, "sql_database", None)
        if (not isinstance(server_id, str) or not server_id
                or not isinstance(schema, str)
                or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", schema)):
            raise ProviderConfigurationError("authorized database descriptor unavailable")
        credentials = self._credentials_provider(server_id)
        if not isinstance(credentials, MariaDBCredentials):
            raise ProviderConfigurationError("protected credentials unavailable")
        connect = self._connector or self._pymysql_connect
        try:
            connection = connect(
                host=credentials.host, port=credentials.port,
                user=credentials.user, password=credentials.password,
                database=schema, charset="utf8mb4", autocommit=True,
                local_infile=False,
                connect_timeout=self._limits.connect_timeout,
                read_timeout=self._limits.read_timeout,
                write_timeout=self._limits.write_timeout,
                ssl_disabled=False, ssl_ca=credentials.ca_file,
                ssl_verify_cert=True, ssl_verify_identity=True,
            )
        except ProviderUnavailable:
            raise
        except Exception:
            raise ProviderUnavailable("MariaDB provider unavailable") from None
        return MariaDBReadOnlyAdapter(
            connection, schema, max_rows=self._limits.max_rows,
            max_tables=self._limits.max_tables, max_columns=self._limits.max_columns,
            max_page_columns=self._limits.max_page_columns,
            max_cell_bytes=self._limits.max_cell_bytes,
            max_result_bytes=self._limits.max_result_bytes,
            max_metadata_bytes=self._limits.max_metadata_bytes,
        )


class SqlDatabaseProvider:
    """Explicit backend selector; default mode never attempts a real connection."""

    def __init__(self, *, mode="disabled", mariadb_enabled=False,
                 synthetic_factory=None, mariadb_factory=None):
        if mode not in ("disabled", "synthetic", "mariadb"):
            raise ValueError("unknown SQL provider mode")
        if type(mariadb_enabled) is not bool:
            raise ValueError("MariaDB activation must be an explicit boolean")
        self.mode = mode
        self._mariadb_enabled = mariadb_enabled
        self._synthetic_factory = synthetic_factory
        self._mariadb_factory = mariadb_factory

    def open(self, authorized_context):
        if self.mode == "disabled":
            raise ProviderUnavailable("SQL provider disabled")
        if self.mode == "synthetic":
            if not callable(self._synthetic_factory):
                raise ProviderUnavailable("synthetic provider unavailable")
            return self._synthetic_factory(authorized_context)
        if self.mode == "mariadb":
            if self._mariadb_enabled is not True or not callable(self._mariadb_factory):
                raise ProviderUnavailable("MariaDB provider disabled")
            return self._mariadb_factory(authorized_context)
        raise ProviderUnavailable("SQL provider unavailable")


def build_core_database_read_service(authorizer, provider, audit_event):
    """Assemble the backend service only when all server-side dependencies exist."""
    if not callable(authorizer) or not isinstance(provider, SqlDatabaseProvider):
        raise ValueError("Core authorizer and provider are required")
    if not callable(audit_event):
        raise ValueError("an audit sink is required for the Core service")
    return DatabaseReadService(
        authorizer=authorizer, adapter_factory=provider.open, audit_event=audit_event,
    )
