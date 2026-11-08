"""Explicit backend provider selection; default operation remains disabled."""
from .database_read_service import DatabaseReadService
from .providers.errors import ProviderConfigurationError, ProviderUnavailable
from .providers.mariadb import (
    MariaDBAdapterFactory, MariaDBCredentials, ProtectedCredentialsProvider,
    ProviderLimits,
)
from .sql_read_adapter import SqlReadError


class SqlDatabaseProvider:
    """Select disabled, synthetic or explicitly enabled MariaDB providers."""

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
    """Legacy repository facade; independent plugin assembly uses load_plugin."""
    if not callable(authorizer) or not isinstance(provider, SqlDatabaseProvider):
        raise ValueError("Core authorizer and provider are required")
    if not callable(audit_event):
        raise ValueError("an audit sink is required for the Core service")
    return DatabaseReadService(
        authorizer=authorizer, adapter_factory=provider.open, audit_event=audit_event,
    )


__all__ = [
    "ProviderConfigurationError", "ProviderLimits", "ProviderUnavailable",
    "MariaDBAdapterFactory", "MariaDBCredentials", "ProtectedCredentialsProvider",
    "SqlDatabaseProvider", "build_core_database_read_service",
]
