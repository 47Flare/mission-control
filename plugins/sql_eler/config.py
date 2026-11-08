"""Backend-only plugin configuration, disabled unless explicitly selected."""
from dataclasses import dataclass


@dataclass(frozen=True)
class PluginConfig:
    enabled: bool = False
    provider: str = "disabled"
    mariadb_enabled: bool = False

    def __post_init__(self):
        if type(self.enabled) is not bool or type(self.mariadb_enabled) is not bool:
            raise ValueError("plugin switches must be booleans")
        if self.provider not in {"disabled", "synthetic", "mariadb"}:
            raise ValueError("unknown SQL provider mode")


def build_provider(config, *, synthetic_factory=None, credential_files=None,
                   ca_files=None, permission_check=None, connector=None,
                   limits=None):
    """Build a provider without consulting environment variables or opening sockets."""
    from .database_provider import (
        MariaDBAdapterFactory, ProviderConfigurationError,
        ProtectedCredentialsProvider, SqlDatabaseProvider,
    )

    if not isinstance(config, PluginConfig) or not config.enabled or config.provider == "disabled":
        return SqlDatabaseProvider()
    if config.provider == "synthetic":
        return SqlDatabaseProvider(mode="synthetic", synthetic_factory=synthetic_factory)
    if config.mariadb_enabled is not True:
        return SqlDatabaseProvider(mode="mariadb", mariadb_enabled=False)
    if not isinstance(credential_files, dict) or not isinstance(ca_files, dict):
        raise ProviderConfigurationError("backend protected files are required")
    credential_source = ProtectedCredentialsProvider(
        credential_files, ca_files, permission_check=permission_check,
    )
    adapter_factory = MariaDBAdapterFactory(
        credential_source, connector=connector, limits=limits,
    )
    return SqlDatabaseProvider(
        mode="mariadb", mariadb_enabled=True, mariadb_factory=adapter_factory,
    )
