"""Provider errors shared without importing a concrete driver."""
from ..sql_read_adapter import SqlReadError


class ProviderUnavailable(SqlReadError):
    pass


class ProviderConfigurationError(SqlReadError):
    pass
