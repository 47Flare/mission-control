"""Customer Storage Accounting v1 integration for SQL-owned resources.

MariaDB ``information_schema.TABLES`` reports table and index allocation in
bytes, but InnoDB may estimate those values. Keep the Core ledger state as
``estimated`` so the account-wide measured total never claims more precision
than the provider API supplies.
"""

from collections.abc import Mapping
from datetime import datetime, timezone


SERVICE_KEY = "sql-manager.sql"
_MAX_SQLITE_INTEGER = 2**63 - 1


def _valid_bytes(value):
    return (value is None or
            (type(value) is int and 0 <= value <= _MAX_SQLITE_INTEGER))


def assigned_storage_bytes(limits):
    """Return a valid package storage limit in bytes, or None when unknown."""
    if not isinstance(limits, Mapping):
        return None
    entry = limits.get("storage")
    if not isinstance(entry, Mapping) or entry.get("unit") != "bytes":
        return None
    value = entry.get("value")
    return value if type(value) is int and 0 <= value <= _MAX_SQLITE_INTEGER else None


def current_measurement_time():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def record_database_measurement(port, *, resource_id, usage_bytes,
                                assigned_bytes=None, measured_at=None):
    """Write one Registry-owned database reading through the Core provider port.

    The method accepts the canonical Registry ID only. It deliberately has no
    account, server, path, or credentials arguments; Core derives ownership.
    """
    record = getattr(port, "record", None)
    if not callable(record):
        return False
    if (not isinstance(resource_id, str) or not resource_id
            or type(usage_bytes) is not int or not _valid_bytes(usage_bytes)
            or not _valid_bytes(assigned_bytes)):
        return False
    record(resource_id=resource_id, usage_bytes=usage_bytes,
           assigned_bytes=assigned_bytes, state="estimated",
           measured_at=measured_at or current_measurement_time())
    return True


def record_unavailable(port, *, resource_id, assigned_bytes=None,
                       measured_at=None):
    """Record an attempted read as unknown without fabricating a zero."""
    record = getattr(port, "record", None)
    if (not callable(record) or not isinstance(resource_id, str)
            or not resource_id or not _valid_bytes(assigned_bytes)):
        return False
    record(resource_id=resource_id, usage_bytes=None,
           assigned_bytes=assigned_bytes, state="unavailable",
           measured_at=measured_at or current_measurement_time())
    return True
