"""Input and privilege policy independent of Flask and any SQL driver."""

import re

_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,47}$")
_ALLOWED_PRIVILEGES = frozenset({"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "INDEX", "DROP", "REFERENCES", "SHOW VIEW", "TRIGGER"})
_FORBIDDEN_PRIVILEGES = frozenset({"ALL", "ALL PRIVILEGES", "GRANT OPTION", "FILE", "PROCESS", "SUPER", "CREATE USER", "RELOAD", "SHUTDOWN", "REPLICATION SLAVE", "REPLICATION CLIENT"})


def validate_identifier(value, *, kind="database"):
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ValueError(f"invalid_{kind}_identifier")
    return value


def validate_privileges(values):
    if not isinstance(values, (list, tuple, set, frozenset)) or not values:
        raise ValueError("at_least_one_privilege_required")
    normalized = {str(value).strip().upper() for value in values}
    if normalized & _FORBIDDEN_PRIVILEGES or not normalized <= _ALLOWED_PRIVILEGES:
        raise ValueError("privilege_not_allowed")
    return tuple(sorted(normalized))
