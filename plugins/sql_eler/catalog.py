"""Catalog boundary; database IDs are resolved by the host Core, never by UI input."""
from dataclasses import dataclass
from collections.abc import Mapping
import re
from typing import Protocol


@dataclass(frozen=True)
class CatalogDatabase:
    database_id: str
    server_id: str
    schema_name: str


class DatabaseCatalog(Protocol):
    def resolve_database(self, database_id: str) -> CatalogDatabase | None:
        """Return the current catalog entry after server-side association checks."""


_SQL_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")


class CoreCatalogAdapter:
    """Resolve catalog facts only through the host's current-context API."""

    def __init__(self, core_api):
        if not callable(getattr(core_api, "resolve_database_access", None)):
            raise ValueError("Core catalog contract is incomplete")
        self._core = core_api

    def resolve_access(self, database_id):
        entry = self._core.resolve_database_access(database_id)
        if not isinstance(entry, Mapping):
            return None
        database = CatalogDatabase(
            database_id=entry.get("database_id"),
            server_id=entry.get("server_id"),
            schema_name=entry.get("schema_name"),
        )
        validate_catalog_record(database)
        if (database.database_id != database_id
                or not _SQL_IDENTIFIER.fullmatch(database.schema_name)):
            raise ValueError("Core catalog contract returned an invalid record")
        return database, entry

    def resolve_database(self, database_id):
        resolved = self.resolve_access(database_id)
        return resolved[0] if resolved else None


def validate_catalog_record(record):
    if not isinstance(record, CatalogDatabase):
        raise ValueError("Core catalog contract returned an invalid database record")
    if not record.database_id or not record.server_id or not record.schema_name:
        raise ValueError("Core catalog contract returned an incomplete database record")
    return record
