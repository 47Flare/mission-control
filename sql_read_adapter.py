"""Pure-Python read-only adapter contract and in-memory fake.

This module deliberately has no Flask, SQLite, driver, network, or credential
dependencies. It is a contract/testing primitive, not a database connection.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Literal, Protocol, Sequence


class SqlReadError(Exception):
    """Base class for stable adapter errors; messages must not contain secrets."""


class AccessDenied(SqlReadError): pass
class DatabaseNotFound(SqlReadError): pass
class ObjectNotFound(SqlReadError): pass
class InvalidIdentifier(SqlReadError): pass
class InvalidPageRequest(SqlReadError): pass
class ReadOnlyViolation(SqlReadError): pass
class AdapterUnavailable(SqlReadError): pass
class QueryTimeout(SqlReadError): pass
class ResourceLimitExceeded(SqlReadError): pass
class MetadataUnavailable(SqlReadError): pass
class SchemaChanged(SqlReadError): pass
class InternalAdapterError(SqlReadError): pass


@dataclass(frozen=True)
class AuthorizedDatabase:
    actor_id: str
    user_id: str
    owner_client_id: str
    access_client_id: str
    hosting_id: str
    database_id: str
    server_id: str
    database_name: str
    authorization_revision: str


@dataclass(frozen=True)
class SqlEndpoint:
    server_id: str
    driver: Literal['mariadb', 'mysql']
    hostname: str
    port: int
    tls_required: bool
    credential_ref: str


@dataclass(frozen=True)
class TableInfo:
    name: str
    kind: Literal['table', 'view']
    approximate_rows: int | None
    data_bytes: int | None
    index_bytes: int | None
    engine: str | None


@dataclass(frozen=True)
class ColumnInfo:
    name: str
    ordinal: int
    data_type: str
    column_type: str
    nullable: bool
    default: str | int | float | bool | None
    is_generated: bool


@dataclass(frozen=True)
class IndexColumn:
    name: str
    ordinal: int
    column_name: str
    unique: bool
    primary: bool
    direction: Literal['ASC', 'DESC'] | None


@dataclass(frozen=True)
class ForeignKey:
    name: str
    columns: tuple[str, ...]
    referenced_schema: str
    referenced_table: str
    referenced_columns: tuple[str, ...]
    on_update: str
    on_delete: str


@dataclass(frozen=True)
class TableDescription:
    columns: tuple[ColumnInfo, ...]
    indexes: tuple[IndexColumn, ...]
    foreign_keys: tuple[ForeignKey, ...]


@dataclass(frozen=True)
class Page:
    columns: tuple[str, ...]
    rows: tuple[tuple[object, ...], ...]
    next_cursor: str | None
    approximate_total: int | None
    truncated: bool


class ReadOnlySqlAdapter(Protocol):
    def list_tables(self, access: AuthorizedDatabase) -> Sequence[TableInfo]: ...
    def describe_table(self, access: AuthorizedDatabase, table: str) -> TableDescription: ...
    def read_page(self, access: AuthorizedDatabase, table: str, columns: Sequence[str],
                  cursor: str | None, page_size: int) -> Page: ...
    def close(self) -> None: ...


class DatabaseAuthorizer(Protocol):
    def resolve(self, principal: object, database_id: str) -> AuthorizedDatabase: ...
    def revalidate(self, access: AuthorizedDatabase) -> AuthorizedDatabase: ...


class ReadOnlyAdapterFactory(Protocol):
    def open(self, endpoint: SqlEndpoint, credential: object) -> ReadOnlySqlAdapter: ...


@dataclass(frozen=True)
class FakeColumn:
    info: ColumnInfo
    values: tuple[object, ...]


@dataclass(frozen=True)
class FakeIndex:
    name: str
    columns: tuple[str, ...]
    unique: bool = False
    primary: bool = False
    direction: Literal['ASC', 'DESC'] | None = 'ASC'


@dataclass(frozen=True)
class FakeForeignKey:
    name: str
    columns: tuple[str, ...]
    referenced_schema: str
    referenced_table: str
    referenced_columns: tuple[str, ...]
    on_update: str = 'RESTRICT'
    on_delete: str = 'RESTRICT'


@dataclass(frozen=True)
class FakeTable:
    name: str
    kind: Literal['table', 'view']
    columns: tuple[FakeColumn, ...]
    indexes: tuple[FakeIndex, ...] = ()
    foreign_keys: tuple[FakeForeignKey, ...] = ()
    data_bytes: int | None = None
    index_bytes: int | None = None
    engine: str | None = 'InnoDB'


class FakeReadOnlySqlAdapter:
    """Deterministic in-memory fake with the MVP's response limits.

    FakeTable.values are parallel column vectors. Metadata/counts are synthetic.
    No mutation methods or SQL-string execution surface are provided.
    """
    DEFAULT_PAGE_SIZE = 50
    MAX_TABLES = 200
    MAX_METADATA_BYTES = 1_048_576
    MAX_PAGE_SIZE = 200
    MAX_COLUMNS = 20
    MAX_PAGE_BYTES = 1_048_576
    MAX_CELL_BYTES = 16_384

    def __init__(self, access: AuthorizedDatabase, tables: Sequence[FakeTable], *,
                 fail_with: SqlReadError | None = None):
        self._access = access
        self._tables = {table.name: table for table in tables}
        self._schema_revision = 1
        self._closed = False
        self._failure = fail_with
        self._validate_schema()

    def replace_schema(self, tables: Sequence[FakeTable]) -> None:
        """Test hook: simulate a remote schema change, invalidating cursors."""
        self._ensure_open()
        self._tables = {table.name: table for table in tables}
        self._schema_revision += 1
        self._validate_schema()

    def set_unavailable(self, error: SqlReadError | None = None) -> None:
        self._failure = error or AdapterUnavailable('Fake provider unavailable')

    def _ensure_open(self) -> None:
        if self._closed:
            raise AdapterUnavailable('Adapter is closed')
        if self._failure:
            raise self._failure

    def _validate_access(self, access: AuthorizedDatabase) -> None:
        if access != self._access:
            raise AccessDenied('Access context does not match this fake database')

    def _validate_schema(self) -> None:
        if len(self._tables) > self.MAX_TABLES:
            raise ResourceLimitExceeded('Table limit exceeded')
        for table in self._tables.values():
            names = [column.info.name for column in table.columns]
            if len(names) != len(set(names)) or len(names) > self.MAX_COLUMNS:
                raise ResourceLimitExceeded('Column limit exceeded or duplicate column')
            lengths = {len(column.values) for column in table.columns}
            if len(lengths) > 1:
                raise MetadataUnavailable('Fake column vectors have inconsistent lengths')
            if table.kind not in ('table', 'view'):
                raise MetadataUnavailable('Unsupported fake table kind')

    @staticmethod
    def _serialized_size(value: object) -> int:
        try:
            return len(json.dumps(value, ensure_ascii=False, default=str, separators=(',', ':')).encode('utf-8'))
        except (TypeError, ValueError):
            return FakeReadOnlySqlAdapter.MAX_PAGE_BYTES + 1

    @classmethod
    def _bounded_cell(cls, value: object) -> tuple[object, bool]:
        # Exclude binary values by default; never emit their contents.
        if isinstance(value, (bytes, bytearray, memoryview)):
            return '[BLOB omitted]', True
        if isinstance(value, str):
            raw = value.encode('utf-8')
            if len(raw) > cls.MAX_CELL_BYTES:
                return raw[:cls.MAX_CELL_BYTES].decode('utf-8', errors='ignore'), True
        elif cls._serialized_size(value) > cls.MAX_CELL_BYTES:
            return str(value)[:cls.MAX_CELL_BYTES], True
        return value, False

    @staticmethod
    def _cursor_encode(index: int, revision: int) -> str:
        raw = json.dumps([revision, index], separators=(',', ':')).encode('ascii')
        return base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')

    def _cursor_decode(self, cursor: str | None) -> int:
        if cursor is None:
            return 0
        try:
            padded = cursor + '=' * (-len(cursor) % 4)
            revision, index = json.loads(base64.urlsafe_b64decode(padded.encode('ascii')))
            if revision != self._schema_revision:
                raise SchemaChanged('Schema changed; restart pagination')
            if type(index) is not int or index < 0:
                raise ValueError
            return index
        except SchemaChanged:
            raise
        except Exception as exc:
            raise InvalidPageRequest('Invalid page cursor') from exc

    def list_tables(self, access: AuthorizedDatabase) -> Sequence[TableInfo]:
        self._ensure_open(); self._validate_access(access)
        output = tuple(TableInfo(t.name, t.kind, len(t.columns[0].values) if t.columns else 0,
                                 t.data_bytes, t.index_bytes, t.engine)
                       for t in sorted(self._tables.values(), key=lambda item: item.name.casefold()))
        if self._serialized_size(output) > self.MAX_METADATA_BYTES:
            raise ResourceLimitExceeded('Metadata response limit exceeded')
        return output

    def describe_table(self, access: AuthorizedDatabase, table: str) -> TableDescription:
        self._ensure_open(); self._validate_access(access)
        if table not in self._tables:
            raise ObjectNotFound('Table not found')
        item = self._tables[table]
        columns = tuple(column.info for column in sorted(item.columns, key=lambda c: c.info.ordinal))
        indexes = tuple(IndexColumn(index.name, number, column, index.unique, index.primary, index.direction)
                        for index in item.indexes for number, column in enumerate(index.columns, 1))
        foreign_keys = tuple(ForeignKey(fk.name, fk.columns, fk.referenced_schema, fk.referenced_table,
                                        fk.referenced_columns, fk.on_update, fk.on_delete)
                             for fk in item.foreign_keys)
        result = TableDescription(columns, indexes, foreign_keys)
        if self._serialized_size(result) > self.MAX_METADATA_BYTES:
            raise ResourceLimitExceeded('Metadata response limit exceeded')
        return result

    def read_page(self, access: AuthorizedDatabase, table: str, columns: Sequence[str],
                  cursor: str | None = None, page_size: int = DEFAULT_PAGE_SIZE) -> Page:
        self._ensure_open(); self._validate_access(access)
        if table not in self._tables:
            raise ObjectNotFound('Table not found')
        if type(page_size) is not int or not 1 <= page_size <= self.MAX_PAGE_SIZE:
            raise InvalidPageRequest('Page size must be between 1 and 200')
        item = self._tables[table]
        available = {column.info.name: column for column in item.columns}
        if not columns or len(columns) > self.MAX_COLUMNS or len(set(columns)) != len(columns):
            raise InvalidPageRequest('Select between 1 and 20 distinct columns')
        if any(name not in available for name in columns):
            raise ObjectNotFound('Column not found')
        start = self._cursor_decode(cursor)
        total = len(item.columns[0].values) if item.columns else 0
        if start > total:
            raise InvalidPageRequest('Cursor is beyond the result set')
        stop = min(start + page_size, total)
        rows = []
        truncated = False
        for row_index in range(start, stop):
            row = []
            for name in columns:
                value, was_truncated = self._bounded_cell(available[name].values[row_index])
                truncated |= was_truncated
                row.append(value)
            rows.append(tuple(row))
        while rows and self._serialized_size((tuple(columns), tuple(rows))) > self.MAX_PAGE_BYTES:
            rows.pop()
            stop -= 1
            truncated = True
        if not rows and start < total:
            raise ResourceLimitExceeded('One row exceeds the page response limit')
        next_cursor = self._cursor_encode(stop, self._schema_revision) if stop < total else None
        return Page(tuple(columns), tuple(rows), next_cursor, total, truncated)

    def close(self) -> None:
        self._closed = True
