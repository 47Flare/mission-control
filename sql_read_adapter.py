"""Synthetic, in-memory SQL-shaped reader for isolated laboratory tests.

This module deliberately accepts structured identifiers rather than SQL text.
It has no Flask, database-driver, filesystem, or network dependencies.
"""
from dataclasses import dataclass
from collections.abc import Mapping
import math
import re
from types import MappingProxyType


_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
DEFAULT_MAX_ROWS = 200
DEFAULT_MAX_TABLES = 200
DEFAULT_MAX_COLUMNS = 64
DEFAULT_MAX_CELL_BYTES = 16 * 1024
DEFAULT_MAX_RESULT_BYTES = 1024 * 1024


class SqlReadError(Exception):
    """Base class for safe, expected laboratory read errors."""


class InvalidIdentifier(SqlReadError):
    pass


class ResourceNotFound(SqlReadError):
    pass


class ResultLimitExceeded(SqlReadError):
    pass


class UnsupportedOperation(SqlReadError):
    pass


class UnsupportedCellValue(SqlReadError, TypeError):
    """Fixture cell types outside the JSON-safe value contract."""


@dataclass(frozen=True)
class Column:
    name: str
    type: str
    nullable: bool = True
    primary_key: bool = False


def _validate_identifier(value):
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise InvalidIdentifier("invalid identifier")
    return value


def _size(value):
    if value is None:
        return 4
    if isinstance(value, bool):
        return 1
    if isinstance(value, bytes):
        return len(value)
    if isinstance(value, str):
        return len(value.encode("utf-8"))
    return len(str(value).encode("utf-8"))


def _freeze(value):
    """Copy supported SQL cell values into immutable internal structures."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        raise UnsupportedCellValue("binary cell values are unsupported")
    if value is None or type(value) in (bool, int, str):
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise UnsupportedCellValue("non-finite numeric cells are unsupported")
        return value
    if isinstance(value, Mapping):
        frozen = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise UnsupportedCellValue("mapping cell keys must be strings")
            frozen[key] = _freeze(item)
        return MappingProxyType(frozen)
    if type(value) in (list, tuple):
        return tuple(_freeze(item) for item in value)
    raise UnsupportedCellValue("unsupported cell value type")


def _thaw(value):
    """Return an independent, caller-owned representation of a cell."""
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


class FakeReadOnlySqlAdapter:
    """A fixture-backed provider. It cannot execute SQL or write data."""

    def __init__(self, fixtures, *, max_rows=DEFAULT_MAX_ROWS,
                 max_tables=DEFAULT_MAX_TABLES, max_columns=DEFAULT_MAX_COLUMNS,
                 max_cell_bytes=DEFAULT_MAX_CELL_BYTES,
                 max_result_bytes=DEFAULT_MAX_RESULT_BYTES):
        self._closed = False
        limits = (max_rows, max_tables, max_columns, max_cell_bytes, max_result_bytes)
        if any(type(x) is not int or x <= 0 for x in limits):
            raise ValueError("limits must be positive integers")
        self._limits = limits
        tables = {}
        for raw_name, raw in fixtures.items():
            name = _validate_identifier(raw_name)
            columns = tuple(c if isinstance(c, Column) else Column(**c) for c in raw["columns"])
            if not columns or len(columns) > max_columns:
                raise ResultLimitExceeded("column limit exceeded")
            for col in columns:
                _validate_identifier(col.name)
            if len({c.name for c in columns}) != len(columns):
                raise InvalidIdentifier("duplicate column")
            rows = tuple(MappingProxyType({key: _freeze(value) for key, value in dict(row).items()})
                         for row in raw["rows"])
            allowed = {c.name for c in columns}
            if any(set(row) - allowed for row in rows):
                raise InvalidIdentifier("row contains unknown column")
            tables[name] = (columns, rows)
        if len(tables) > max_tables:
            raise ResultLimitExceeded("table limit exceeded")
        self._tables = MappingProxyType(tables)

    def _ensure_open(self):
        if self._closed:
            raise SqlReadError("adapter is closed")

    def list_tables(self):
        self._ensure_open()
        return tuple(sorted(self._tables))

    def describe_table(self, table):
        self._ensure_open()
        table = _validate_identifier(table)
        try:
            return self._tables[table][0]
        except KeyError as exc:
            raise ResourceNotFound("table not found") from exc

    def read_page(self, table, *, columns=None, offset=0, limit=50):
        self._ensure_open()
        table = _validate_identifier(table)
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= self._limits[0]:
            raise ResultLimitExceeded("invalid page bounds")
        try:
            schema, rows = self._tables[table]
        except KeyError as exc:
            raise ResourceNotFound("table not found") from exc
        selected = tuple(c.name for c in schema) if columns is None else tuple(_validate_identifier(x) for x in columns)
        known = {c.name for c in schema}
        if not selected or len(selected) > self._limits[2] or len(set(selected)) != len(selected) or any(x not in known for x in selected):
            raise InvalidIdentifier("invalid column selection")
        result = []
        size = 0
        for source in rows[offset:offset + limit]:
            row = {}
            for col in selected:
                value = source.get(col)
                cell_size = _size(value)
                if cell_size > self._limits[3]:
                    raise ResultLimitExceeded("cell limit exceeded")
                size += cell_size
                if size > self._limits[4]:
                    raise ResultLimitExceeded("result limit exceeded")
                row[col] = _thaw(value)
            result.append(MappingProxyType(row))
        return tuple(result)

    def execute(self, sql, *args, **kwargs):
        self._ensure_open()
        raise UnsupportedOperation("SQL text and write operations are unsupported")

    def insert(self, *args, **kwargs):
        self._ensure_open()
        raise UnsupportedOperation("write operations are unsupported")

    update = insert
    delete = insert

    def close(self):
        self._closed = True
