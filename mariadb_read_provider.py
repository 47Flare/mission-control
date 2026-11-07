"""Bounded MariaDB read adapter; the connection is always backend-injected.

Importing this module does not import PyMySQL or open a socket. All SQL is
generated from fixed templates; identifiers are strictly validated and values
are passed as DB-API parameters.
"""
from contextlib import contextmanager
from datetime import date, datetime, time
from decimal import Decimal
import json
import math
import re
from collections.abc import Mapping

from sql_read_adapter import (
    Column, InvalidIdentifier, ResourceNotFound, ResultLimitExceeded,
    SqlReadError, UnsupportedCellValue, UnsupportedOperation,
)


_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
DEFAULT_MAX_TABLES = 200
DEFAULT_MAX_ROWS = 200
DEFAULT_MAX_COLUMNS = 64
DEFAULT_MAX_PAGE_COLUMNS = 20
DEFAULT_MAX_CELL_BYTES = 16 * 1024
DEFAULT_MAX_RESULT_BYTES = 1024 * 1024
DEFAULT_MAX_METADATA_BYTES = 1024 * 1024
DEFAULT_MAX_OFFSET = 1_000_000


class UnsafePagination(SqlReadError):
    """A stable key order is unavailable for this table."""


def _identifier(value):
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise InvalidIdentifier("invalid identifier")
    return value


def _quote(value):
    return "`" + _identifier(value) + "`"


def _json_value(value):
    if value is None or type(value) in (bool, int, str):
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise UnsupportedCellValue("unsupported cell value")
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        raise UnsupportedCellValue("binary values are unsupported")
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise UnsupportedCellValue("unsupported cell value")
        return {key: _json_value(item) for key, item in value.items()}
    if type(value) in (tuple, list):
        return [_json_value(item) for item in value]
    raise UnsupportedCellValue("unsupported cell value")


class MariaDBReadOnlyAdapter:
    """One authorized connection, bounded to a catalog-resolved schema."""

    def __init__(self, connection, schema, *, max_tables=DEFAULT_MAX_TABLES,
                 max_rows=DEFAULT_MAX_ROWS, max_columns=DEFAULT_MAX_COLUMNS,
                 max_page_columns=DEFAULT_MAX_PAGE_COLUMNS,
                 max_cell_bytes=DEFAULT_MAX_CELL_BYTES,
                 max_result_bytes=DEFAULT_MAX_RESULT_BYTES,
                 max_metadata_bytes=DEFAULT_MAX_METADATA_BYTES,
                 max_offset=DEFAULT_MAX_OFFSET):
        if connection is None:
            raise ValueError("connection is required")
        self._connection = connection
        self._schema = _identifier(schema)
        self._closed = False
        self._limits = {
            "tables": max_tables, "rows": max_rows, "columns": max_columns,
            "page_columns": max_page_columns, "cell_bytes": max_cell_bytes,
            "result_bytes": max_result_bytes, "metadata_bytes": max_metadata_bytes,
            "offset": max_offset,
        }
        if any(type(value) is not int or value <= 0 for value in self._limits.values()):
            raise ValueError("limits must be positive integers")
        ceilings = {
            "tables": DEFAULT_MAX_TABLES, "rows": DEFAULT_MAX_ROWS,
            "columns": DEFAULT_MAX_COLUMNS, "page_columns": DEFAULT_MAX_PAGE_COLUMNS,
            "cell_bytes": DEFAULT_MAX_CELL_BYTES, "result_bytes": DEFAULT_MAX_RESULT_BYTES,
            "metadata_bytes": DEFAULT_MAX_METADATA_BYTES, "offset": DEFAULT_MAX_OFFSET,
        }
        if any(self._limits[key] > ceiling for key, ceiling in ceilings.items()):
            raise ValueError("limits exceed the SQL read contract")

    def _ensure_open(self):
        if self._closed:
            raise SqlReadError("provider unavailable")

    @contextmanager
    def _cursor(self, statement, parameters):
        self._ensure_open()
        cursor = None
        try:
            cursor = self._connection.cursor()
            cursor.execute(statement, parameters)
            yield cursor
        except SqlReadError:
            raise
        except Exception:
            raise SqlReadError("read provider failed") from None
        finally:
            if cursor is not None:
                try:
                    cursor.close()
                except Exception:
                    # The connection is closed by the request-scoped owner.
                    pass

    @staticmethod
    def _mapping(cursor, row):
        if isinstance(row, Mapping):
            return dict(row)
        description = getattr(cursor, "description", None) or ()
        return {column[0]: value for column, value in zip(description, row)}

    def _metadata_size(self, value):
        size = len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        if size > self._limits["metadata_bytes"]:
            raise ResultLimitExceeded("metadata limit exceeded")

    def list_tables(self):
        statement = (
            "SELECT TABLE_NAME FROM information_schema.TABLES "
            "WHERE TABLE_SCHEMA=%s AND TABLE_TYPE IN (%s,%s) "
            "ORDER BY TABLE_NAME LIMIT %s"
        )
        try:
            with self._cursor(statement, (self._schema, "BASE TABLE", "VIEW",
                                          self._limits["tables"] + 1)) as cursor:
                result = []
                for row in cursor:
                    name = self._mapping(cursor, row).get("TABLE_NAME")
                    name = _identifier(name)
                    result.append(name)
                    if len(result) > self._limits["tables"]:
                        raise ResultLimitExceeded("table limit exceeded")
                self._metadata_size(result)
                return tuple(result)
        except SqlReadError:
            raise
        except Exception:
            raise SqlReadError("read provider failed") from None

    def describe_table(self, table):
        table = _identifier(table)
        statement = (
            "SELECT COLUMN_NAME,COLUMN_TYPE,IS_NULLABLE "
            "FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s "
            "ORDER BY ORDINAL_POSITION LIMIT %s"
        )
        try:
            with self._cursor(statement, (self._schema, table,
                                          self._limits["columns"] + 1)) as cursor:
                raw_columns = [self._mapping(cursor, row) for row in cursor]
            if not raw_columns:
                raise ResourceNotFound("table not found")
            if len(raw_columns) > self._limits["columns"]:
                raise ResultLimitExceeded("column limit exceeded")
            primary = self._primary_key(table)
            result = tuple(Column(
                name=_identifier(row.get("COLUMN_NAME")),
                type=str(row.get("COLUMN_TYPE") or "UNKNOWN"),
                nullable=row.get("IS_NULLABLE") == "YES",
                primary_key=row.get("COLUMN_NAME") in primary,
            ) for row in raw_columns)
            self._metadata_size([
                {"name": col.name, "type": col.type, "nullable": col.nullable,
                 "primary_key": col.primary_key} for col in result
            ])
            return result
        except SqlReadError:
            raise
        except Exception:
            raise SqlReadError("read provider failed") from None

    def _primary_key(self, table):
        statement = (
            "SELECT COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE "
            "WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s AND CONSTRAINT_NAME=%s "
            "ORDER BY ORDINAL_POSITION LIMIT %s"
        )
        with self._cursor(statement, (self._schema, table, "PRIMARY",
                                      self._limits["columns"] + 1)) as cursor:
            names = [_identifier(self._mapping(cursor, row).get("COLUMN_NAME"))
                     for row in cursor]
        if len(names) > self._limits["columns"]:
            raise ResultLimitExceeded("column limit exceeded")
        return tuple(names)

    def read_page(self, table, *, columns=None, offset=0, limit=50):
        table = _identifier(table)
        if (type(offset) is not int or not 0 <= offset <= self._limits["offset"]
                or type(limit) is not int or not 1 <= limit <= self._limits["rows"]):
            raise ResultLimitExceeded("invalid page bounds")
        definitions = self.describe_table(table)
        known = {item.name for item in definitions}
        if columns is None:
            selected = tuple(item.name for item in definitions)
        else:
            if not isinstance(columns, (tuple, list)) or len(columns) > self._limits["page_columns"]:
                raise InvalidIdentifier("invalid column selection")
            selected = tuple(_identifier(item) for item in columns)
        if (not selected or len(selected) > self._limits["page_columns"]
                or len(set(selected)) != len(selected) or any(item not in known for item in selected)):
            raise InvalidIdentifier("invalid column selection")
        primary = tuple(item.name for item in definitions if item.primary_key)
        if not primary:
            raise UnsafePagination("stable pagination is unavailable")
        sql = (
            "SELECT " + ",".join(_quote(item) for item in selected)
            + " FROM " + _quote(self._schema) + "." + _quote(table)
            + " ORDER BY " + ",".join(_quote(item) for item in primary)
            + " LIMIT %s OFFSET %s"
        )
        result, response_size = [], 2
        try:
            with self._cursor(sql, (limit, offset)) as cursor:
                for raw in cursor:
                    mapped = self._mapping(cursor, raw)
                    row = {name: _json_value(mapped.get(name)) for name in selected}
                    cell_sizes = [len(json.dumps(value, ensure_ascii=False,
                                                  separators=(",", ":")).encode("utf-8"))
                                  for value in row.values()]
                    if any(size > self._limits["cell_bytes"] for size in cell_sizes):
                        raise ResultLimitExceeded("cell limit exceeded")
                    row_size = len(json.dumps(row, ensure_ascii=False,
                                              separators=(",", ":")).encode("utf-8"))
                    response_size += row_size + 1
                    if response_size > self._limits["result_bytes"]:
                        raise ResultLimitExceeded("result limit exceeded")
                    result.append(row)
                    if len(result) > limit:
                        raise ResultLimitExceeded("row limit exceeded")
            return tuple(result)
        except SqlReadError:
            raise
        except Exception:
            raise SqlReadError("read provider failed") from None

    def execute(self, *_args, **_kwargs):
        raise UnsupportedOperation("SQL text and write operations are unsupported")

    insert = execute
    update = execute
    delete = execute

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self._connection.close()
        except Exception:
            raise SqlReadError("provider close failed") from None
