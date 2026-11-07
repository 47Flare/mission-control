from decimal import Decimal
import unittest

from mariadb_read_provider import MariaDBReadOnlyAdapter, UnsafePagination
from sql_read_adapter import (
    InvalidIdentifier, ResultLimitExceeded, SqlReadError, UnsupportedCellValue,
    UnsupportedOperation,
)


class FakeCursor:
    def __init__(self, connection):
        self.connection = connection
        self.rows = []
        self.closed = False
        self.description = None

    def execute(self, statement, parameters):
        self.connection.statements.append((statement, parameters))
        if self.connection.fail:
            raise RuntimeError("private fake-driver diagnostic")
        if "information_schema.TABLES" in statement:
            self.rows = [{"TABLE_NAME": name} for name in self.connection.tables]
        elif "information_schema.COLUMNS" in statement:
            self.rows = list(self.connection.columns)
        elif "information_schema.KEY_COLUMN_USAGE" in statement:
            self.rows = [{"COLUMN_NAME": name} for name in self.connection.primary]
        elif statement.startswith("SELECT ") and " FROM `" in statement:
            projection = statement.split(" FROM ", 1)[0][7:]
            columns = [part.strip().strip("`") for part in projection.split(",")]
            limit, offset = parameters
            self.rows = [{name: row.get(name) for name in columns}
                         for row in self.connection.data[offset:offset + limit]]
        else:
            raise AssertionError("unexpected SQL statement")

    def __iter__(self):
        return iter(self.rows)

    def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self, *, primary=("id",), data=None, columns=None, tables=("records",)):
        self.primary = tuple(primary)
        self.data = list(data if data is not None else [
            {"id": 1, "label": "one"}, {"id": 2, "label": "two"},
        ])
        self.columns = list(columns if columns is not None else [
            {"COLUMN_NAME": "id", "COLUMN_TYPE": "int", "IS_NULLABLE": "NO"},
            {"COLUMN_NAME": "label", "COLUMN_TYPE": "varchar(40)", "IS_NULLABLE": "YES"},
        ])
        self.tables = tuple(tables)
        self.statements = []
        self.cursors = []
        self.fail = False
        self.closed = False

    def cursor(self):
        cursor = FakeCursor(self)
        self.cursors.append(cursor)
        return cursor

    def close(self):
        self.closed = True


class MariaDBReadOnlyAdapterTests(unittest.TestCase):
    def test_lists_tables_and_describes_columns_from_metadata(self):
        connection = FakeConnection()
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema")
        self.assertEqual(adapter.list_tables(), ("records",))
        columns = adapter.describe_table("records")
        self.assertEqual([column.name for column in columns], ["id", "label"])
        self.assertTrue(columns[0].primary_key)
        self.assertFalse(columns[0].nullable)
        self.assertEqual(connection.statements[0][1][0], "demo_schema")
        self.assertTrue(all(cursor.closed for cursor in connection.cursors))

    def test_read_page_uses_validated_identifiers_parameters_and_primary_order(self):
        connection = FakeConnection()
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema")
        rows = adapter.read_page("records", columns=("id", "label"), offset=1, limit=1)
        self.assertEqual(rows, ({"id": 2, "label": "two"},))
        statement, parameters = connection.statements[-1]
        self.assertIn("ORDER BY `id`", statement)
        self.assertIn("LIMIT %s OFFSET %s", statement)
        self.assertEqual(parameters, (1, 1))
        self.assertTrue(all(cursor.closed for cursor in connection.cursors))

    def test_invalid_identifiers_are_rejected_before_select(self):
        connection = FakeConnection()
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema")
        with self.assertRaises(InvalidIdentifier):
            adapter.read_page("records; DROP TABLE x")
        self.assertEqual(connection.statements, [])
        with self.assertRaises(InvalidIdentifier):
            adapter.read_page("records", columns=("label` UNION SELECT password",))
        # Table structure lookup is expected before selected columns can be
        # checked against the catalog; no data-bearing SELECT may be issued.
        self.assertFalse(any(" FROM `" in statement and "information_schema" not in statement
                             for statement, _parameters in connection.statements))

    def test_tables_without_primary_key_are_not_offset_paginated(self):
        connection = FakeConnection(primary=())
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema")
        with self.assertRaises(UnsafePagination):
            adapter.read_page("records")

    def test_row_column_cell_response_and_metadata_limits(self):
        connection = FakeConnection()
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema", max_rows=1)
        with self.assertRaises(ResultLimitExceeded):
            adapter.read_page("records", limit=2)

        connection = FakeConnection(data=[{"id": 1, "label": "too-long"}])
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema", max_cell_bytes=3)
        with self.assertRaises(ResultLimitExceeded):
            adapter.read_page("records", columns=("label",))

        connection = FakeConnection(data=[{"id": 1, "label": "x"}])
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema", max_result_bytes=3)
        with self.assertRaises(ResultLimitExceeded):
            adapter.read_page("records", columns=("label",))

        connection = FakeConnection(tables=("records", "another"))
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema", max_tables=1)
        with self.assertRaises(ResultLimitExceeded):
            adapter.list_tables()

        connection = FakeConnection()
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema", max_metadata_bytes=2)
        with self.assertRaises(ResultLimitExceeded):
            adapter.describe_table("records")

    def test_binary_values_are_rejected_and_supported_types_are_json_safe(self):
        connection = FakeConnection(data=[{"id": 1, "label": b"blob"}])
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema")
        with self.assertRaises(UnsupportedCellValue):
            adapter.read_page("records", columns=("label",))

        connection = FakeConnection(data=[{"id": 1, "label": Decimal("1.250")}])
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema")
        self.assertEqual(adapter.read_page("records", columns=("label",))[0]["label"], "1.250")

    def test_driver_failure_is_sanitized_and_writes_or_sql_text_are_unavailable(self):
        connection = FakeConnection()
        connection.fail = True
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema")
        with self.assertRaisesRegex(SqlReadError, "read provider failed") as failure:
            adapter.list_tables()
        self.assertNotIn("private fake-driver diagnostic", str(failure.exception))
        for operation in (lambda: adapter.execute("SELECT * FROM records"),
                          lambda: adapter.insert("records"),
                          lambda: adapter.update("records"),
                          lambda: adapter.delete("records")):
            with self.assertRaises(UnsupportedOperation):
                operation()

    def test_close_releases_connection_and_rejects_future_reads(self):
        connection = FakeConnection()
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema")
        adapter.close()
        self.assertTrue(connection.closed)
        with self.assertRaises(SqlReadError):
            adapter.list_tables()

    def test_adapter_cannot_raise_contract_limits_and_columns_must_be_bounded_sequence(self):
        with self.assertRaises(ValueError):
            MariaDBReadOnlyAdapter(FakeConnection(), "demo_schema", max_rows=201)
        with self.assertRaises(ValueError):
            MariaDBReadOnlyAdapter(FakeConnection(), "demo_schema", max_result_bytes=1024 * 1024 + 1)
        connection = FakeConnection()
        adapter = MariaDBReadOnlyAdapter(connection, "demo_schema")
        with self.assertRaises(InvalidIdentifier):
            adapter.read_page("records", columns=(item for item in ("id",)))
        self.assertFalse(any(" FROM `" in statement and "information_schema" not in statement
                             for statement, _parameters in connection.statements))


if __name__ == "__main__":
    unittest.main()
