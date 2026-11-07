import unittest

from sql_read_adapter import (
    Column, FakeReadOnlySqlAdapter, InvalidIdentifier, ResultLimitExceeded,
    UnsupportedCellValue, UnsupportedOperation,
)


def fixture(**kwargs):
    return FakeReadOnlySqlAdapter({
        "records": {
            "columns": [Column("id", "INTEGER", nullable=False, primary_key=True), Column("label", "TEXT")],
            "rows": [{"id": 1, "label": "alpha"}, {"id": 2, "label": "beta"}],
        }
    }, **kwargs)


class FakeReadOnlySqlAdapterTests(unittest.TestCase):
    def test_list_tables_columns_and_rows(self):
        adapter = fixture()
        self.assertEqual(adapter.list_tables(), ("records",))
        self.assertTrue(adapter.describe_table("records")[0].primary_key)
        self.assertEqual(adapter.read_page("records", offset=1, limit=1)[0]["label"], "beta")

    def test_rejects_invalid_table_and_column_identifiers(self):
        adapter = fixture()
        for name in ("records; DROP TABLE x", "../records", "", "9table"):
            with self.subTest(name=name), self.assertRaises(InvalidIdentifier):
                adapter.describe_table(name)
        with self.assertRaises(InvalidIdentifier):
            adapter.read_page("records", columns=("label;delete",))

    def test_enforces_row_cell_and_response_limits(self):
        with self.assertRaises(ResultLimitExceeded):
            fixture(max_rows=1).read_page("records", limit=2)
        with self.assertRaises(ResultLimitExceeded):
            fixture(max_cell_bytes=2).read_page("records")
        with self.assertRaises(ResultLimitExceeded):
            fixture(max_result_bytes=3).read_page("records")

    def test_rejects_sql_and_writes(self):
        adapter = fixture()
        for operation in (lambda: adapter.execute("SELECT * FROM records"),
                          lambda: adapter.execute("DROP TABLE records"),
                          lambda: adapter.insert("records"),
                          lambda: adapter.update("records"),
                          lambda: adapter.delete("records")):
            with self.assertRaises(UnsupportedOperation):
                operation()

    def test_nested_fixture_values_are_copied_and_results_are_independent(self):
        original = {"nested": [1, {"value": "before"}]}
        adapter = FakeReadOnlySqlAdapter({"records": {
            "columns": [Column("payload", "JSON")],
            "rows": [{"payload": original}],
        }})
        original["nested"][1]["value"] = "mutated-after-construction"
        first = adapter.read_page("records")[0]["payload"]
        self.assertEqual(first["nested"][1]["value"], "before")
        first["nested"][1]["value"] = "mutated-result"
        self.assertEqual(adapter.read_page("records")[0]["payload"]["nested"][1]["value"], "before")

    def test_unsupported_nested_values_are_rejected(self):
        with self.assertRaises(UnsupportedCellValue):
            FakeReadOnlySqlAdapter({"records": {
                "columns": [Column("payload", "BLOB")],
                "rows": [{"payload": object()}],
            }})

    def test_binary_fixture_values_are_rejected(self):
        for value in (b"binary", bytearray(b"binary"), memoryview(b"binary"),
                      {"nested": [memoryview(b"nested")]}):
            with self.subTest(value_type=type(value).__name__), self.assertRaises(UnsupportedCellValue):
                FakeReadOnlySqlAdapter({"records": {
                    "columns": [Column("payload", "JSON")],
                    "rows": [{"payload": value}],
                }})

    def test_json_values_and_limits_remain_supported(self):
        values = {"array": [None, True, 12, 1.5, "safe", {"k": "v"}]}
        adapter = FakeReadOnlySqlAdapter({"records": {
            "columns": [Column("payload", "JSON")], "rows": [{"payload": values}],
        }}, max_rows=1, max_columns=1, max_cell_bytes=256, max_result_bytes=256)
        result = adapter.read_page("records", limit=1)[0]["payload"]
        self.assertEqual(result, values)
        with self.assertRaises(ResultLimitExceeded):
            adapter.read_page("records", limit=2)


if __name__ == "__main__":
    unittest.main()
