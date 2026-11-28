import unittest

from flare_sql_manager.service import SqlManagerService


class _Adapter:
    server_id = "lab-mariadb"
    config = None

    def __init__(self, databases):
        self.databases = databases

    def list_databases(self):
        return self.databases

    def list_sql_users(self):
        return []


class SqlManagerOverviewStorageTests(unittest.TestCase):
    def test_empty_database_list_is_unknown_not_zero(self):
        result = SqlManagerService(_Adapter([])).overview()

        self.assertFalse(result["storage_measurable"])
        self.assertIsNone(result["storage_bytes"])

    def test_measured_zero_for_existing_empty_database_is_preserved(self):
        result = SqlManagerService(_Adapter([
            {"name": "acct_db", "bytes_used": 0, "usage_measurable": True},
        ])).overview()

        self.assertTrue(result["storage_measurable"])
        self.assertEqual(result["storage_bytes"], 0)

    def test_partial_or_invalid_usage_makes_aggregate_unknown(self):
        result = SqlManagerService(_Adapter([
            {"name": "acct_db1", "bytes_used": 512, "usage_measurable": True},
            {"name": "acct_db2", "bytes_used": None, "usage_measurable": False},
        ])).overview()

        self.assertFalse(result["storage_measurable"])
        self.assertIsNone(result["storage_bytes"])


if __name__ == "__main__":
    unittest.main()
