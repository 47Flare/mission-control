import unittest

from flare_sql_manager.policy import validate_identifier, validate_privileges
from flare_sql_manager.service import SqlManagerService


class FakeAdapter:
    def __init__(self):
        self.calls = []

    def create_database(self, name):
        self.calls.append(("create_database", name))
        return {"name": name}

    def grant_database_access(self, user, database, privileges):
        self.calls.append(("grant", user, database, privileges))
        return {"status": "ok"}


class FakeAudit:
    def emit(self, _event, _fields, *, context=None):
        return None


class SqlManagerPolicyTests(unittest.TestCase):
    def test_identifiers_are_strict_and_never_pass_injection_text(self):
        self.assertEqual(validate_identifier("shop_01"), "shop_01")
        for value in ("bad-name", "db; DROP DATABASE x", "1starts_with_digit", "a" * 49, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_identifier(value)

    def test_privilege_allowlist_excludes_global_administration(self):
        self.assertEqual(validate_privileges(["SELECT", "insert"]), ("INSERT", "SELECT"))
        for value in (["ALL"], ["GRANT OPTION"], ["SUPER"], ["SELECT", "FILE"]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_privileges(value)

    def test_service_validates_before_calling_adapter(self):
        adapter = FakeAdapter()
        service = SqlManagerService(adapter, audit=FakeAudit())
        self.assertEqual(service.create_database("customer_db"), {"name": "customer_db"})
        with self.assertRaises(ValueError):
            service.create_database("x; DROP DATABASE y")
        self.assertEqual(adapter.calls, [("create_database", "customer_db")])

    def test_grant_is_scoped_and_allowlisted(self):
        adapter = FakeAdapter()
        SqlManagerService(adapter, audit=FakeAudit()).grant_database_access(
            "app_user", "app_db", ["SELECT"])
        self.assertEqual(adapter.calls, [("grant", "app_user", "app_db", ("SELECT",))])

    def test_write_without_audit_port_fails_closed(self):
        adapter = FakeAdapter()
        with self.assertRaisesRegex(RuntimeError, "sql_manager_audit_unavailable"):
            SqlManagerService(adapter).create_database("customer_db")
        self.assertEqual(adapter.calls, [])


if __name__ == "__main__":
    unittest.main()
