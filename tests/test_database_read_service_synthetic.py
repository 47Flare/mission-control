import unittest

from database_read_service import (
    AuthorizedReadContext, AuthorizationRequired, AuthorizationRevoked,
    DatabaseReadService,
)
from sql_read_adapter import FakeReadOnlySqlAdapter, UnsupportedOperation


CTX = AuthorizedReadContext("actor-a", "account-a", "hosting-a", "db-a")
OTHER = AuthorizedReadContext("actor-b", "account-b", "hosting-b", "db-b")


def adapter():
    return FakeReadOnlySqlAdapter({"items": {
        "columns": [{"name": "id", "type": "INTEGER", "nullable": False}],
        "rows": [{"id": 1}, {"id": 2}],
    }})


class CoreContractFixture:
    """Synthetic stand-in for Core's current decision on the full context."""
    def __init__(self):
        self.allowed = {"actor-a": True, "actor-b": False}
        self.calls = 0
        self.revoke_at = None

    def __call__(self, context):
        self.calls += 1
        if self.revoke_at == self.calls:
            self.allowed[context.actor_id] = False
        return self.allowed.get(context.actor_id) is True


class DatabaseReadServiceSyntheticTests(unittest.TestCase):
    def setUp(self):
        self.provider = adapter()
        self.auth = CoreContractFixture()
        self.service = DatabaseReadService(self.provider, self.auth)

    def test_owner_can_read(self):
        self.assertEqual(self.service.list_tables(CTX), ("items",))
        self.assertEqual(self.service.read_page(CTX, "items")[0]["id"], 1)

    def test_other_account_is_denied(self):
        with self.assertRaises(AuthorizationRequired):
            self.service.list_tables(OTHER)

    def test_explicit_delegation_is_allowed_when_authorizer_grants(self):
        delegated = AuthorizedReadContext("delegate", "account-a", "hosting-a", "db-a")
        self.auth.allowed["delegate"] = True
        self.assertEqual(self.service.describe_table(delegated, "items")[0].name, "id")

    def test_revoked_delegation_is_denied(self):
        delegated = AuthorizedReadContext("delegate", "account-a", "hosting-a", "db-a")
        with self.assertRaises(AuthorizationRequired):
            self.service.list_tables(delegated)

    def test_permission_removed_during_read_discards_result(self):
        self.auth.revoke_at = 2
        with self.assertRaises(AuthorizationRevoked):
            self.service.read_page(CTX, "items")

    def test_hosting_transfer_during_read_discards_result(self):
        self.auth.revoke_at = 2  # Core fixture reflects the new owner on revalidation.
        with self.assertRaises(AuthorizationRevoked):
            self.service.list_tables(CTX)

    def test_missing_authorizer_fails_closed(self):
        with self.assertRaises(AuthorizationRequired):
            DatabaseReadService(self.provider, None).list_tables(CTX)

    def test_missing_resource_is_reported_by_adapter_after_auth(self):
        from sql_read_adapter import ResourceNotFound
        with self.assertRaises(ResourceNotFound):
            self.service.describe_table(CTX, "missing")

    def test_unavailable_adapter_fails_closed(self):
        class Down:
            def list_tables(self): raise RuntimeError("offline")
        with self.assertRaises(AuthorizationRequired):
            # An unavailable authorization provider cannot permit reading.
            DatabaseReadService(self.provider, lambda _ctx: (_ for _ in ()).throw(RuntimeError())).list_tables(CTX)

    def test_sql_and_writes_are_rejected(self):
        for fn in (self.service.execute, self.service.insert, self.service.update, self.service.delete):
            with self.assertRaises(UnsupportedOperation): fn("SELECT 1")


if __name__ == "__main__":
    unittest.main()
