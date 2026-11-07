import unittest

from database_read_service import (
    AuditUnavailable, AuthorizedReadContext, AuthorizationRevoked,
    AuthorizationRequired, DatabaseReadService, ReadProviderFailed,
)
from sql_read_adapter import FakeReadOnlySqlAdapter, SqlReadError


CTX = AuthorizedReadContext("actor", "account", "hosting", "database")


def make_adapter():
    return FakeReadOnlySqlAdapter({"records": {
        "columns": [{"name": "id", "type": "INTEGER", "primary_key": True}],
        "rows": [{"id": 1}],
    }})


class DatabaseReadGatewayTests(unittest.TestCase):
    def test_factory_is_opened_only_after_authorization_then_closed(self):
        allowed = {"value": True}
        events, opened = [], []

        def factory(_context):
            adapter = make_adapter()
            opened.append(adapter)
            return adapter

        service = DatabaseReadService(
            authorizer=lambda _ctx: allowed["value"], adapter_factory=factory,
            audit_event=events.append,
        )
        self.assertEqual(service.list_tables(CTX), ("records",))
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0]._closed)
        self.assertEqual(events[-1]["result"], "success")
        self.assertEqual(events[-1]["operation"], "list_tables")

    def test_unauthorized_context_never_opens_provider_and_is_audited(self):
        events, opened = [], []
        service = DatabaseReadService(
            authorizer=lambda _ctx: False,
            adapter_factory=lambda _ctx: opened.append(make_adapter()),
            audit_event=events.append,
        )
        with self.assertRaises(AuthorizationRequired):
            service.list_tables(CTX)
        self.assertEqual(opened, [])
        self.assertEqual(events[-1]["result"], "denied")

    def test_permission_revoked_during_read_discards_results_and_audits(self):
        allowed = {"value": True}
        events = []

        class RevokingAdapter:
            def list_tables(self):
                allowed["value"] = False
                return ("private-synthetic-table",)

            def close(self):
                self.closed = True

        adapter = RevokingAdapter()
        service = DatabaseReadService(
            authorizer=lambda _ctx: allowed["value"],
            adapter_factory=lambda _ctx: adapter,
            audit_event=events.append,
        )
        with self.assertRaises(AuthorizationRevoked):
            service.list_tables(CTX)
        self.assertEqual(events[-1]["result"], "revoked")
        self.assertTrue(adapter.closed)

    def test_provider_failure_is_audited_without_exception_contents(self):
        events = []

        class Broken:
            def list_tables(self):
                raise SqlReadError("secret-ish backend diagnostic")

            def close(self):
                pass

        service = DatabaseReadService(
            authorizer=lambda _ctx: True,
            adapter_factory=lambda _ctx: Broken(), audit_event=events.append,
        )
        with self.assertRaisesRegex(ReadProviderFailed, "read provider failed") as failure:
            service.list_tables(CTX)
        self.assertNotIn("secret-ish", str(failure.exception))
        self.assertEqual(events[-1]["result"], "failed")
        self.assertNotIn("secret-ish", str(events[-1]))

    def test_audit_failure_withholds_successful_read_result(self):
        service = DatabaseReadService(
            make_adapter(), lambda _ctx: True,
            audit_event=lambda _event: (_ for _ in ()).throw(OSError("private detail")),
        )
        with self.assertRaises(AuditUnavailable):
            service.list_tables(CTX)

    def test_audit_payload_contains_context_but_no_query_or_result_values(self):
        events = []
        service = DatabaseReadService(make_adapter(), lambda _ctx: True, audit_event=events.append)
        service.read_page(CTX, "records")
        event = events[-1]
        self.assertEqual(set(event), {
            "actor_id", "account_id", "hosting_id", "database_id", "operation", "result",
        })
        self.assertEqual(event["database_id"], "database")
        self.assertNotIn("sql", event)
        self.assertNotIn("rows", event)
        self.assertNotIn("password", event)


if __name__ == "__main__":
    unittest.main()
