import hashlib
import re
import unittest
from types import SimpleNamespace

from flare_sql_manager.audit import SqlAuditUnavailable, emit_sql_event
from flare_sql_manager.service import SqlManagerService
from flare_sql_manager.__init__ import _audit


class ContractAudit:
    fields_allowed = {"category", "result", "severity", "reason_code", "metadata"}
    categories = {"authentication", "invitations", "authorization", "registry",
                  "plugin_lifecycle", "administration", "operations"}
    results = {"success", "allowed", "denied", "revoked", "issued", "created",
               "updated", "deleted", "failed", "pending", "applied", "recorded",
               "accepted", "rejected", "expired", "unavailable", "rotated",
               "disabled", "enabled", "consumed", "sent", "uncertain", "blocked"}
    reasons = {"authorization_unavailable", "authorization_revalidation_denied",
               "authorization_reference_invalid", "admin_authorization_denied"}
    metadata_fields = {"resource_type", "resource_hash", "operation", "permission",
                       "target", "service", "state", "feature", "status_code",
                       "duration_ms", "count", "bytes"}

    def __init__(self):
        self.events = []
        self.fail = False

    def emit(self, event, fields, *, context=None):
        if self.fail:
            raise RuntimeError("synthetic sink failure")
        if set(fields) - self.fields_allowed:
            raise ValueError("unknown audit field")
        if fields["category"] not in self.categories or fields["result"] not in self.results:
            raise ValueError("invalid audit enum")
        if fields["severity"] not in {"debug", "info", "warning", "error", "critical"}:
            raise ValueError("invalid severity")
        if fields.get("reason_code") is not None and fields["reason_code"] not in self.reasons:
            raise ValueError("invalid reason code")
        metadata = fields.get("metadata", {})
        if set(metadata) - self.metadata_fields:
            raise ValueError("unknown metadata field")
        if "resource_hash" in metadata and not re.fullmatch(
                r"sha256/[a-f0-9]{64}", metadata["resource_hash"]):
            raise ValueError("invalid resource hash")
        self.events.append((event, dict(fields), context))


class SqlAuditContractTests(unittest.TestCase):
    def test_admin_diagnostic_uses_only_contract_fields_and_hashes_resource(self):
        sink = ContractAudit()
        context = SimpleNamespace(services=SimpleNamespace(audit=sink))
        raw_id = "resource-private-synthetic-A"
        self.assertTrue(_audit(
            context, "sql_manager.admin_resource_operation", "denied", raw_id,
            authorization_stage="revalidate",
            authorization_code="authorization_revalidation_denied", required=True))
        event, fields, _ = sink.events[0]
        self.assertEqual(event, "sql_manager.admin_resource_operation")
        self.assertEqual(fields["category"], "authorization")
        self.assertEqual(fields["result"], "denied")
        self.assertEqual(fields["reason_code"], "authorization_revalidation_denied")
        self.assertEqual(fields["metadata"]["resource_hash"],
                         "sha256/" + hashlib.sha256(raw_id.encode()).hexdigest())
        self.assertEqual(fields["metadata"]["state"], "revalidate")
        self.assertNotIn(raw_id, repr(sink.events))

    def test_required_audit_failure_blocks_write_before_adapter(self):
        class Adapter:
            called = False
            def create_sql_user(self, *_args):
                self.called = True

        adapter, sink = Adapter(), ContractAudit()
        sink.fail = True
        service = SqlManagerService(adapter, audit=sink)
        with self.assertRaises(SqlAuditUnavailable) as caught:
            service.create_user("acctausr_test")
        self.assertFalse(caught.exception.operation_completed)
        self.assertFalse(adapter.called)

    def test_completion_audit_failure_is_explicit_after_write(self):
        class FailsAfterPending(ContractAudit):
            def emit(self, event, fields, *, context=None):
                super().emit(event, fields, context=context)
                if fields["result"] == "success":
                    raise RuntimeError("synthetic completion failure")

        class Adapter:
            users = set()
            def create_sql_user(self, username, _password):
                self.users.add(username)
                return {"username": username}

        adapter, sink = Adapter(), FailsAfterPending()
        with self.assertRaises(SqlAuditUnavailable) as caught:
            SqlManagerService(adapter, audit=sink).create_user(
                "acctausr_test", "synthetic-password-long-enough")
        self.assertTrue(caught.exception.operation_completed)
        self.assertIn("acctausr_test", adapter.users)

    def test_unavailable_optional_audit_returns_false_without_leaking_error(self):
        sink = ContractAudit()
        sink.fail = True
        self.assertFalse(emit_sql_event(sink, "sql_manager.database_list", "success"))


if __name__ == "__main__":
    unittest.main()
