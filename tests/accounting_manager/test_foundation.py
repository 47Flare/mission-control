import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from datetime import date
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2] / "plugins"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from accounting_manager.money import Money, MoneyError
from accounting_manager.scope import FinancialScope, LedgerScope, require_same_scope
from accounting_manager.service import AccountingService, IdempotencyConflict
from accounting_manager.store import AccountingStore
from accounting_manager.reports import ManagementReports


class MoneyTests(unittest.TestCase):
    def test_decimal_amount_uses_integer_minor_units(self):
        self.assertEqual(Money.from_major("1234.56"), Money(123456))
        self.assertEqual(Money(123456).as_major().as_tuple().exponent, -2)

    def test_rounding_is_explicit_and_uses_half_even(self):
        self.assertEqual(Money.from_major("1.005").minor_units, 100)
        self.assertEqual(Money.from_major("1.015").minor_units, 102)

    def test_float_and_non_finite_values_are_rejected(self):
        for value in (1.2, float("nan"), "NaN", "Infinity"):
            with self.subTest(value=value), self.assertRaises(MoneyError):
                Money.from_major(value)

    def test_currency_must_match_for_arithmetic(self):
        self.assertEqual(Money(100) + Money(25), Money(125))
        with self.assertRaises(MoneyError):
            _ = Money(100, "EUR") + Money(100, "USD")


class FinancialScopeTests(unittest.TestCase):
    def test_scope_requires_tenant_and_explicit_scope(self):
        with self.assertRaises(ValueError):
            FinancialScope("", LedgerScope.TENANT_BOOKS)
        with self.assertRaises(ValueError):
            FinancialScope("acct-1", "tenant_books")

    def test_customer_billing_and_tenant_books_are_distinct(self):
        platform = FinancialScope("acct-1", LedgerScope.PLATFORM_CUSTOMER)
        books = FinancialScope("acct-1", LedgerScope.TENANT_BOOKS)
        with self.assertRaises(ValueError):
            require_same_scope(platform, books)
        require_same_scope(platform, FinancialScope("acct-1", LedgerScope.PLATFORM_CUSTOMER))


class OperationalLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = AccountingStore.for_testing(Path(self.temp.name) / "accounting.sqlite3")
        self.store.migrate()
        self.service = AccountingService(self.store)
        self.scope = FinancialScope("acct-a", LedgerScope.PLATFORM_CUSTOMER)
        self.actor = "synthetic-admin"

    def tearDown(self):
        self.temp.cleanup()

    def post(self, key="rev-1", **kwargs):
        args = {"kind": "revenue", "amount": Money(15000),
                "effective_date": date(2026, 12, 1), "description": "Monthly service",
                "actor_ref": self.actor, "idempotency_key": key,
                "due_date": date(2026, 12, 1), "service_ref": "hosting-basic",
                "resource_ref": "server-01"}
        args.update(kwargs)
        return self.service.post_entry(self.scope, **args)

    def test_post_is_idempotent_and_conflicting_reuse_is_rejected(self):
        first = self.post()
        self.assertEqual(first, self.post())
        with self.assertRaises(IdempotencyConflict):
            self.post(amount=Money(16000))
        self.assertEqual(self.store.counts(self.scope)["entries"], 1)
        pending = self.service.pending_events(self.scope)
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["event_type"], "accounting-manager.revenue.recorded")

    def test_concurrent_duplicate_request_creates_one_entry(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            ids = list(pool.map(lambda _: self.post("same-key"), range(24)))
        self.assertEqual(len(set(ids)), 1)
        self.assertEqual(self.store.counts(self.scope)["entries"], 1)

    def test_core_command_receipt_is_atomic_and_survives_reopen(self):
        binding_digest = "a" * 64
        entry_id = self.service.post_entry(self.scope, kind="revenue",
            amount=Money(15000), effective_date=date(2026, 12, 1),
            description="Core receipt test", actor_ref=self.actor,
            idempotency_key="core-command-receipt-key-01",
            assistant_command_id="core-command-synthetic-01",
            assistant_binding_digest=binding_digest)
        recovered = AccountingService(AccountingStore.for_testing(
            self.store._storage.database))
        recovered.store.migrate()
        receipt = recovered.assistant_action_receipt(
            command_id="core-command-synthetic-01", binding_digest=binding_digest)
        self.assertEqual(receipt, {"status": "completed",
            "binding_digest": binding_digest, "result": {"entry_id": entry_id}})
        self.assertEqual(recovered.store.counts(self.scope)["entries"], 1)
        self.assertEqual(recovered.post_entry(self.scope, kind="revenue",
            amount=Money(15000), effective_date=date(2026, 12, 1),
            description="Core receipt test", actor_ref=self.actor,
            idempotency_key="core-command-receipt-key-01",
            assistant_command_id="core-command-synthetic-retry-02",
            assistant_binding_digest="b" * 64), entry_id)
        with self.assertRaises(IdempotencyConflict):
            recovered.post_entry(self.scope, kind="revenue", amount=Money(16000),
                effective_date=date(2026, 12, 1), description="Changed request",
                actor_ref=self.actor, idempotency_key="core-command-receipt-key-01",
                assistant_command_id="core-command-synthetic-03",
                assistant_binding_digest="c" * 64)
        self.assertEqual(recovered.store.counts(self.scope)["entries"], 1)
        self.assertEqual(recovered.assistant_action_receipt(
            command_id="core-command-synthetic-01", binding_digest="d" * 64),
            {"status": "conflict", "binding_digest": "d" * 64})

    def test_core_receipt_failure_rolls_back_entry_and_idempotency(self):
        with patch.object(AccountingService, "_write_core_command_receipt",
                          side_effect=RuntimeError("synthetic receipt storage failure")):
            with self.assertRaisesRegex(RuntimeError, "synthetic receipt storage failure"):
                self.service.post_entry(self.scope, kind="revenue", amount=Money(9000),
                    effective_date=date(2026, 12, 1), description="Atomic rollback",
                    actor_ref=self.actor, idempotency_key="core-command-rollback-01",
                    assistant_command_id="core-command-rollback-01",
                    assistant_binding_digest="e" * 64)
        self.assertEqual(self.store.counts(self.scope)["entries"], 0)
        tenant, ledger = self.store.validate_scope(self.scope)
        with closing(self.store._connect()) as db:
            idempotency_rows = db.execute("""SELECT count(*) FROM accounting_idempotency
                WHERE tenant_account_id=? AND ledger_scope=? AND idempotency_key=?""",
                (tenant, ledger, "core-command-rollback-01")).fetchone()[0]
            receipt_rows = db.execute("""SELECT count(*) FROM accounting_core_command_receipts
                WHERE command_id=?""", ("core-command-rollback-01",)).fetchone()[0]
        self.assertEqual(idempotency_rows, 0)
        self.assertEqual(receipt_rows, 0)

    def test_tenant_and_financial_scopes_are_isolated(self):
        platform_entry = self.post()
        other_tenant = FinancialScope("acct-b", LedgerScope.PLATFORM_CUSTOMER)
        own_books = FinancialScope("acct-a", LedgerScope.TENANT_BOOKS)
        internal_books = FinancialScope("acct-a", LedgerScope.PLATFORM_INTERNAL)
        self.assertEqual(self.service.list_entries(other_tenant), [])
        self.assertEqual(self.service.list_entries(own_books), [])
        self.assertEqual(self.service.list_entries(internal_books), [])
        with self.assertRaises(KeyError):
            self.service.reverse_entry(other_tenant, platform_entry, actor_ref=self.actor,
                                       idempotency_key="wrong-scope")

    def test_expenses_and_profitability_are_grouped_by_service_resource_and_customer(self):
        party = self.service.add_party(self.scope, kind="customer", name="Cliente Sintético",
                                       actor_ref=self.actor)
        self.post("revenue", party_id=party)
        self.service.post_entry(self.scope, kind="expense", amount=Money(4500),
            effective_date=date(2026, 12, 2), description="Server allocation", actor_ref=self.actor,
            idempotency_key="cost-1", party_id=party, service_ref="hosting-basic",
            resource_ref="server-01")
        self.assertEqual(self.service.profitability(self.scope, start=date(2026, 12, 1),
            end=date(2026, 12, 31), dimension="party")[party]["margin_minor"], 10500)
        self.assertEqual(self.service.profitability(self.scope, start=date(2026, 12, 1),
            end=date(2026, 12, 31), dimension="resource")["server-01"]["cost_minor"], 4500)

    def test_reversal_is_compensating_and_audited(self):
        original = self.post()
        reversal = self.service.reverse_entry(self.scope, original, actor_ref=self.actor,
                                              idempotency_key="reverse-1",
                                              effective_date=date(2026, 12, 3))
        self.assertNotEqual(original, reversal)
        self.assertEqual(self.service.reverse_entry(self.scope, original, actor_ref=self.actor,
                         idempotency_key="reverse-again"), reversal)
        self.assertEqual(self.store.counts(self.scope)["entries"], 2)
        entries = self.service.list_entries(self.scope)
        self.assertEqual({row["entry_id"] for row in entries}, {original, reversal})
        self.assertEqual({row["status"] for row in entries}, {"posted"})
        summary = self.service.summary(self.scope, start=date(2026, 12, 1), end=date(2026, 12, 31))
        self.assertEqual(summary["by_currency"]["EUR"]["net_minor"], 0)

    def test_expense_correction_offsets_cost_without_mutating_original(self):
        original = self.service.post_entry(self.scope, kind="expense", amount=Money(4000),
            effective_date=date(2026, 12, 4), description="Compute cost", actor_ref=self.actor,
            idempotency_key="expense-1", service_ref="hosting-basic", resource_ref="server-01")
        self.service.reverse_entry(self.scope, original, actor_ref=self.actor,
            idempotency_key="expense-reversal-1", effective_date=date(2026, 12, 5))
        summary = self.service.summary(self.scope, start=date(2026, 12, 1), end=date(2026, 12, 31))
        self.assertEqual(summary["by_currency"]["EUR"]["expense_minor"], 0)
        self.assertEqual(len(self.service.list_entries(self.scope)), 2)


class StorageMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "accounting.sqlite3"

    def tearDown(self):
        self.temp.cleanup()

    def test_migration_is_explicit_sequential_and_versioned(self):
        store = AccountingStore.for_testing(self.path)
        self.assertFalse(self.path.exists())
        self.assertEqual(store.migrate(), 13)
        with closing(store._storage.connect()) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 13)
            self.assertIsNotNone(db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='accounting_event_outbox'").fetchone())
            self.assertIsNotNone(db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='accounting_assistant_action_receipts'").fetchone())

    def test_migration_preserves_010_data(self):
        store = AccountingStore.for_testing(self.path)
        store.migrate()
        service = AccountingService(store)
        scope = FinancialScope("acct-migrate", LedgerScope.TENANT_BOOKS)
        entry = service.post_entry(scope, kind="revenue", amount=Money(7025),
            effective_date=date(2026, 11, 30), description="Preserved synthetic entry",
            actor_ref="synthetic", idempotency_key="migration-preserve")
        with closing(store._storage.connect()) as db:
            db.execute("PRAGMA user_version=0")
            db.execute("CREATE TABLE accounting_schema(version INTEGER NOT NULL)")
            db.execute("INSERT INTO accounting_schema(version) VALUES(4)")
        upgraded = AccountingStore.for_testing(self.path)
        self.assertEqual(upgraded.migrate(), 13)
        loaded = AccountingService(upgraded).list_entries(scope)
        self.assertEqual([(row["entry_id"], row["amount_minor"]) for row in loaded], [(entry, 7025)])

    def test_migration_11_disables_legacy_admin_rules_and_preserves_audit_history(self):
        store = AccountingStore.for_testing(self.path)
        store.migrate()
        service = AccountingService(store)
        scope = FinancialScope("acct-migrate", LedgerScope.PLATFORM_CUSTOMER)
        customer = service.add_party(scope, kind="customer", name="Synthetic customer",
                                     actor_ref="synthetic")
        entry = service.post_entry(scope, kind="revenue", amount=Money(1200),
            effective_date=date(2026, 12, 1), due_date=date(2026, 12, 10),
            description="Synthetic pending billing", actor_ref="synthetic",
            idempotency_key="migration-admin-notice-entry", party_id=customer)
        with store.transaction() as db:
            db.execute("""INSERT INTO accounting_reminder_policies
                (tenant_account_id,ledger_scope,policy_id,selector_type,selector_ref,
                 recipient_type,days_offset,enabled,message,updated_by)
                VALUES(?,?,'legacy-admin-d3','global',NULL,'admin',3,1,NULL,'synthetic')""",
                (scope.tenant_account_id, scope.ledger_scope.value))
            db.execute("""INSERT INTO accounting_notice_outbox
                (tenant_account_id,ledger_scope,notice_id,entry_id,policy_id,recipient_type,
                 event_type,permission,service_id,idempotency_key,request_digest,message,
                 due_date,days_delta,resource_id,state,expires_at)
                VALUES(?,?,'legacy-admin-notice',?,'legacy-admin-d3','admin',
                 'accounting-manager.billing.admin-alert','accounting:payments_manage',
                 'synthetic-service','legacy-admin-notice-key','digest','Synthetic alert',
                 '2026-12-10',3,'synthetic-resource','pending','2026-12-20')""",
                (scope.tenant_account_id, scope.ledger_scope.value, entry))
            db.execute("PRAGMA user_version=10")

        upgraded = AccountingStore.for_testing(self.path)
        self.assertEqual(upgraded.migrate(), 13)
        with closing(upgraded._storage.connect()) as db:
            policy = db.execute("""SELECT enabled FROM accounting_reminder_policies
                WHERE policy_id='legacy-admin-d3'""").fetchone()
            notice = db.execute("""SELECT state,last_error_code FROM accounting_notice_outbox
                WHERE notice_id='legacy-admin-notice'""").fetchone()
            audit = db.execute("""SELECT actor_ref,action,detail_json FROM accounting_audit
                WHERE record_ref='legacy-admin-d3' ORDER BY sequence DESC LIMIT 1""").fetchone()
        self.assertEqual(policy["enabled"], 0)
        self.assertEqual((notice["state"], notice["last_error_code"]),
                         ("failed", "host_notification_approval_pending"))
        self.assertEqual(audit["actor_ref"], "system:accounting-manager")
        self.assertEqual(audit["action"], "reminder.policy_disabled")
        self.assertIn("host_notification_approval_pending", audit["detail_json"])


class OperationalLedgerRegressionTests(OperationalLedgerTests):
    def test_reminder_override_replaces_global_rule_and_worker_is_idempotent(self):
        customer = self.service.add_party(self.scope, kind="customer", name="Reminder customer",
                                          actor_ref=self.actor)
        entry = self.service.post_entry(self.scope, kind="revenue", amount=Money(9000),
            effective_date=date(2026, 12, 1), due_date=date(2026, 12, 20),
            description="Synthetic renewal", actor_ref=self.actor,
            idempotency_key="reminder-renewal-01", party_id=customer)
        self.service.save_reminder_policy(self.scope, selector_type="global", selector_ref=None,
            recipient_type="customer", days_offset=10, enabled=True, actor_ref=self.actor,
            policy_id="global-customer-d10")
        self.service.save_reminder_policy(self.scope, selector_type="customer", selector_ref=customer,
            recipient_type="customer", days_offset=3, enabled=True, actor_ref=self.actor,
            policy_id="customer-d3")
        self.assertEqual(self.service.queue_due_reminders(self.scope, service_id="svc-platform-billing",
            as_of=date(2026, 12, 10)), 0)
        self.assertEqual(self.service.notice_history(self.scope), [])
        self.assertEqual(self.service.queue_due_reminders(self.scope, service_id="svc-platform-billing",
            as_of=date(2026, 12, 17)), 1)
        self.assertEqual(self.service.queue_due_reminders(self.scope, service_id="svc-platform-billing",
            as_of=date(2026, 12, 17)), 0)
        notices = self.service.notice_history(self.scope, entry_id=entry)
        self.assertEqual(len(notices), 1)
        self.assertEqual(notices[0]["policy_id"], "customer-d3")
        self.assertEqual(notices[0]["days_delta"], 3)
        self.assertEqual(notices[0]["state"], "pending")

    def test_pending_reminder_is_cancelled_after_receivable_settlement(self):
        customer = self.service.add_party(self.scope, kind="customer", name="Settlement customer",
                                          actor_ref=self.actor)
        entry = self.service.post_entry(self.scope, kind="revenue", amount=Money(5000),
            effective_date=date(2026, 12, 1), due_date=date(2026, 12, 10),
            description="Synthetic due item", actor_ref=self.actor,
            idempotency_key="reminder-cancel-entry", party_id=customer)
        self.service.save_reminder_policy(self.scope, selector_type="global", selector_ref=None,
            recipient_type="customer", days_offset=0, enabled=True, actor_ref=self.actor,
            policy_id="global-due")
        self.service.queue_due_reminders(self.scope, service_id="svc-platform-billing",
            as_of=date(2026, 12, 10))
        payment = self.service.record_payment(self.scope, party_id=customer, amount=Money(5000),
            effective_date=date(2026, 12, 10), actor_ref=self.actor,
            idempotency_key="reminder-cancel-payment", allocations={entry: 5000})
        self.assertTrue(payment)
        self.service.queue_due_reminders(self.scope, service_id="svc-platform-billing",
            as_of=date(2026, 12, 10))
        self.assertEqual(self.service.notice_history(self.scope, entry_id=entry)[0]["state"], "cancelled")

    def test_reminder_offset_fires_only_on_its_configured_day(self):
        customer = self.service.add_party(self.scope, kind="customer",
            name="Exact offset customer", actor_ref=self.actor)
        entry = self.service.post_entry(self.scope, kind="revenue", amount=Money(3000),
            effective_date=date(2026, 12, 1), due_date=date(2026, 12, 20),
            description="Synthetic exact D-10 renewal", actor_ref=self.actor,
            idempotency_key="exact-offset-entry-01", party_id=customer)
        self.service.save_reminder_policy(self.scope, selector_type="global", selector_ref=None,
            recipient_type="customer", days_offset=10, enabled=True,
            actor_ref=self.actor, policy_id="exact-d10-policy")
        self.assertEqual(self.service.queue_due_reminders(self.scope,
            service_id="svc-platform-billing", as_of=date(2026, 12, 17)), 0)
        self.assertEqual(self.service.notice_history(self.scope), [])
        self.assertEqual(self.service.queue_due_reminders(self.scope,
            service_id="svc-platform-billing", as_of=date(2026, 12, 10)), 1)
        self.assertEqual(self.service.notice_history(self.scope, entry_id=entry)[0]["days_delta"], 10)

    def test_manual_notice_is_idempotent_audited_and_does_not_settle(self):
        customer = self.service.add_party(self.scope, kind="customer", name="Manual notice customer",
                                          actor_ref=self.actor)
        entry = self.service.post_entry(self.scope, kind="revenue", amount=Money(6500),
            effective_date=date(2026, 12, 1), due_date=date(2026, 12, 15),
            description="Synthetic invoice", actor_ref=self.actor,
            idempotency_key="manual-notice-invoice", party_id=customer)
        kwargs = dict(entry_id=entry, recipient_type="customer",
            message="Payment is due in 14 days (2026-12-15).", as_of=date(2026, 12, 1),
            service_id="svc-platform-billing", idempotency_key="manual-notice-key-01",
            actor_ref=self.actor)
        notice_id = self.service.queue_manual_notice(self.scope, **kwargs)
        self.assertEqual(self.service.queue_manual_notice(self.scope, **kwargs), notice_id)
        conflict = dict(kwargs, message="Changed message")
        edited_notice_id = self.service.queue_manual_notice(self.scope, **conflict)
        self.assertNotEqual(edited_notice_id, notice_id)
        with self.assertRaises(ValueError):
            self.service.queue_manual_notice(self.scope,
                **dict(kwargs, idempotency_key="manual-notice-too-long", message="x" * 241))
        self.assertEqual(self.service.outstanding(self.scope, as_of=date(2026, 12, 1))[0]["outstanding_minor"], 6500)
        self.assertEqual(len(self.service.notice_history(self.scope)), 2)
        self.assertTrue(all(row["state"] == "pending"
                            for row in self.service.notice_history(self.scope)))
        self.assertTrue(any(row["action"] == "notice.draft_saved" for row in self.service.audit_history(self.scope)))

    def test_payment_metadata_and_external_document_references_are_persisted(self):
        customer = self.service.add_party(self.scope, kind="customer", name="Metadata customer",
                                          actor_ref=self.actor)
        invoice = self.service.post_entry(self.scope, kind="revenue", amount=Money(12000),
            effective_date=date(2026, 12, 1), due_date=date(2026, 12, 10),
            description="Invoice with external document", actor_ref=self.actor,
            idempotency_key="metadata-invoice-01", party_id=customer,
            external_reference="EXT-INV-2040", document_reference="archive-key-2040")
        payment = self.service.record_payment(self.scope, party_id=customer, amount=Money(4500),
            effective_date=date(2026, 12, 5), actor_ref=self.actor,
            idempotency_key="metadata-payment-01", allocations={invoice: 4500},
            payment_method="bank_transfer", payment_reference="BANK-REF-01",
            note="Synthetic test payment", document_reference="receipt-ref-01")
        invoice_row = next(row for row in self.service.list_entries(self.scope)
                           if row["entry_id"] == invoice)
        allocation = self.service.payment_allocations(self.scope)[0]
        self.assertEqual(invoice_row["external_reference"], "EXT-INV-2040")
        self.assertEqual(invoice_row["document_reference"], "archive-key-2040")
        self.assertEqual(allocation["payment_entry_id"], payment)
        self.assertEqual(allocation["payment_method"], "bank_transfer")
        self.assertEqual(allocation["payment_reference"], "BANK-REF-01")
        self.assertEqual(allocation["document_reference"], "receipt-ref-01")
        self.assertEqual(allocation["note"], "Synthetic test payment")

    def test_client_payment_report_never_settles_without_admin_confirmation(self):
        customer = self.service.add_party(self.scope, kind="customer", name="Reporting customer",
                                          actor_ref=self.actor)
        invoice = self.post("report-invoice", party_id=customer)
        amount = Money(5000)
        report_id = self.service.submit_payment_report(self.scope,
            invoice_entry_id=invoice, amount=amount, reported_date=date(2026, 12, 3),
            actor_ref="synthetic-client", idempotency_key="payment-report-001",
            payment_method="bank_transfer", payment_reference="SYNTH-REF")
        self.assertEqual(self.service.submit_payment_report(self.scope,
            invoice_entry_id=invoice, amount=amount, reported_date=date(2026, 12, 3),
            actor_ref="synthetic-client", idempotency_key="payment-report-001",
            payment_method="bank_transfer", payment_reference="SYNTH-REF"), report_id)
        self.assertEqual(self.service.outstanding(self.scope, as_of=date(2026, 12, 5))[0]["outstanding_minor"], 15000)
        self.assertEqual([row["kind"] for row in self.service.list_entries(self.scope)], ["revenue"])
        with self.assertRaises(ValueError):
            self.service.submit_payment_report(self.scope, invoice_entry_id=invoice,
                amount=Money(12000), reported_date=date(2026, 12, 4), actor_ref="synthetic-client",
                idempotency_key="payment-report-too-large")
        payment = self.service.confirm_payment_report(self.scope, report_id,
            actor_ref="synthetic-admin", event_service_id="synthetic-service",
            idempotency_key="assistant-confirm-report-0001")
        # Model a committed payment whose response was lost: retry the exact
        # domain operation after reopening storage and recover the same result.
        recovered_service = AccountingService(AccountingStore.for_testing(
            self.store._storage.database))
        recovered_service.store.migrate()
        self.assertEqual(recovered_service.confirm_payment_report(self.scope, report_id,
            actor_ref="synthetic-admin", event_service_id="synthetic-service",
            idempotency_key="assistant-confirm-report-0001"), payment)
        with self.assertRaises(IdempotencyConflict):
            recovered_service.confirm_payment_report(self.scope, report_id,
                actor_ref="another-admin", event_service_id="synthetic-service",
                idempotency_key="assistant-confirm-report-0001")
        with self.assertRaises(IdempotencyConflict):
            recovered_service.confirm_payment_report(self.scope, report_id,
                actor_ref="synthetic-admin", event_service_id="rebound-service",
                idempotency_key="assistant-confirm-report-0001")
        self.assertEqual(self.service.outstanding(self.scope, as_of=date(2026, 12, 5))[0]["outstanding_minor"], 10000)
        self.assertEqual(len([row for row in self.service.list_entries(self.scope)
                              if row["kind"] == "payment"]), 1)
        report = self.service.payment_reports(self.scope)[0]
        self.assertEqual(report["state"], "confirmed")
        self.assertEqual(report["payment_entry_id"], payment)

    def test_rejection_releases_reported_amount_without_creating_a_payment(self):
        customer = self.service.add_party(self.scope, kind="customer", name="Reject customer",
                                          actor_ref=self.actor)
        invoice = self.post("reject-invoice", party_id=customer)
        report_id = self.service.submit_payment_report(self.scope,
            invoice_entry_id=invoice, amount=Money(5000), reported_date=date(2026, 12, 3),
            actor_ref="synthetic-client", idempotency_key="payment-report-reject")
        self.service.reject_payment_report(self.scope, report_id,
            actor_ref="synthetic-admin", reason="synthetic review",
            idempotency_key="assistant-reject-report-0001")
        # Reopen the store to prove the bounded receipt survives a worker/process
        # restart and returns success after the report is no longer pending.
        recovered_service = AccountingService(AccountingStore.for_testing(
            self.store._storage.database))
        recovered_service.store.migrate()
        recovered_service.reject_payment_report(self.scope, report_id,
            actor_ref="synthetic-admin", reason="synthetic review",
            idempotency_key="assistant-reject-report-0001")
        with self.assertRaises(IdempotencyConflict):
            recovered_service.reject_payment_report(self.scope, report_id,
                actor_ref="synthetic-admin", reason="different request",
                idempotency_key="assistant-reject-report-0001")
        with self.assertRaises(IdempotencyConflict):
            recovered_service.reject_payment_report(self.scope, report_id,
                actor_ref="another-admin", reason="synthetic review",
                idempotency_key="assistant-reject-report-0001")
        self.assertEqual(self.service.payment_reports(self.scope, state="reported"), [])
        self.assertEqual([row["kind"] for row in self.service.list_entries(self.scope)], ["revenue"])
        another = self.service.submit_payment_report(self.scope,
            invoice_entry_id=invoice, amount=Money(15000), reported_date=date(2026, 12, 4),
            actor_ref="synthetic-client", idempotency_key="payment-report-rejected-retry")
        self.assertNotEqual(another, report_id)

    def test_recurring_plans_are_deterministic_and_forecastable(self):
        first = self.service.generate_recurring_occurrences(self.scope, recurring_key="rent",
            kind="expense", amount=Money(30000), description="Rent", first_due=date(2027, 1, 31),
            through=date(2027, 3, 31), cadence_months=1, actor_ref=self.actor)
        second = self.service.generate_recurring_occurrences(self.scope, recurring_key="rent",
            kind="expense", amount=Money(30000), description="Rent", first_due=date(2027, 1, 31),
            through=date(2027, 3, 31), cadence_months=1, actor_ref=self.actor)
        self.assertEqual(first, second)
        forecast = self.service.forecast(self.scope, through_months=3, from_date=date(2027, 1, 1))
        self.assertEqual(len(forecast), 3)
        self.assertEqual([point.expenses.minor_units for point in forecast], [30000, 30000, 30000])

    def test_account_statement_returns_only_selected_party(self):
        first = self.service.add_party(self.scope, kind="customer", name="Cliente A", actor_ref=self.actor)
        second = self.service.add_party(self.scope, kind="customer", name="Cliente B", actor_ref=self.actor)
        self.post("a-entry", party_id=first)
        self.post("b-entry", party_id=second)
        self.assertEqual(len(self.service.list_entries(self.scope, party_id=first)), 1)
        self.assertEqual(self.service.account_balance(self.scope, first)["EUR"], 15000)

    def test_upcoming_filters_by_due_date(self):
        self.post("due-soon", due_date=date(2026, 12, 5))
        self.post("due-later", due_date=date(2027, 1, 5))
        self.assertEqual(len(self.service.upcoming(self.scope, start=date(2026, 12, 1),
                         end=date(2026, 12, 31))), 1)

    def test_partial_payment_allocation_reduces_open_receivable(self):
        customer = self.service.add_party(self.scope, kind="customer", name="Paying customer",
                                           actor_ref=self.actor)
        invoice = self.post("invoice-1", party_id=customer)
        self.service.record_payment(self.scope, party_id=customer, amount=Money(5000),
            effective_date=date(2026, 12, 10), actor_ref=self.actor,
            idempotency_key="payment-1", allocations={invoice: 5000})
        open_items = self.service.outstanding(self.scope, as_of=date(2026, 12, 31))
        self.assertEqual(open_items[0]["outstanding_minor"], 10000)
        self.service.record_payment(self.scope, party_id=customer, amount=Money(10000),
            effective_date=date(2026, 12, 20), actor_ref=self.actor,
            idempotency_key="payment-2", allocations={invoice: 10000})
        self.assertEqual(self.service.outstanding(self.scope, as_of=date(2026, 12, 31)), [])

    def test_payment_cannot_allocate_across_customer_or_scope(self):
        first = self.service.add_party(self.scope, kind="customer", name="Customer A", actor_ref=self.actor)
        second = self.service.add_party(self.scope, kind="customer", name="Customer B", actor_ref=self.actor)
        invoice = self.post("invoice-a", party_id=first)
        with self.assertRaises(ValueError):
            self.service.record_payment(self.scope, party_id=second, amount=Money(15000),
                effective_date=date(2026, 12, 5), actor_ref=self.actor,
                idempotency_key="wrong-party-payment", allocations={invoice: 15000})
        self.assertEqual(self.service.list_entries(self.scope, party_id=second), [])

    def test_management_overview_is_labeled_as_operational_and_synthetic(self):
        self.post()
        overview = ManagementReports(self.service).management_overview(
            self.scope, as_of=date(2026, 12, 15), forecast_months=3)
        self.assertEqual(overview["month_to_date"]["by_currency"]["EUR"]["revenue_minor"], 15000)
        self.assertIn("no_bank_reconciliation_or_live_service_metering", overview["limitations"])
        self.assertEqual(len(overview["forecast"]), 3)

    def test_failed_foreign_key_does_not_leave_a_partial_entry(self):
        with self.assertRaises(Exception):
            self.post(party_id="missing-party")
        self.assertEqual(self.store.counts(self.scope)["entries"], 0)


if __name__ == "__main__":
    unittest.main()
