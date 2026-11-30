import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from datetime import date
import tempfile
import unittest
from contextlib import closing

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
        self.assertEqual(store.migrate(), 6)
        with closing(store._storage.connect()) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 6)
            self.assertIsNotNone(db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='accounting_event_outbox'").fetchone())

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
        self.assertEqual(upgraded.migrate(), 6)
        loaded = AccountingService(upgraded).list_entries(scope)
        self.assertEqual([(row["entry_id"], row["amount_minor"]) for row in loaded], [(entry, 7025)])


class OperationalLedgerRegressionTests(OperationalLedgerTests):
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
