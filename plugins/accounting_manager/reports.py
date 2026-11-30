"""Management-facing operational indicators; not statutory accounting."""
from __future__ import annotations

from calendar import monthrange
from datetime import date

from .money import Money
from .scope import FinancialScope
from .service import AccountingService


class ManagementReports:
    def __init__(self, accounting: AccountingService):
        self.accounting = accounting

    def monthly_kpis(self, scope: FinancialScope, *, month: date) -> dict:
        start = date(month.year, month.month, 1)
        end = date(month.year, month.month, monthrange(month.year, month.month)[1])
        summary = self.accounting.summary(scope, start=start, end=end)
        return {"period": f"{month.year:04d}-{month.month:02d}",
                "by_currency": summary["by_currency"],
                "entry_count": summary["entry_count"],
                "basis": "recorded_operational_entries_only"}

    def management_overview(self, scope: FinancialScope, *, as_of: date,
                            forecast_months: int = 6) -> dict:
        month_start = date(as_of.year, as_of.month, 1)
        month_end = date(as_of.year, as_of.month, monthrange(as_of.year, as_of.month)[1])
        return {
            "month_to_date": self.accounting.summary(scope, start=month_start, end=as_of),
            "outstanding": self.accounting.outstanding(scope, as_of=as_of),
            "due_soon": self.accounting.upcoming(scope, start=as_of, end=month_end),
            "recent_entries": self.accounting.recent_entries(scope),
            "forecast": self.accounting.forecast(scope, through_months=forecast_months,
                                                  from_date=as_of),
            "limitations": ["synthetic_or_manually_recorded_data_only",
                            "no_bank_reconciliation_or_live_service_metering",
                            "operational_management_view_not_statutory_accounts"],
        }

    def customer_profitability(self, scope: FinancialScope, *, start: date,
                               end: date) -> dict:
        return self.accounting.profitability(scope, start=start, end=end, dimension="party")

    def service_profitability(self, scope: FinancialScope, *, start: date,
                              end: date, dimension: str = "service") -> dict:
        if dimension not in {"service", "resource"}:
            raise ValueError("dimension must be service or resource")
        return self.accounting.profitability(scope, start=start, end=end, dimension=dimension)

    def customer_billing_projection(self, scope: FinancialScope, *, start: date,
                                     end: date, as_of: date) -> dict:
        """Customer-safe projection containing receivables and payments only."""
        invoices = self.accounting.list_entries(scope, start=start, end=end, kind="revenue")
        open_items = self.accounting.outstanding(scope, as_of=as_of)
        open_ids = {item["entry_id"] for item in open_items}
        due = [item for item in self.accounting.upcoming(scope, start=as_of,
               end=date.fromordinal(as_of.toordinal() + 30)) if item["kind"] == "revenue"]
        allocations = self.accounting.payment_allocations(scope)
        by_currency = {}
        for invoice in invoices:
            bucket = by_currency.setdefault(invoice["currency"],
                {"invoiced_minor": 0, "allocated_minor": 0, "outstanding_minor": 0})
            bucket["invoiced_minor"] += invoice["amount_minor"]
            if invoice["entry_id"] in open_ids:
                outstanding = next(item["outstanding_minor"] for item in open_items
                                   if item["entry_id"] == invoice["entry_id"])
            else:
                outstanding = 0
            bucket["outstanding_minor"] += outstanding
        invoice_ids = {invoice["entry_id"] for invoice in invoices}
        for allocation in allocations:
            if allocation["invoice_entry_id"] in invoice_ids:
                by_currency[allocation["currency"]]["allocated_minor"] += allocation["amount_minor"]
        return {"period_start": start.isoformat(), "period_end": end.isoformat(),
                "by_currency": by_currency, "invoices": invoices,
                "payments": [item for item in allocations
                             if item["invoice_entry_id"] in invoice_ids],
                "outstanding": [item for item in open_items
                                if item["entry_id"] in invoice_ids],
                "due_soon": due,
                "limitations": ["manually_recorded_platform_billing_only",
                                "not_a_tax_invoice_or_statutory_statement"]}


def zero_money(currency: str = "EUR") -> Money:
    return Money(0, currency)
