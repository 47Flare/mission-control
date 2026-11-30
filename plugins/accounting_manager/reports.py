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


def zero_money(currency: str = "EUR") -> Money:
    return Money(0, currency)
