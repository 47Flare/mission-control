"""Accounting Manager domain foundation; no Core or host side effects."""

from .money import Money, MoneyError
from .scope import FinancialScope, LedgerScope, require_same_scope
from .store import AccountingStore
from .service import AccountingService
from .reports import ManagementReports

__all__ = ["AccountingService", "AccountingStore", "FinancialScope", "ManagementReports",
           "LedgerScope", "Money", "MoneyError", "require_same_scope"]
