"""Accounting Manager plugin package with no import-time host side effects."""

from .money import Money, MoneyError
from .scope import FinancialScope, LedgerScope, require_same_scope
from .store import AccountingStore
from .service import AccountingService
from .reports import ManagementReports

def create_plugin():
    """Lazy Core entry point; importing the domain package does not require Flask."""
    from .plugin import AccountingManagerPlugin
    return AccountingManagerPlugin()


__all__ = ["AccountingService", "AccountingStore", "FinancialScope", "ManagementReports",
           "LedgerScope", "Money", "MoneyError", "require_same_scope"]
