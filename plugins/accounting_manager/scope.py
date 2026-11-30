"""Explicit financial partition keys; never derive these from request claims."""
from dataclasses import dataclass
from enum import Enum


class LedgerScope(str, Enum):
    PLATFORM_INTERNAL = "platform_internal"
    PLATFORM_CUSTOMER = "platform_customer"
    TENANT_BOOKS = "tenant_books"


@dataclass(frozen=True)
class FinancialScope:
    tenant_account_id: str
    ledger_scope: LedgerScope

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_account_id, str) or not self.tenant_account_id.strip():
            raise ValueError("tenant_account_id is required")
        if not isinstance(self.ledger_scope, LedgerScope):
            raise ValueError("ledger_scope must be explicit")


def require_same_scope(left: FinancialScope, right: FinancialScope) -> None:
    if not isinstance(left, FinancialScope) or left != right:
        raise ValueError("financial scope mismatch")
