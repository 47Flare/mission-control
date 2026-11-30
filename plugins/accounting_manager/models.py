"""Immutable operational finance records."""
from dataclasses import dataclass
from datetime import date
from typing import Literal

from .money import Money
from .scope import FinancialScope


PartyKind = Literal["customer", "supplier"]
EntryKind = Literal["revenue", "expense", "payment", "refund", "adjustment"]
EntryStatus = Literal["posted", "voided"]


@dataclass(frozen=True)
class Party:
    party_id: str
    scope: FinancialScope
    kind: PartyKind
    name: str
    external_ref: str | None = None


@dataclass(frozen=True)
class Category:
    category_id: str
    scope: FinancialScope
    name: str
    kind: Literal["revenue", "expense", "both"]


@dataclass(frozen=True)
class FinancialEntry:
    entry_id: str
    scope: FinancialScope
    kind: EntryKind
    amount: Money
    effective_date: date
    description: str
    party_id: str | None
    category_id: str | None
    service_ref: str | None
    resource_ref: str | None
    due_date: date | None
    recurring_key: str | None
    status: EntryStatus = "posted"


@dataclass(frozen=True)
class ForecastPoint:
    period: str
    revenue: Money
    expenses: Money
    net: Money
    source: str = "scheduled_operational_entries"
