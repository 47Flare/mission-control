"""Exact monetary values for the Accounting Manager domain.

Values are represented as integer minor units plus an ISO-style currency code;
binary floating-point is deliberately rejected at the boundary.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN


class MoneyError(ValueError):
    """Invalid or incompatible monetary value."""


_CURRENCY = re.compile(r"[A-Z]{3}\Z")


@dataclass(frozen=True, order=True)
class Money:
    minor_units: int
    currency: str = "EUR"

    def __post_init__(self) -> None:
        if isinstance(self.minor_units, bool) or not isinstance(self.minor_units, int):
            raise MoneyError("minor_units must be an integer")
        if not isinstance(self.currency, str) or _CURRENCY.fullmatch(self.currency) is None:
            raise MoneyError("currency must be a three-letter uppercase code")

    @classmethod
    def from_major(cls, amount: Decimal | str | int, currency: str = "EUR") -> "Money":
        if isinstance(amount, float) or isinstance(amount, bool):
            raise MoneyError("use Decimal, string, or integer; floating-point is not accepted")
        try:
            value = amount if isinstance(amount, Decimal) else Decimal(amount)
        except (InvalidOperation, TypeError, ValueError) as exc:
            raise MoneyError("invalid decimal amount") from exc
        if not value.is_finite():
            raise MoneyError("amount must be finite")
        minor = (value * 100).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN)
        return cls(int(minor), currency)

    def as_major(self) -> Decimal:
        return Decimal(self.minor_units) / Decimal(100)

    def _check_currency(self, other: "Money") -> None:
        if not isinstance(other, Money) or self.currency != other.currency:
            raise MoneyError("currency mismatch")

    def __add__(self, other: "Money") -> "Money":
        self._check_currency(other)
        return Money(self.minor_units + other.minor_units, self.currency)

    def __sub__(self, other: "Money") -> "Money":
        self._check_currency(other)
        return Money(self.minor_units - other.minor_units, self.currency)
