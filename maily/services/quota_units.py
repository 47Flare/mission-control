"""Strict binary quota-unit conversion shared by forms and tests."""
import re
from decimal import Decimal, ROUND_HALF_UP

from maily.domain import MAX_QUOTA, validate_quota_value

MEBIBYTE = 1024 ** 2
GIBIBYTE = 1024 ** 3


def parse_quota_form(form, *, max_bytes=MAX_QUOTA, minimum_bytes=1):
    """Read new MiB/GiB fields or the legacy byte field without ambiguity."""
    if "quota_value" in form or "quota_unit" in form:
        value = form.get("quota_value", "")
        unit = form.get("quota_unit", "")
        if not isinstance(value, str) or not re.fullmatch(r"\d{1,6}", value):
            raise ValueError("invalid_quota")
        factor = {"MiB": MEBIBYTE, "GiB": GIBIBYTE}.get(unit)
        if factor is None:
            raise ValueError("invalid_quota_unit")
        amount = int(value)
        quota_bytes = amount * factor
        if amount <= 0:
            raise ValueError("invalid_quota")
    else:
        # Keep old clients and bookmarks compatible during rollout.
        quota_bytes = validate_quota_value(form.get("quota_bytes", ""))
    if quota_bytes < minimum_bytes or quota_bytes > max_bytes:
        raise ValueError("invalid_quota")
    return quota_bytes


def format_binary_bytes(value, *, decimal_separator="."):
    if type(value) is not int or value < 0:
        return "—"
    if decimal_separator not in (".", ","):
        decimal_separator = "."
    if value >= GIBIBYTE:
        rounded = (Decimal(value) / Decimal(GIBIBYTE)).quantize(
            Decimal("0.1"), rounding=ROUND_HALF_UP)
        text = (str(int(rounded)) if rounded == rounded.to_integral()
                else f"{rounded:.1f}")
        return f"{text.replace('.', decimal_separator)} GiB"
    if value >= MEBIBYTE:
        rounded = (Decimal(value) / Decimal(MEBIBYTE)).quantize(
            Decimal("0.1"), rounding=ROUND_HALF_UP)
        text = (str(int(rounded)) if rounded == rounded.to_integral()
                else f"{rounded:.1f}")
        return f"{text.replace('.', decimal_separator)} MiB"
    if value == 0:
        return "0 B"
    return f"{value:,} B"
