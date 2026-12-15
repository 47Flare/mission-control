"""Small, business-neutral presentation helpers shared by customer surfaces."""
from __future__ import annotations

from datetime import datetime, timezone
from zoneinfo import ZoneInfo


def format_storage_bytes(value, *, language="pt"):
    """Format an exact non-negative byte count using readable IEC units."""
    if type(value) is not int or value < 0:
        return "—"
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    amount = float(value)
    index = 0
    while amount >= 1024 and index < len(units) - 1:
        amount /= 1024
        index += 1
    if index == 0:
        number = str(value)
    else:
        number = f"{amount:.1f}".rstrip("0").rstrip(".")
        if language != "en":
            number = number.replace(".", ",")
    return f"{number} {units[index]}"


def format_customer_datetime(value, *, language="pt", timezone_name="Europe/Lisbon"):
    """Format an ISO timestamp in the account UI timezone; invalid values stay unknown."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return "—"
    else:
        return "—"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        local = parsed.astimezone(ZoneInfo(timezone_name))
    except (ValueError, KeyError):
        return "—"
    if language == "en":
        return local.strftime("%b %d, %Y, %H:%M")
    return local.strftime("%d/%m/%Y, %H:%M")


_CUSTOMER_STATUSES = {
    "active": ("Ativo", "Active"),
    "pending": ("Pendente", "Pending"),
    "pending_verification": ("A aguardar verificação", "Awaiting verification"),
    "expired": ("Verificação expirada", "Verification expired"),
    "suspended": ("Suspenso", "Suspended"),
    "unavailable": ("Temporariamente indisponível", "Temporarily unavailable"),
    "unknown": ("Por confirmar", "Not confirmed"),
}


def customer_status_label(value, *, language="pt"):
    """Map common customer states to natural text without exposing internal codes."""
    labels = _CUSTOMER_STATUSES.get(value, _CUSTOMER_STATUSES["unknown"])
    return labels[1] if language == "en" else labels[0]
