"""Fail-closed adapter for Core package limits and email service identity."""
from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Mapping
import re


SERVICE_KEY = "maily.email"
MAILBOX_PERMISSION = "email:view"
LIMIT_PERMISSION = "email:manage"


class MailyServiceUnavailable(RuntimeError):
    def __init__(self, code):
        self.code = code if isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) else "email_service_unavailable"
        super().__init__(self.code)


@dataclass(frozen=True)
class MailServiceSnapshot:
    service_id: str
    limits: Mapping[str, Mapping[str, object]]

    def value(self, key, *, unit):
        item = self.limits.get(key)
        if not isinstance(item, Mapping) or item.get("unit") != unit:
            return None
        value = item.get("value")
        return value if type(value) is int and value >= 0 else None


def service_snapshot(services, *, permission, context=None):
    """Resolve a live owned association and its current package ceilings."""
    resources = services.resource_context
    entitlements = services.entitlements
    if resources is None or entitlements is None:
        raise MailyServiceUnavailable("email_service_contract_unavailable")
    service_id = resources.resolve_service_id(
        SERVICE_KEY, permission=permission, context=context)
    if not isinstance(service_id, str) or not service_id:
        raise MailyServiceUnavailable("email_service_not_associated")
    try:
        limits = entitlements.limits_for_service(
            SERVICE_KEY, permission=permission, context=context)
    except Exception as exc:
        raise MailyServiceUnavailable("email_limits_unavailable") from exc
    if not isinstance(limits, Mapping):
        raise MailyServiceUnavailable("email_limits_invalid")
    return MailServiceSnapshot(service_id, limits)


def enforce_account_quota(snapshot, *, mailbox_count, allocated_bytes,
                          used_bytes, requested_bytes=None, creating=False):
    """Return only a complete, valid quota view; missing limits deny writes."""
    if any(type(item) is not int or item < 0
           for item in (mailbox_count, allocated_bytes, used_bytes)):
        raise MailyServiceUnavailable("email_usage_unknown")
    max_mailboxes = snapshot.value("mailboxes", unit="count")
    total_bytes = snapshot.value("storage", unit="bytes")
    if max_mailboxes is None or total_bytes is None:
        raise MailyServiceUnavailable("email_entitlement_unknown")
    if mailbox_count > max_mailboxes or allocated_bytes > total_bytes or used_bytes > total_bytes:
        raise MailyServiceUnavailable("email_entitlement_drift")
    if creating and mailbox_count >= max_mailboxes:
        raise MailyServiceUnavailable("email_mailbox_limit_reached")
    if requested_bytes is not None:
        if type(requested_bytes) is not int or requested_bytes < 0:
            raise MailyServiceUnavailable("email_quota_invalid")
        if allocated_bytes + requested_bytes > total_bytes:
            raise MailyServiceUnavailable("email_storage_limit_reached")
    return {
        "mailbox_count": mailbox_count,
        "max_mailboxes": max_mailboxes,
        "allocated_bytes": allocated_bytes,
        "used_bytes": used_bytes,
        "max_storage_bytes": total_bytes,
    }
