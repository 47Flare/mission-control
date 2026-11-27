"""Narrow adapter for Core Resource Authorization v1.

Administrative references stay inside one server request. This module exposes
no identity or tenant impersonation helpers and never logs the reference.
"""
from __future__ import annotations

from contextlib import contextmanager
from collections.abc import Mapping
import re


_REFERENCE = re.compile(r"^[A-Za-z0-9_-]{40,128}$")
_SAFE_FAILURE_CODES = frozenset({
    "admin_resource_authorization_denied",
    "admin_resource_authorization_unavailable",
    "superadmin_session_required",
    "authentication_required",
    "admin_authorization_denied",
    "account_context_invalid",
    "authorization_capability_not_approved",
    "authorization_store_unavailable",
    "plugin_unavailable",
    "permission_not_declared",
    "service_association_unavailable",
    "service_unavailable",
    "resource_unavailable",
    "operation_not_approved",
    "gateway_operation_not_approved",
    "authorization_unavailable",
})


class AdminResourceAuthorizationError(RuntimeError):
    def __init__(self, code="admin_resource_authorization_denied", *, stage="authorize"):
        super().__init__(code)
        self.code = code
        self.stage = stage


def _safe_failure_code(exc, fallback="authorization_unavailable"):
    """Return only a contract-defined code; never propagate arbitrary exception text."""
    code = getattr(exc, "code", None)
    if not isinstance(code, str):
        code = str(exc)
    return code if code in _SAFE_FAILURE_CODES else fallback


@contextmanager
def authorized_resource_operation(context, *, account_id, resource_id,
                                  operation, permission, audit=None):
    """Issue, revalidate immediately, and revoke one Core authorization grant."""
    ports = getattr(getattr(context, "services", None), "plugin_ports", {})
    port = ports.get("core.resource_authorization") if isinstance(ports, Mapping) else None
    authorize = getattr(port, "authorize", None)
    revalidate = getattr(port, "revalidate", None)
    revoke = getattr(port, "revoke", None)
    if not all(callable(item) for item in (authorize, revalidate, revoke)):
        raise AdminResourceAuthorizationError("admin_resource_authorization_unavailable")
    reference = None
    stage = "authorize"
    try:
        grant = authorize(account_id=account_id, service_key="sql-manager.sql",
                         resource_type="database", resource_id=resource_id,
                         operation=operation, ttl_seconds=60)
        reference = getattr(grant, "authorization_ref", None)
        if (not isinstance(reference, str) or not _REFERENCE.fullmatch(reference)
                or getattr(grant, "operation", None) != operation
                or getattr(grant, "permission", None) != permission):
            raise AdminResourceAuthorizationError("authorization_grant_invalid",
                                                  stage="grant_response")

        def check():
            try:
                allowed = revalidate(reference, operation=operation,
                                     resource_id=resource_id)
            except Exception:
                allowed = False
            if allowed is not True:
                raise AdminResourceAuthorizationError(
                    "authorization_revalidation_denied", stage="revalidate")

        stage = "revalidate"
        check()
        stage = "operation"
        yield check
    except AdminResourceAuthorizationError:
        raise
    except Exception as exc:
        raise AdminResourceAuthorizationError(_safe_failure_code(exc), stage=stage) from None
    finally:
        if reference is not None:
            try:
                revoked = revoke(reference)
            except Exception:
                revoked = False
            if revoked is not True and callable(audit):
                try:
                    audit("sql_manager.admin_authorization_revoke", "retry", resource_id)
                except Exception:
                    pass
