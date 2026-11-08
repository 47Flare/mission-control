"""Authorization-gated service for the synthetic SQL reader.

Authentication and permission decisions belong to the caller/Core. The service
requires an injected authorizer and an explicit immutable resource context.
"""
from dataclasses import dataclass

from .sql_read_adapter import (
    InvalidIdentifier, ResourceNotFound, ResultLimitExceeded, SqlReadError,
    UnsupportedCellValue, UnsupportedOperation,
)


class AuthorizationRequired(PermissionError):
    pass


class AuthorizationRevoked(AuthorizationRequired):
    pass


class InvalidAccessContext(AuthorizationRequired):
    pass


class AuditUnavailable(SqlReadError):
    """Read results are withheld when the required audit sink is unavailable."""


class ReadProviderFailed(SqlReadError):
    """A provider failed without exposing its internal exception details."""


@dataclass(frozen=True)
class AuthorizedReadContext:
    actor_id: str
    account_id: str
    hosting_id: str
    resource_id: str

    def __post_init__(self):
        if any(not isinstance(v, str) or not v.strip()
               for v in (self.actor_id, self.account_id, self.hosting_id, self.resource_id)):
            raise InvalidAccessContext("incomplete access context")


class DatabaseReadService:
    """Runs bounded reads only after authorization and revalidation."""

    def __init__(self, adapter=None, authorizer=None, *, adapter_factory=None,
                 audit_event=None):
        if adapter is None and not callable(adapter_factory):
            raise ValueError("adapter or adapter factory is required")
        if adapter is not None and callable(adapter_factory):
            raise ValueError("provide either adapter or adapter factory")
        self._adapter = adapter
        self._authorizer = authorizer
        self._adapter_factory = adapter_factory
        self._audit_event = audit_event

    def _audit(self, context, operation, result):
        if self._audit_event is None:
            return
        event = {
            "actor_id": getattr(context, "actor_id", None),
            "account_id": getattr(context, "account_id", None),
            "hosting_id": getattr(context, "hosting_id", None),
            "database_id": getattr(context, "resource_id", None),
            "operation": operation,
            "result": result,
        }
        try:
            self._audit_event(event)
        except Exception:
            # Never return results if the audit sink failed. Suppress backend
            # exception details because they may contain implementation data.
            raise AuditUnavailable("audit unavailable") from None

    def _check(self, context):
        if not isinstance(context, AuthorizedReadContext):
            raise InvalidAccessContext("explicit access context required")
        if not callable(self._authorizer):
            raise AuthorizationRequired("authorizer unavailable")
        try:
            allowed = self._authorizer(context)
        except Exception:
            raise AuthorizationRequired("authorization unavailable") from None
        if allowed is not True:
            raise AuthorizationRequired("access denied")

    def _read(self, context, operation, *args, **kwargs):
        try:
            self._check(context)
        except AuthorizationRequired:
            self._audit(context, operation, "denied")
            raise

        adapter = self._adapter
        owned = self._adapter_factory is not None
        result = None
        failure = None
        try:
            if owned:
                adapter = self._adapter_factory(context)
            if adapter is None:
                raise SqlReadError("provider unavailable")
            result = getattr(adapter, operation)(*args, **kwargs)
        except Exception as exc:
            failure = exc
        finally:
            if owned and adapter is not None:
                try:
                    adapter.close()
                except Exception as exc:
                    if failure is None:
                        failure = exc
        if failure is not None:
            self._audit(context, operation, "failed")
            safe_errors = (
                (InvalidIdentifier, "invalid identifier"),
                (ResourceNotFound, "resource not found"),
                (ResultLimitExceeded, "result limit exceeded"),
                (UnsupportedCellValue, "unsupported cell value"),
                (UnsupportedOperation, "operation unsupported"),
            )
            for error_type, safe_message in safe_errors:
                if isinstance(failure, error_type):
                    raise error_type(safe_message) from None
            raise ReadProviderFailed("read provider failed") from None

        try:
            self._check(context)
        except AuthorizationRequired as exc:
            # Do not return even a partial value after revocation.
            del result
            self._audit(context, operation, "revoked")
            raise AuthorizationRevoked("access changed during read") from exc
        self._audit(context, operation, "success")
        return result

    def list_tables(self, context):
        return self._read(context, "list_tables")

    def describe_table(self, context, table):
        return self._read(context, "describe_table", table)

    def read_page(self, context, table, *, columns=None, offset=0, limit=50):
        return self._read(context, "read_page", table, columns=columns, offset=offset, limit=limit)

    def execute(self, *_args, **_kwargs):
        raise UnsupportedOperation("SQL text and write operations are unsupported")

    insert = execute
    update = execute
    delete = execute
