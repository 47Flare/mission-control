"""Authorization-gated service for the synthetic SQL reader.

Authentication and permission decisions belong to the caller/Core. The service
requires an injected authorizer and an explicit immutable resource context.
"""
from dataclasses import dataclass

from sql_read_adapter import UnsupportedOperation


class AuthorizationRequired(PermissionError):
    pass


class AuthorizationRevoked(AuthorizationRequired):
    pass


class InvalidAccessContext(AuthorizationRequired):
    pass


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

    def __init__(self, adapter, authorizer):
        if adapter is None:
            raise ValueError("adapter is required")
        self._adapter = adapter
        self._authorizer = authorizer

    def _check(self, context):
        if not isinstance(context, AuthorizedReadContext):
            raise InvalidAccessContext("explicit access context required")
        if not callable(self._authorizer):
            raise AuthorizationRequired("authorizer unavailable")
        try:
            allowed = self._authorizer(context)
        except Exception as exc:
            raise AuthorizationRequired("authorization unavailable") from exc
        if allowed is not True:
            raise AuthorizationRequired("access denied")

    def _read(self, context, operation, *args, **kwargs):
        self._check(context)
        result = getattr(self._adapter, operation)(*args, **kwargs)
        try:
            self._check(context)
        except AuthorizationRequired as exc:
            # Do not return even a partial value after revocation.
            del result
            raise AuthorizationRevoked("access changed during read") from exc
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
