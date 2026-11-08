"""Public service facade for bounded, authorization-gated SQL reads."""
from .database_read_service import (
    AuthorizedReadContext, AuthorizationRequired, AuthorizationRevoked,
    DatabaseReadService,
)
from .queries import ReadPageRequest


class SqlReadService(DatabaseReadService):
    """Typed plugin-facing wrapper around the single existing read service."""

    def read_page_request(self, context, request):
        if not isinstance(request, ReadPageRequest):
            raise TypeError("structured ReadPageRequest required")
        return self.read_page(context, request.table, columns=request.columns,
                              offset=request.offset, limit=request.limit)


__all__ = [
    "AuthorizedReadContext", "AuthorizationRequired", "AuthorizationRevoked",
    "DatabaseReadService", "SqlReadService",
]
