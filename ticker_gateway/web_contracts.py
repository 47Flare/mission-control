"""Host-facing route and interface contracts; no Flask routes are mounted."""
from typing import Protocol


class CoreRouteAuthorization(Protocol):
    """The host supplies a trusted actor and capability check per request."""
    def authenticated_operator(self, request: object) -> object | None: ...
    def may_manage_gateway(self, actor: object, operation: str) -> bool: ...


class TickerAdminInterface(Protocol):
    """Presentation boundary; implementers receive only authorized projections."""
    def render_triage(self, actor: object, page: int = 1) -> object: ...
    def render_delivery_review(self, actor: object, page: int = 1) -> object: ...
