"""Host capability contract for account-scoped hosting reads."""
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol


HostingRecord = Mapping[str, object]


@dataclass(frozen=True)
class HostingReadScope:
    """Immutable Core-derived authorization context for one request.

    The scope is captured by the plugin from authenticated Core services. It
    must never be built from account identifiers submitted by the caller.
    Providers must use the owner account to constrain every returned record
    and must not substitute another account when a scope is stale. The
    plugin re-resolves identity and scope and reauthorizes after each provider
    call. If authorization changes during a read, the result is discarded
    before rendering; this cannot revoke bytes after an HTTP response starts.
    """

    subject_id: str
    owner_account_id: str
    access_account_id: str
    delegated: bool
    hosting_owner_account_id: str | None = None


class HostingReadPort(Protocol):
    """Trusted host adapter; account scope is always resolved server-side.

    Implementations must derive the current account from the authenticated Core
    context on every invocation. The route's hosting ID is only a lookup key;
    it is never an account selector. Missing and unowned records both return
    ``None``. Implementations must revalidate access after any inventory read.
    """

    def list_for_current_account(self, scope: HostingReadScope) -> Sequence[HostingRecord]:
        """Return records owned by the captured scope, never caller-selected IDs."""
        ...

    def get_for_current_account(self, scope: HostingReadScope,
                                hosting_id: str) -> HostingRecord | None:
        """Resolve only within the captured scope; missing/foreign returns None."""
        ...
