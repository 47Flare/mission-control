"""Host capability contract for account-scoped hosting reads."""
from collections.abc import Mapping, Sequence
from typing import Protocol


HostingRecord = Mapping[str, object]


class HostingReadPort(Protocol):
    """Trusted host adapter; account scope is always resolved server-side.

    Implementations must derive the current account from the authenticated Core
    context on every invocation. The route's hosting ID is only a lookup key;
    it is never an account selector. Missing and unowned records both return
    ``None``. Implementations must revalidate access after any inventory read.
    """

    def list_for_current_account(self) -> Sequence[HostingRecord]: ...

    def get_for_current_account(self, hosting_id: str) -> HostingRecord | None: ...
