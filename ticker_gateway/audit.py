"""Public audit sink contract; persistence belongs to the host transaction."""
from typing import Protocol


class AuditWriter(Protocol):
    def audit(self, action: str, reference: str, detail: str) -> None: ...
