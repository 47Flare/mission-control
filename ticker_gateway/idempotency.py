"""Stable input identity and transactional ledger contract."""
from typing import Protocol


def source_key_for(mailbox: str, uidvalidity: str, uid: int) -> str:
    """Return the stable source key; message headers are intentionally excluded."""
    import hashlib

    if not isinstance(mailbox, str) or not mailbox.strip():
        raise ValueError('invalid mailbox')
    if not isinstance(uidvalidity, str) or not uidvalidity.strip():
        raise ValueError('invalid UIDVALIDITY')
    if isinstance(uid, bool) or not isinstance(uid, int) or uid <= 0:
        raise ValueError('invalid UID')
    value = f'{mailbox}\0{uidvalidity}\0{uid}'.encode('utf-8')
    return hashlib.sha256(value).hexdigest()


class InboundLedgerTransaction(Protocol):
    """Methods that must share the ticket/message transaction."""
    def reserve_inbound(self, source_key: str, message_id: str | None) -> bool: ...
    def finish_inbound(self, source_key: str, outcome: str, ticket_id: str | None) -> None: ...
