"""Ports to Core, Support Center, Maily and durable storage.

Implementations are trusted application dependencies. No identity, permission,
mailbox credential or transport is created by this package.
"""
from typing import ContextManager, Protocol, Sequence

from .audit import AuditWriter
from .idempotency import InboundLedgerTransaction
from .models import AuthenticatedIdentity, InboundEnvelope, OutboundMessage, ParsedEmail, TicketMatch
from .queue import OutboundQueueTransaction


class GatewayUnitOfWork(InboundLedgerTransaction, OutboundQueueTransaction, AuditWriter, Protocol):
    """One SQLite transaction covering source reservation and domain changes."""
    def place_in_triage(self, source_key: str, parsed: ParsedEmail | None,
                        reason: str, raw_sha256: str) -> None: ...


class GatewayStorePort(Protocol):
    def transaction(self) -> ContextManager[GatewayUnitOfWork]: ...
    def pending_outbound(self, uow: GatewayUnitOfWork) -> Sequence[OutboundMessage]: ...


class CoreAuthorizationPort(Protocol):
    """Core owns authenticated identity and rechecks authorization in the UoW."""
    def authenticate_inbound(self, parsed: ParsedEmail, envelope: InboundEnvelope,
                             uow: GatewayUnitOfWork) -> AuthenticatedIdentity | None: ...
    def may_open_ticket(self, identity: AuthenticatedIdentity, uow: GatewayUnitOfWork) -> bool: ...
    def may_reply_to_ticket(self, identity: AuthenticatedIdentity, ticket_id: str,
                            owner_account_id: str, uow: GatewayUnitOfWork) -> bool: ...
    def may_send_to_recipient(self, ticket_id: str, account_id: str, recipient: str,
                              author_kind: str, uow: GatewayUnitOfWork) -> bool: ...
    def may_reconcile_delivery(self, administrator: str, attempt_id: str,
                               uow: GatewayUnitOfWork) -> bool: ...


class SupportCenterPort(Protocol):
    """Writes must use the caller's UoW; the adapter preserves Support semantics."""
    def find_ticket_matches(self, parsed: ParsedEmail, uow: GatewayUnitOfWork) -> Sequence[TicketMatch]: ...
    def create_ticket_from_email(self, identity: AuthenticatedIdentity, parsed: ParsedEmail,
                                 uow: GatewayUnitOfWork) -> tuple[str, str]: ...
    def append_inbound_message(self, ticket_id: str, identity: AuthenticatedIdentity,
                               parsed: ParsedEmail, origin: InboundEnvelope,
                               uow: GatewayUnitOfWork) -> None: ...
    def public_reply_for_delivery(self, message_id: str,
                                  uow: GatewayUnitOfWork) -> OutboundMessage | None: ...


class MailServicePort(Protocol):
    """Maily owns sender identities, mailbox configuration and delivery credentials."""
    def sender_identity_for(self, account_id: str, purpose: str,
                            uow: GatewayUnitOfWork) -> str | None: ...
    def submit(self, message: OutboundMessage, attempt_id: str) -> str: ...


class InboundTransportPort(Protocol):
    """Future transport adapter; credentials and mailbox lifecycle stay in Maily."""
    def fetch_page(self, mailbox: str, uidvalidity: str | None,
                   after_uid: int, limit: int) -> Sequence[InboundEnvelope]: ...
