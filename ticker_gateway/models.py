"""Immutable domain values shared by the Ticker ports and application service."""
from dataclasses import dataclass
from enum import Enum
import hashlib


class DeliveryState(str, Enum):
    PENDING = 'pending'
    SENT = 'sent'
    FAILED = 'failed'
    UNCERTAIN = 'uncertain'


class QueueState(str, Enum):
    PENDING = 'pending'
    PROCESSING = 'processing'
    COMPLETED = 'completed'
    FAILED = 'failed'
    UNCERTAIN = 'uncertain'


class SubmissionResult(str, Enum):
    ACCEPTED = 'accepted'
    REJECTED = 'rejected'
    UNKNOWN = 'unknown'


@dataclass(frozen=True)
class EmailOrigin:
    """Stable source identity; Message-ID is deliberately not part of the key."""
    mailbox: str
    uidvalidity: str
    uid: int

    def __post_init__(self):
        if not self.mailbox.strip() or not self.uidvalidity.strip() or self.uid <= 0:
            raise ValueError('invalid mailbox origin')

    @property
    def source_key(self):
        stable = f'{self.mailbox}\0{self.uidvalidity}\0{self.uid}'.encode('utf-8')
        return hashlib.sha256(stable).hexdigest()


@dataclass(frozen=True)
class AttachmentDescriptor:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass(frozen=True)
class ParsedEmail:
    sender: str
    recipients: tuple[str, ...]
    subject: str
    text: str
    message_id: str | None
    in_reply_to: str | None
    references: tuple[str, ...]
    auto_submitted: bool
    attachments: tuple[AttachmentDescriptor, ...]


@dataclass(frozen=True)
class InboundEnvelope:
    origin: EmailOrigin
    raw: bytes
    authentication_evidence: object = None


@dataclass(frozen=True)
class AuthenticatedIdentity:
    user_id: str
    email: str
    account_id: str


@dataclass(frozen=True)
class TicketMatch:
    ticket_id: str
    owner_account_id: str
    method: str  # "message_thread" or "public_number"; the latter is never sufficient alone.


@dataclass(frozen=True)
class OutboundMessage:
    outbox_id: str
    idempotency_key: str
    ticket_id: str
    account_id: str
    author_kind: str
    recipient: str
    sender_identity: str
    subject: str
    body: str
    message_id: str
    in_reply_to: str | None
    references: tuple[str, ...]
    public_ticket_number: str


@dataclass(frozen=True)
class IngestResult:
    status: str  # "duplicate", "triage", "associated", "created"
    source_key: str
    ticket_id: str | None = None
    public_ticket_number: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class DeliveryAttempt:
    attempt_id: str
    message: OutboundMessage
