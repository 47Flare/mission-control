"""Vendor-neutral IMAP ingestion and SMTP submission adapters.

Credentials and endpoints are injected; this module never reads environment,
files, Core tables, Stalwart APIs, or another plugin's state.
"""
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import make_msgid
import imaplib
import smtplib
import ssl
import re
from typing import Protocol

from .models import EmailOrigin, InboundEnvelope, SubmissionResult
from .parsing import MAX_RAW_BYTES


@dataclass(frozen=True)
class IMAPSettings:
    host: str
    username: str
    password: str = field(repr=False)
    mailbox: str = 'INBOX'
    port: int = 993
    tls_mode: str = 'implicit_tls'
    timeout: float = 20.0

    def __post_init__(self):
        if not self.host or not self.username or not self.password or not self.mailbox:
            raise ValueError('incomplete_imap_configuration')
        if not 1 <= self.port <= 65535 or self.tls_mode not in ('implicit_tls', 'starttls'):
            raise ValueError('invalid_imap_configuration')
        if self.timeout <= 0 or self.timeout > 120:
            raise ValueError('invalid_imap_timeout')


@dataclass(frozen=True)
class SMTPSettings:
    host: str
    username: str
    password: str = field(repr=False)
    sender: str
    sender_name: str = '47Flare Support'
    port: int = 465
    tls_mode: str = 'implicit_tls'
    timeout: float = 20.0

    def __post_init__(self):
        if not all((self.host, self.username, self.password, self.sender)):
            raise ValueError('incomplete_smtp_configuration')
        if not 1 <= self.port <= 65535 or self.tls_mode not in ('implicit_tls', 'starttls'):
            raise ValueError('invalid_smtp_configuration')
        if self.timeout <= 0 or self.timeout > 120:
            raise ValueError('invalid_smtp_timeout')


class IMAPClient(Protocol):
    def login(self, user, password): ...
    def select(self, mailbox, readonly=True): ...
    def uid(self, command, *args): ...
    def logout(self): ...


class IMAPTransport:
    """Fetch bounded new messages using mailbox UIDVALIDITY and UID cursor."""
    def __init__(self, settings: IMAPSettings, client_factory=None, ssl_context=None):
        self.settings = settings
        self.client_factory = client_factory
        self.ssl_context = ssl_context or ssl.create_default_context()

    def _connect(self):
        factory = self.client_factory
        if factory is None:
            factory = imaplib.IMAP4_SSL if self.settings.tls_mode == 'implicit_tls' else imaplib.IMAP4
        conn = factory(self.settings.host, self.settings.port, timeout=self.settings.timeout) if self.settings.tls_mode == 'implicit_tls' else factory(self.settings.host, self.settings.port, timeout=self.settings.timeout)
        if self.settings.tls_mode == 'starttls':
            conn.starttls(ssl_context=self.ssl_context)
        conn.login(self.settings.username, self.settings.password)
        return conn

    def fetch_page(self, mailbox, uidvalidity, after_uid, limit):
        return self.fetch_page_with_cursor(mailbox,uidvalidity,after_uid,limit)[1]

    def fetch_page_with_cursor(self, mailbox, uidvalidity, after_uid, limit):
        if mailbox != self.settings.mailbox or not 1 <= int(limit) <= 100 or int(after_uid) < 0:
            raise ValueError('invalid_imap_cursor')
        conn = self._connect()
        try:
            typ, _ = conn.select(mailbox, readonly=True)
            if typ != 'OK': raise OSError('imap_select_failed')
            typ, data = conn.response('UIDVALIDITY')
            current_validity = str(data[0].decode() if data and isinstance(data[0], bytes) else (data[0] if data else ''))
            if not current_validity.isdigit(): raise OSError('imap_uidvalidity_unavailable')
            cursor = 0 if uidvalidity != current_validity else int(after_uid)
            typ, payload = conn.uid('search', None, f'UID {cursor + 1}:*')
            if typ != 'OK': raise OSError('imap_search_failed')
            ids = payload[0].split() if payload and payload[0] else []
            envelopes = []
            for raw_uid in ids:
                uid = int(raw_uid)
                if uid <= cursor: continue
                if len(envelopes) >= int(limit): break
                typ,size_data=conn.uid('fetch',str(uid),'(RFC822.SIZE)')
                size_text=b' '.join(item for item in (size_data or []) if isinstance(item,bytes))
                match=re.search(rb'RFC822\.SIZE\s+(\d+)',size_text,re.I)
                if typ=='OK' and match and int(match.group(1))>MAX_RAW_BYTES:
                    envelopes.append(InboundEnvelope(EmailOrigin(mailbox,current_validity,uid),b'oversized-message'))
                    continue
                typ, fetched = conn.uid('fetch', str(uid), '(BODY.PEEK[]<0.4194305>)')
                if typ != 'OK': raise OSError('imap_fetch_failed')
                raw = next((item[1] for item in fetched if isinstance(item, tuple) and isinstance(item[1], bytes)), None)
                if raw is not None:
                    envelopes.append(InboundEnvelope(EmailOrigin(mailbox, current_validity, uid), raw))
            return current_validity,tuple(envelopes)
        finally:
            try: conn.logout()
            except Exception: pass

    def poll_once(self, repository, ticket_service, identity_resolver, limit=50):
        previous_validity, last_uid = repository.cursor(self.settings.mailbox)
        uidvalidity, page = self.fetch_page_with_cursor(self.settings.mailbox, previous_validity, last_uid, limit)
        if previous_validity != uidvalidity:
            last_uid=0
            repository.advance_cursor(self.settings.mailbox,uidvalidity,0)
        from .parsing import parse_email
        outcomes = []
        for envelope in page:
            try:
                try:
                    parsed = parse_email(envelope.raw)
                except ValueError:
                    repository.place_in_triage(envelope,None,'malformed_message')
                    outcomes.append({'status':'triage','reason':'malformed_message'})
                    repository.advance_cursor(self.settings.mailbox,envelope.origin.uidvalidity,envelope.origin.uid)
                    continue
                identity = identity_resolver(parsed, envelope)
                if identity is None:
                    ticket_service.inbound_unverified(parsed,envelope,'identity_unverified')
                    outcome={'status':'triage','reason':'identity_unverified'}
                else:
                    from .tickets import TicketActor
                    outcome=ticket_service.inbound(TicketActor(identity.user_id, identity.account_id),parsed,envelope)
                outcomes.append(outcome)
            except Exception:
                # Do not advance past a transient failure: next poll replays this UID.
                break
            repository.advance_cursor(self.settings.mailbox, envelope.origin.uidvalidity, envelope.origin.uid)
        return tuple(outcomes)


class SMTPTransport:
    """SMTP submission adapter; accepted means server acceptance only."""
    def __init__(self, settings: SMTPSettings, client_factory=None, ssl_context=None):
        self.settings = settings
        self.client_factory = client_factory
        self.ssl_context = ssl_context or ssl.create_default_context()

    def submit(self, message, attempt_id):
        email = EmailMessage()
        email['From'] = f'{self.settings.sender_name} <{self.settings.sender}>'
        email['To'] = message.recipient
        email['Subject'] = message.subject
        email['Message-ID'] = message.message_id or make_msgid()
        if message.in_reply_to:
            email['In-Reply-To'] = message.in_reply_to
        if message.references:
            email['References'] = ' '.join(message.references)
        email.set_content(message.body)
        factory = self.client_factory
        implicit = self.settings.tls_mode == 'implicit_tls'
        if factory is None:
            factory = smtplib.SMTP_SSL if implicit else smtplib.SMTP
        conn = factory(self.settings.host, self.settings.port, timeout=self.settings.timeout,
                       context=self.ssl_context) if implicit else factory(self.settings.host, self.settings.port, timeout=self.settings.timeout)
        try:
            if not implicit:
                conn.ehlo()
                conn.starttls(context=self.ssl_context)
                conn.ehlo()
            conn.login(self.settings.username, self.settings.password)
            rejected = conn.send_message(email)
            return SubmissionResult.REJECTED if rejected else SubmissionResult.ACCEPTED
        except (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPDataError) as exc:
            if isinstance(exc, smtplib.SMTPDataError) and exc.smtp_code < 500:
                return SubmissionResult.UNKNOWN
            return SubmissionResult.REJECTED
        except Exception:
            # A connection loss after DATA can leave the remote result unknowable.
            return SubmissionResult.UNKNOWN
        finally:
            try: conn.quit()
            except Exception: pass
