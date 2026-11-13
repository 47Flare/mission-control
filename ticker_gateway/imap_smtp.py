"""Vendor-neutral IMAP ingestion and SMTP submission adapters.

Credentials and endpoints are injected; this module never reads environment,
files, Core tables, Stalwart APIs, or another plugin's state.
"""
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import make_msgid
import imaplib
import smtplib
import ssl
from typing import Protocol

from .models import EmailOrigin, InboundEnvelope, SubmissionResult


@dataclass(frozen=True)
class IMAPSettings:
    host: str
    username: str
    password: str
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
    password: str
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
            for raw_uid in ids[:int(limit)]:
                uid = int(raw_uid)
                if uid <= cursor: continue
                typ, fetched = conn.uid('fetch', str(uid), '(RFC822)')
                if typ != 'OK': raise OSError('imap_fetch_failed')
                raw = next((item[1] for item in fetched if isinstance(item, tuple) and isinstance(item[1], bytes)), None)
                if raw is not None:
                    envelopes.append(InboundEnvelope(EmailOrigin(mailbox, current_validity, uid), raw))
            return tuple(envelopes)
        finally:
            try: conn.logout()
            except Exception: pass

    def poll_once(self, repository, identity_resolver, limit=50):
        uidvalidity, last_uid = repository.cursor(self.settings.mailbox)
        page = self.fetch_page(self.settings.mailbox, uidvalidity, last_uid, limit)
        from .parsing import parse_email
        outcomes = []
        for envelope in page:
            try:
                parsed = parse_email(envelope.raw)
                identity = identity_resolver(parsed, envelope)
                if identity is None:
                    repository.reserve_email_origin(envelope.origin.source_key)
                    repository.complete_email_origin(envelope.origin.source_key, 'triage')
                    outcomes.append({'status': 'triage', 'reason': 'identity_unverified'})
                else:
                    from .tickets import TicketActor
                    outcomes.append(repository.ticket_service.inbound(
                        TicketActor(identity.user_id, identity.account_id), parsed, envelope))
            except Exception:
                outcomes.append({'status': 'failed'})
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
