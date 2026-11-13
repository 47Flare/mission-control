"""Bounded MIME normalization. No disk writes and no network or auth decisions."""
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
import hashlib
import re

from .models import AttachmentDescriptor, ParsedEmail

MAX_RAW_BYTES = 4 * 1024 * 1024
MAX_BODY_CHARS = 60_000
MAX_ATTACHMENTS = 16
MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024
_SCRIPT_STYLE = re.compile(r'<(script|style|iframe|object)\b[^>]*>.*?</\1\s*>', re.I | re.S)
_TAGS = re.compile(r'<[^>]{0,2048}>')
_MSG_ID = re.compile(r'<[^<>\s]{1,250}>')


class MalformedEmail(ValueError):
    """Safe-to-triage parse rejection; message body is not included in the error."""


def _header(message, name, limit=2000):
    value = str(message.get(name, '')).strip()
    return value[:limit] or None


def parse_email(raw: bytes) -> ParsedEmail:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_RAW_BYTES:
        raise MalformedEmail('invalid_message_size')
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw, headersonly=False)
    except Exception as exc:
        raise MalformedEmail('mime_parse_error') from exc
    if not message.keys() or message.defects:
        raise MalformedEmail('malformed_headers_or_mime')
    from_headers = message.get_all('From', [])
    parsed_senders = getaddresses([str(value) for value in from_headers])
    senders = [address.strip().casefold() for _name, address in parsed_senders if address.strip()]
    if len(from_headers) != 1 or len(senders) != 1 or '@' not in senders[0]:
        raise MalformedEmail('ambiguous_or_missing_sender')
    to_values = message.get_all('To', []) + message.get_all('Cc', [])
    recipients = tuple(address.strip().casefold() for _name, address in getaddresses(to_values) if address.strip())
    if len(recipients) > 100:
        raise MalformedEmail('too_many_recipients')
    plain_parts, html_parts, attachments = [], [], []
    for part in message.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        content_type = part.get_content_type().lower()
        if disposition == 'attachment' or (part.get_filename() and content_type not in ('text/plain', 'text/html')):
            if len(attachments) >= MAX_ATTACHMENTS:
                raise MalformedEmail('too_many_attachments')
            payload = part.get_payload(decode=True) or b''
            if len(payload) > MAX_ATTACHMENT_BYTES:
                raise MalformedEmail('attachment_too_large')
            filename = (part.get_filename() or 'attachment.bin').replace('\\', '/').split('/')[-1][:180]
            attachments.append(AttachmentDescriptor(filename or 'attachment.bin', content_type,
                                                     len(payload), hashlib.sha256(payload).hexdigest()))
            continue
        if content_type not in ('text/plain', 'text/html'):
            continue
        try:
            body = part.get_content()
        except (LookupError, UnicodeError, AttributeError):
            continue
        if not isinstance(body, str):
            continue
        if content_type == 'text/plain':
            plain_parts.append(body)
        else:
            safe_text = _SCRIPT_STYLE.sub(' ', body)
            html_parts.append(_TAGS.sub(' ', safe_text))
    text = '\n'.join(plain_parts).strip()
    if not text and html_parts:
        text = ' '.join(' '.join('\n'.join(html_parts).split()).split())
    text = text[:MAX_BODY_CHARS]
    auto_header = (_header(message, 'Auto-Submitted') or 'no').casefold()
    precedence = (_header(message, 'Precedence') or '').casefold()
    content_type = message.get_content_type().casefold()
    subject = (_header(message, 'Subject', 500) or '').casefold()
    auto_submitted = (auto_header != 'no' or precedence in {'bulk', 'list', 'junk'} or
                      any(_header(message, name) for name in ('X-Autoreply', 'X-Autorespond', 'X-Loop',
                          'List-Id','X-Failed-Recipients','X-Auto-Response-Suppress')) or
                      content_type in ('message/delivery-status','multipart/report') or
                      subject.startswith(('auto:', 'automatic reply', 'undeliverable:', 'delivery status notification')))
    references = tuple(_MSG_ID.findall(_header(message, 'References') or ''))[:100]
    message_id = _header(message, 'Message-ID')
    if message_id and not _MSG_ID.fullmatch(message_id):
        message_id = None
    in_reply_to = _header(message, 'In-Reply-To')
    if in_reply_to and not _MSG_ID.fullmatch(in_reply_to):
        in_reply_to = None
    return ParsedEmail(senders[0], recipients, (_header(message, 'Subject', 500) or ''), text,
                       message_id, in_reply_to, references, bool(auto_submitted), tuple(attachments))
