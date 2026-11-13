"""Plain text email templates. Internal notes are never valid input."""
from dataclasses import dataclass


@dataclass(frozen=True)
class RenderedEmail:
    subject: str
    body: str
    in_reply_to: str | None
    references: tuple[str, ...]


def _safe_text(value, maximum):
    value = str(value or '').replace('\x00','').strip()
    return value[:maximum]


def ticket_confirmation(ticket, customer_name=''):
    subject = f'[47FL-{ticket.number:06d}] { _safe_text(ticket.subject,180) }'
    greeting = f'Hello {_safe_text(customer_name,100)},\n\n' if customer_name else 'Hello,\n\n'
    body = (greeting + f'We received your support request 47FL-{ticket.number:06d}.\n'
            'A member of our team will reply as soon as possible.\n\n'
            f'Subject: {_safe_text(ticket.subject,180)}\n')
    return RenderedEmail(subject,body,None,())


def public_reply(ticket, message, previous_message_ids=()):
    if getattr(message,'internal',False):
        raise PermissionError('internal_note_not_emailable')
    previous=tuple(item for item in previous_message_ids if isinstance(item,str) and item.startswith('<') and item.endswith('>'))[-100:]
    return RenderedEmail(f'Re: [47FL-{ticket.number:06d}] {_safe_text(ticket.subject,180)}',
                         _safe_text(message.body,6000),message.in_reply_to or (previous[-1] if previous else None),previous)
