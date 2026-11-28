"""Core-owned transactional mail over the existing Stalwart SMTP endpoint.

This module is deliberately independent of optional plugins. The SMTP
credential is supplied by the service environment and is never logged.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr
import os
from pathlib import Path
import re
import smtplib
import socket
import ssl
from urllib.parse import quote, urlsplit
from uuid import uuid4

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape


SUPPORT_ADDRESS = "support@47flare.com"
# `mx.47flare.com` is intentionally mapped to the private WireGuard address
# inside the Core container for service-to-service mail APIs. SMTP is exposed
# on the public MX endpoint and has its own DNS name so outbound mail does not
# depend on the private route.
SMTP_HOST = "smtp.47flare.com"
SMTP_PORT = 465
PUBLIC_BASE_URL = "https://mc.47flare.com"
EMAIL_TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "templates" / "emails"
_EMAIL_TEMPLATES = Environment(
    loader=FileSystemLoader(str(EMAIL_TEMPLATE_DIR)),
    autoescape=select_autoescape(("html",)),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)
_INVITE_SUBJECTS = {
    "pt": {False: "Ativa o teu acesso ao 47Flare Mission Control",
           True: "Novo link de ativação — 47Flare Mission Control"},
    "en": {False: "Activate your 47Flare Mission Control access",
           True: "New activation link — 47Flare Mission Control"},
}
_RESET_SUBJECTS = {
    "pt": "Ligação para repor a password — 47Flare Mission Control",
    "en": "Password reset link — 47Flare Mission Control",
}


def _validated_public_origin(value):
    if not isinstance(value, str) or not value or "\r" in value or "\n" in value:
        return None
    try:
        parsed = urlsplit(value.strip())
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.port not in (None, 443)
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                or parsed.hostname != parsed.hostname.lower()):
            return None
        return "https://" + parsed.hostname
    except ValueError:
        return None


def _human_expiry(value, language):
    try:
        expires = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        formatted = expires.astimezone(timezone.utc).strftime(
            "%d/%m/%Y %H:%M UTC" if language == "pt" else "%Y-%m-%d %H:%M UTC")
        return formatted
    except (AttributeError, TypeError, ValueError):
        return "48 horas" if language == "pt" else "48 hours"


@dataclass(frozen=True)
class MailSubmission:
    state: str
    error_code: str | None = None


@dataclass(frozen=True)
class SMTPAuthCheck:
    state: str
    error_code: str | None = None


@dataclass(frozen=True)
class NotificationSubmission:
    state: str
    error_code: str | None = None


class CoreTransactionalMailer:
    """Small Core transport for operational mail; does not import plugin code."""

    def __init__(self, password: str = "", *, username: str = SUPPORT_ADDRESS,
                 smtp_factory=None, timeout: float = 12.0,
                 public_origin: str = PUBLIC_BASE_URL):
        self._password = password if isinstance(password, str) else ""
        self._username = username
        self._smtp_factory = smtp_factory
        self.timeout = timeout
        self.public_origin = _validated_public_origin(public_origin) or PUBLIC_BASE_URL

    @classmethod
    def from_environment(cls):
        configured_origin = (os.environ.get("FLAREBO_PASSWORD_RESET_BASE_URL", "")
                             or ("https://" + os.environ.get(
                                 "FLAREBO_STANDALONE_PUBLIC_HOST", "").strip().lower()))
        return cls(os.environ.get("FLAREBO_SMTP_PASSWORD", ""),
                   username=os.environ.get("FLAREBO_SMTP_USERNAME", SUPPORT_ADDRESS),
                   public_origin=_validated_public_origin(configured_origin) or PUBLIC_BASE_URL)

    @property
    def configured(self) -> bool:
        return bool(self._password and self._username == SUPPORT_ADDRESS)

    def send_activation_invite(self, *, recipient: str, display_name: str,
                               token: str, expires_at: str, language: str = "pt",
                               resend: bool = False) -> MailSubmission:
        if not self.configured:
            return MailSubmission("unavailable", "smtp_not_configured")
        if (not isinstance(recipient, str) or not recipient or len(recipient) > 254
                or "\n" in recipient or "\r" in recipient
                or not isinstance(display_name, str) or len(display_name) > 160
                or "\n" in display_name or "\r" in display_name
                or not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token)
                or not isinstance(language, str) or language not in {"pt", "en"}
                or type(resend) is not bool):
            return MailSubmission("failed", "message_invalid")
        link = (f"{self.public_origin}/dashboard/activate?lang={language}#"
                f"{quote(token, safe='')}")
        html_body, text_body = self._render_email(
            "client_invitation", language, display_name=display_name,
            action_url=link, logo_url=f"{self.public_origin}/static/47flare-mark.svg",
            expires_at=_human_expiry(expires_at, language), resend=resend)
        message = EmailMessage()
        message["From"] = formataddr(("47Flare Mission Control", SUPPORT_ADDRESS))
        message["To"] = recipient
        message["Subject"] = _INVITE_SUBJECTS[language][resend]
        message["Date"] = datetime.now(timezone.utc)
        message["Message-ID"] = f"<activation-{uuid4().hex}@core.47flare.com>"
        message.set_content(text_body)
        message.add_alternative(html_body, subtype="html")
        return self.submit(message)

    def send_password_reset(self, *, recipient: str, reset_url: str,
                            language: str = "pt") -> MailSubmission:
        """Send a short-lived local-password reset link, never the password."""
        if not self.configured:
            return MailSubmission("unavailable", "smtp_not_configured")
        if (not isinstance(recipient, str) or not recipient or len(recipient) > 254
                or "\n" in recipient or "\r" in recipient
                or not isinstance(reset_url, str) or len(reset_url) > 2048
                or "\n" in reset_url or "\r" in reset_url):
            return MailSubmission("failed", "message_invalid")
        if not isinstance(language, str) or language not in {"pt", "en"}:
            return MailSubmission("failed", "message_invalid")
        try:
            parsed = urlsplit(reset_url)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                    or parsed.password or parsed.port not in (None, 443)
                    or parsed.path != "/dashboard/reset-password"
                    or not parsed.fragment.startswith("token=")):
                return MailSubmission("failed", "reset_url_invalid")
        except ValueError:
            return MailSubmission("failed", "reset_url_invalid")
        html_body, text_body = self._render_email(
            "password_reset", language, action_url=reset_url,
            logo_url=f"{self.public_origin}/static/47flare-mark.svg",
            expires_in="30 minutos" if language == "pt" else "30 minutes")
        message = EmailMessage()
        message["From"] = formataddr(("47Flare Mission Control", SUPPORT_ADDRESS))
        message["To"] = recipient
        message["Subject"] = _RESET_SUBJECTS[language]
        message["Date"] = datetime.now(timezone.utc)
        message["Message-ID"] = f"<password-reset-{uuid4().hex}@core.47flare.com>"
        message.set_content(text_body)
        message.add_alternative(html_body, subtype="html")
        return self.submit(message)

    @staticmethod
    def _render_email(template_name, language, **values):
        stem = f"{template_name}_{language}"
        return (_EMAIL_TEMPLATES.get_template(stem + ".html").render(**values),
                _EMAIL_TEMPLATES.get_template(stem + ".txt").render(**values))

    def send_notification(self, *, recipient: str, title: str, summary: str,
                          notification_id: str) -> NotificationSubmission:
        """Send a text-only, deterministic-ID notification over validated TLS."""
        if not self.configured:
            return NotificationSubmission("temporary", "smtp_not_configured")
        if (not isinstance(recipient, str) or not recipient or len(recipient) > 254
                or "\n" in recipient or "\r" in recipient
                or not isinstance(title, str) or not title.strip() or len(title) > 160
                or "\n" in title or "\r" in title
                or not isinstance(summary, str) or len(summary) > 4096
                or not isinstance(notification_id, str)
                or not re.fullmatch(r"[a-f0-9]{32}", notification_id)):
            return NotificationSubmission("permanent", "message_invalid")
        message = EmailMessage()
        message["From"] = formataddr(("47Flare Mission Control", SUPPORT_ADDRESS))
        message["To"] = recipient
        message["Subject"] = title[:160]
        message["Date"] = datetime.now(timezone.utc)
        message["Message-ID"] = f"<atlas-notify-{notification_id}@core.47flare.com>"
        message.set_content((title.strip() + "\n\n" + summary.strip() +
                             "\n\n47Flare Mission Control"))
        factory = self._smtp_factory or smtplib.SMTP_SSL
        client = None
        submission_started = False
        try:
            client = factory(SMTP_HOST, SMTP_PORT, timeout=self.timeout,
                             context=ssl.create_default_context())
            client.ehlo()
            client.login(self._username, self._password)
            submission_started = True
            refused = client.send_message(message, from_addr=SUPPORT_ADDRESS,
                                          to_addrs=[recipient])
            if refused:
                return NotificationSubmission("permanent", "smtp_recipient_rejected")
            return NotificationSubmission("accepted")
        except smtplib.SMTPAuthenticationError:
            return NotificationSubmission("permanent", "smtp_auth_rejected")
        except smtplib.SMTPRecipientsRefused:
            return NotificationSubmission("permanent", "smtp_recipient_rejected")
        except smtplib.SMTPResponseException as exc:
            state = "temporary" if 400 <= int(getattr(exc, "smtp_code", 0)) < 500 else "permanent"
            return NotificationSubmission(state, "smtp_temporary" if state == "temporary" else "smtp_rejected")
        except (smtplib.SMTPServerDisconnected, socket.timeout, TimeoutError,
                OSError, ssl.SSLError, smtplib.SMTPException):
            return NotificationSubmission("uncertain" if submission_started else "temporary",
                                          "smtp_result_uncertain" if submission_started else "smtp_connection_failed")
        except Exception:
            return NotificationSubmission("uncertain" if submission_started else "temporary",
                                          "smtp_result_uncertain" if submission_started else "smtp_connection_failed")
        finally:
            if client is not None:
                try:
                    client.quit()
                except Exception:
                    pass

    def verify_authentication(self) -> SMTPAuthCheck:
        """Authenticate to Stalwart over validated TLS without submitting mail."""
        if not self.configured:
            return SMTPAuthCheck("unavailable", "smtp_not_configured")
        factory = self._smtp_factory or smtplib.SMTP_SSL
        client = None
        try:
            client = factory(SMTP_HOST, SMTP_PORT, timeout=self.timeout,
                             context=ssl.create_default_context())
            client.ehlo()
            client.login(self._username, self._password)
            return SMTPAuthCheck("authenticated")
        except smtplib.SMTPAuthenticationError:
            return SMTPAuthCheck("failed", "smtp_auth_rejected")
        except (smtplib.SMTPException, OSError, socket.timeout, TimeoutError, ssl.SSLError):
            return SMTPAuthCheck("unavailable", "smtp_connection_failed")
        except Exception:
            return SMTPAuthCheck("unavailable", "smtp_connection_failed")
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

    def submit(self, message: EmailMessage) -> MailSubmission:
        """Submit one message; SMTP acceptance is not treated as delivery proof."""
        if not self.configured:
            return MailSubmission("unavailable", "smtp_not_configured")
        factory = self._smtp_factory or smtplib.SMTP_SSL
        client = None
        try:
            client = factory(SMTP_HOST, SMTP_PORT, timeout=self.timeout,
                             context=ssl.create_default_context())
            client.ehlo()
            client.login(self._username, self._password)
            refused = client.send_message(message, from_addr=SUPPORT_ADDRESS,
                                          to_addrs=[message["To"]])
            if refused:
                return MailSubmission("failed", "smtp_recipient_rejected")
            return MailSubmission("sent", None)
        except (smtplib.SMTPAuthenticationError, smtplib.SMTPRecipientsRefused,
                smtplib.SMTPSenderRefused, smtplib.SMTPDataError):
            return MailSubmission("failed", "smtp_rejected")
        except (smtplib.SMTPServerDisconnected, socket.timeout, TimeoutError,
                OSError, ssl.SSLError, smtplib.SMTPException):
            # A disconnect after DATA may mean the server accepted the mail.
            # Never retry automatically when the submission result is unknown.
            return MailSubmission("uncertain", "smtp_result_uncertain")
        except Exception:
            return MailSubmission("uncertain", "smtp_result_uncertain")
        finally:
            if client is not None:
                try:
                    client.quit()
                except Exception:
                    pass
