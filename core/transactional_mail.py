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
import re
import smtplib
import socket
import ssl
from urllib.parse import urlsplit
from uuid import uuid4


SUPPORT_ADDRESS = "support@47flare.com"
# `mx.47flare.com` is intentionally mapped to the private WireGuard address
# inside the Core container for service-to-service mail APIs. SMTP is exposed
# on the public MX endpoint and has its own DNS name so outbound mail does not
# depend on the private route.
SMTP_HOST = "smtp.47flare.com"
SMTP_PORT = 465
PUBLIC_BASE_URL = "https://core.47flare.com"


def _mail_language(value):
    if type(value) is not str:
        return None
    if value in {"pt", "pt-PT"}:
        return "pt"
    if value == "en":
        return "en"
    return None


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
                 smtp_factory=None, timeout: float = 12.0):
        self._password = password if isinstance(password, str) else ""
        self._username = username
        self._smtp_factory = smtp_factory
        self.timeout = timeout

    @classmethod
    def from_environment(cls):
        return cls(os.environ.get("FLAREBO_SMTP_PASSWORD", ""),
                   username=os.environ.get("FLAREBO_SMTP_USERNAME", SUPPORT_ADDRESS))

    @property
    def configured(self) -> bool:
        return bool(self._password and self._username == SUPPORT_ADDRESS)

    def send_activation_invite(self, *, recipient: str, display_name: str,
                               token: str, expires_at: str,
                               language: str = "pt") -> MailSubmission:
        if not self.configured:
            return MailSubmission("unavailable", "smtp_not_configured")
        if (not isinstance(recipient, str) or not recipient or "\n" in recipient
                or not isinstance(display_name, str) or "\n" in display_name
                or not isinstance(token, str) or not token or "\n" in token
                or _mail_language(language) is None):
            return MailSubmission("failed", "message_invalid")
        language = _mail_language(language)
        link = f"{PUBLIC_BASE_URL}/dashboard/activate#{token}"
        message = EmailMessage()
        message["From"] = formataddr(("47Flare Mission Control", SUPPORT_ADDRESS))
        message["To"] = recipient
        message["Subject"] = ("Convite da 47Flare para o Mission Control" if language == "pt"
                              else "47Flare Mission Control invitation")
        message["Date"] = datetime.now(timezone.utc)
        message["Message-ID"] = f"<activation-{uuid4().hex}@core.47flare.com>"
        if language == "pt":
            body = (f"Olá {display_name},\n\n"
                    "Recebeste um convite da 47Flare para ativar o Mission Control.\n"
                    f"Define a tua password nesta ligação, válida durante 48 horas:\n{link}\n\n"
                    "Se não esperavas este convite, ignora esta mensagem.\n")
        else:
            body = (f"Hello {display_name},\n\n"
                    "You have received an invitation from 47Flare to activate Mission Control.\n"
                    f"Set your password using this link, valid for 48 hours:\n{link}\n\n"
                    "If you were not expecting this invitation, ignore this message.\n")
        message.set_content(body)
        return self.submit(message)

    def send_password_reset(self, *, recipient: str, reset_url: str,
                            language: str = "pt") -> MailSubmission:
        """Send a short-lived local-password reset link, never the password."""
        if not self.configured:
            return MailSubmission("unavailable", "smtp_not_configured")
        if (not isinstance(recipient, str) or not recipient or len(recipient) > 254
                or "\n" in recipient or "\r" in recipient
                or not isinstance(reset_url, str) or len(reset_url) > 2048
                or "\n" in reset_url or "\r" in reset_url
                or _mail_language(language) is None):
            return MailSubmission("failed", "message_invalid")
        language = _mail_language(language)
        try:
            parsed = urlsplit(reset_url)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                    or parsed.password or parsed.port not in (None, 443)
                    or parsed.path != "/dashboard/reset-password"
                    or not parsed.fragment.startswith("token=")):
                return MailSubmission("failed", "reset_url_invalid")
        except ValueError:
            return MailSubmission("failed", "reset_url_invalid")
        message = EmailMessage()
        message["From"] = formataddr(("47Flare Mission Control", SUPPORT_ADDRESS))
        message["To"] = recipient
        message["Subject"] = ("Recuperação de password — 47Flare Mission Control" if language == "pt"
                              else "Password reset — 47Flare Mission Control")
        message["Date"] = datetime.now(timezone.utc)
        message["Message-ID"] = f"<password-reset-{uuid4().hex}@core.47flare.com>"
        if language == "pt":
            body = ("Foi pedido um link para redefinir a password local do Mission Control.\n\n"
                    f"Abre esta ligação nos próximos 30 minutos:\n{reset_url}\n\n"
                    "A ligação só pode ser utilizada uma vez. Se não pediste esta alteração, "
                    "ignora esta mensagem; a password não foi alterada.\n")
        else:
            body = ("A link was requested to reset your local Mission Control password.\n\n"
                    f"Open this link within 30 minutes:\n{reset_url}\n\n"
                    "The link can only be used once. If you did not request this, ignore this "
                    "message; your password has not changed.\n")
        message.set_content(body)
        return self.submit(message)

    def send_notification(self, *, recipient: str, title: str, summary: str,
                          notification_id: str, html_body: str | None = None) -> NotificationSubmission:
        """Send a Core-rendered notification over validated TLS."""
        if not self.configured:
            return NotificationSubmission("temporary", "smtp_not_configured")
        if (not isinstance(recipient, str) or not recipient or len(recipient) > 254
                or "\n" in recipient or "\r" in recipient
                or not isinstance(title, str) or not title.strip() or len(title) > 160
                or "\n" in title or "\r" in title
                or not isinstance(summary, str) or len(summary) > 4096
                or (html_body is not None and (not isinstance(html_body, str)
                                               or len(html_body) > 8192))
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
        if html_body is not None:
            message.add_alternative(html_body, subtype="html")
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
