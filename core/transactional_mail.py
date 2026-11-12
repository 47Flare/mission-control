"""Core-owned transactional mail over a host-configured TLS SMTP transport.

This module is deliberately independent of optional plugins. Legacy defaults
preserve the existing Stalwart endpoint; a trusted host may inject another
validated endpoint without changing the mail workflow.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr, parseaddr
import ipaddress
import os
import re
import smtplib
import socket
import ssl
from urllib.parse import urlsplit
from uuid import uuid4

from .mail_templates import core_mail_templates


SUPPORT_ADDRESS = "support@47flare.com"
SMTP_HOST = "mx.47flare.com"
SMTP_PORT = 465
PUBLIC_BASE_URL = "https://core.47flare.com"


@dataclass(frozen=True)
class MailSubmission:
    state: str
    error_code: str | None = None


@dataclass(frozen=True)
class SMTPAuthCheck:
    state: str
    error_code: str | None = None


class SMTPCredentialsUnavailable(RuntimeError):
    """Credentials are absent or unavailable from the configured secret source."""


@dataclass(frozen=True)
class SMTPSenderPolicy:
    """Host-owned allowlist of sender identities the SMTP adapter may use."""

    allowed_addresses: tuple[str, ...] = (SUPPORT_ADDRESS,)

    def __post_init__(self):
        if (not isinstance(self.allowed_addresses, tuple) or not self.allowed_addresses
                or len(set(self.allowed_addresses)) != len(self.allowed_addresses)):
            raise ValueError("smtp_sender_policy_invalid")
        for address in self.allowed_addresses:
            display, parsed = parseaddr(address) if isinstance(address, str) else (None, "")
            if (display or parsed != address or "\r" in address or "\n" in address
                    or re.fullmatch(r"[^\s@<>]+@[^\s@<>]+", address) is None):
                raise ValueError("smtp_sender_policy_invalid")

    def allows(self, address: str) -> bool:
        return isinstance(address, str) and any(
            address.casefold() == approved.casefold()
            for approved in self.allowed_addresses)


@dataclass(frozen=True)
class SMTPTransportConfig:
    """Validated transport and sender settings supplied by the Core host."""

    host: str = SMTP_HOST
    port: int = SMTP_PORT
    security: str = "ssl"
    username: str = SUPPORT_ADDRESS
    sender_email: str = SUPPORT_ADDRESS
    sender_name: str = "47Flare Mission Control"
    public_base_url: str = PUBLIC_BASE_URL

    def __post_init__(self):
        if not isinstance(self.host, str) or not self.host.strip() or len(self.host) > 253:
            raise ValueError("smtp_configuration_invalid")
        try:
            ipaddress.ip_address(self.host.strip("[]"))
        except ValueError:
            if re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*", self.host) is None:
                raise ValueError("smtp_configuration_invalid")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("smtp_configuration_invalid")
        if self.security not in {"ssl", "starttls"}:
            raise ValueError("smtp_configuration_invalid")
        for value in (self.username, self.sender_name):
            if not isinstance(value, str) or not value or len(value) > 254 or "\r" in value or "\n" in value:
                raise ValueError("smtp_configuration_invalid")
        display, address = parseaddr(self.sender_email)
        if (display or address != self.sender_email or "\r" in address or "\n" in address
                or re.fullmatch(r"[^\s@<>]+@[^\s@<>]+", address) is None):
            raise ValueError("smtp_configuration_invalid")
        parsed = urlsplit(self.public_base_url) if isinstance(self.public_base_url, str) else None
        if (parsed is None or parsed.scheme != "https" or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("smtp_configuration_invalid")


class CoreTransactionalMailer:
    """Small Core transport for operational mail; does not import plugin code."""

    def __init__(self, password: str = "", *, username: str | None = None,
                 config: SMTPTransportConfig | None = None, smtp_factory=None,
                 starttls_factory=None, timeout: float = 12.0,
                 password_provider=None, sender_policy: SMTPSenderPolicy | None = None,
                 template_registry=None):
        config = config or SMTPTransportConfig(username=username or SUPPORT_ADDRESS)
        if not isinstance(config, SMTPTransportConfig):
            raise TypeError("SMTP transport configuration is required")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1 <= timeout <= 60:
            raise ValueError("smtp_configuration_invalid")
        self._password = password if isinstance(password, str) else ""
        if password_provider is not None and not callable(password_provider):
            raise TypeError("SMTP password provider must be callable")
        if sender_policy is None:
            sender_policy = SMTPSenderPolicy()
        if not isinstance(sender_policy, SMTPSenderPolicy):
            raise TypeError("host-owned SMTP sender policy is required")
        if not sender_policy.allows(config.sender_email):
            raise ValueError("smtp_sender_not_allowed")
        self._password_provider = password_provider
        self._templates = (core_mail_templates() if template_registry is None
                           else template_registry)
        self.sender_policy = sender_policy
        self.config = config
        self._smtp_factory = smtp_factory
        self._starttls_factory = starttls_factory
        self.timeout = timeout

    @classmethod
    def from_environment(cls, *, sender_policy=None, template_registry=None):
        try:
            config = SMTPTransportConfig(
                host=os.environ.get("FLAREBO_SMTP_HOST", SMTP_HOST),
                port=int(os.environ.get("FLAREBO_SMTP_PORT", str(SMTP_PORT))),
                security=os.environ.get("FLAREBO_SMTP_SECURITY", "ssl").casefold(),
                username=os.environ.get("FLAREBO_SMTP_USERNAME", SUPPORT_ADDRESS),
                sender_email=os.environ.get("FLAREBO_SMTP_SENDER", SUPPORT_ADDRESS),
                sender_name=os.environ.get("FLAREBO_SMTP_SENDER_NAME", "47Flare Mission Control"),
                public_base_url=os.environ.get("FLAREBO_PUBLIC_BASE_URL", PUBLIC_BASE_URL))
            return cls(os.environ.get("FLAREBO_SMTP_PASSWORD", ""), config=config,
                       sender_policy=sender_policy,
                       template_registry=template_registry)
        except (TypeError, ValueError):
            return cls("")

    @property
    def configured(self) -> bool:
        try:
            return bool(self._current_password())
        except Exception:
            return False

    def _current_password(self) -> str:
        value = (self._password_provider() if self._password_provider is not None
                 else self._password)
        if not isinstance(value, str) or not value:
            raise SMTPCredentialsUnavailable("smtp_credentials_unavailable")
        return value

    @classmethod
    def from_core_settings(cls, store, schema, *, sender_policy=None,
                           template_registry=None):
        """Build the mailer from a host-registered Core schema.

        A missing secret leaves the mailer dormant; schema or configuration
        read failures raise for the host to handle fail-closed. It never falls
        back to environment credentials once this source is selected. The
        password is resolved just-in-time and never retained in the mailer or
        exposed through settings snapshots.
        """
        from .mail_settings import has_core_mail_settings_schema

        if not has_core_mail_settings_schema(schema):
            raise ValueError("registered Core mail settings schema is incompatible")
        snapshot = store.read(schema, scope="core", scope_id="global")
        values = snapshot["values"]
        config = SMTPTransportConfig(
            host=values["mail.smtp_host"],
            port=values["mail.smtp_port"],
            security=values["mail.smtp_security"],
            username=values["mail.smtp_username"],
            sender_email=values["mail.sender_email"],
            sender_name=values["mail.sender_name"],
            public_base_url=values["mail.public_base_url"],
        )
        provider = lambda: store.resolve_secret_for_host(
            schema, "mail.smtp_password", scope="core", scope_id="global")
        return cls(config=config, password_provider=provider,
                   sender_policy=sender_policy,
                   template_registry=template_registry)

    def _connect_authenticated(self):
        context = ssl.create_default_context()
        if self.config.security == "ssl":
            factory = self._smtp_factory or smtplib.SMTP_SSL
            client = factory(self.config.host, self.config.port,
                             timeout=self.timeout, context=context)
            client.ehlo()
        else:
            factory = self._starttls_factory or self._smtp_factory or smtplib.SMTP
            client = factory(self.config.host, self.config.port, timeout=self.timeout)
            client.ehlo()
            client.starttls(context=context)
            client.ehlo()
        client.login(self.config.username, self._current_password())
        return client

    def send_activation_invite(self, *, recipient: str, display_name: str,
                               token: str, expires_at: str,
                               locale: str = "pt") -> MailSubmission:
        if not self.configured:
            return MailSubmission("unavailable", "smtp_not_configured")
        if (not isinstance(recipient, str) or not recipient or "\n" in recipient
                or not isinstance(display_name, str) or "\n" in display_name
                or not isinstance(token, str) or not token or "\n" in token):
            return MailSubmission("failed", "message_invalid")
        link = f"{self.config.public_base_url.rstrip('/')}/dashboard/activate#{token}"
        try:
            rendered = self._templates.render("core.account_invitation", version=1,
                locale=locale, variables={"display_name": display_name,
                                          "activation_url": link})
        except Exception:
            return MailSubmission("failed", "template_unavailable")
        message = EmailMessage()
        message["From"] = formataddr((self.config.sender_name, self.config.sender_email))
        message["To"] = recipient
        message["Subject"] = rendered.subject
        message["Date"] = datetime.now(timezone.utc)
        sender_domain = self.config.sender_email.rsplit("@", 1)[1]
        message["Message-ID"] = f"<activation-{uuid4().hex}@{sender_domain}>"
        message.set_content(rendered.text)
        message.add_alternative(rendered.html, subtype="html")
        return self.submit(message)

    def verify_authentication(self) -> SMTPAuthCheck:
        """Authenticate to Stalwart over validated TLS without submitting mail."""
        if not self.configured:
            return SMTPAuthCheck("unavailable", "smtp_not_configured")
        client = None
        try:
            client = self._connect_authenticated()
            return SMTPAuthCheck("authenticated")
        except smtplib.SMTPAuthenticationError:
            return SMTPAuthCheck("failed", "smtp_auth_rejected")
        except SMTPCredentialsUnavailable:
            return SMTPAuthCheck("unavailable", "smtp_not_configured")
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
        client = None
        try:
            client = self._connect_authenticated()
            refused = client.send_message(message, from_addr=self.config.sender_email,
                                          to_addrs=[message["To"]])
            if refused:
                return MailSubmission("failed", "smtp_recipient_rejected")
            return MailSubmission("sent", None)
        except (smtplib.SMTPAuthenticationError, smtplib.SMTPRecipientsRefused,
                smtplib.SMTPSenderRefused, smtplib.SMTPDataError):
            return MailSubmission("failed", "smtp_rejected")
        except SMTPCredentialsUnavailable:
            return MailSubmission("unavailable", "smtp_not_configured")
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
