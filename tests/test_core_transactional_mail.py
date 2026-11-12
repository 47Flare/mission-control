import ssl
import smtplib
import unittest
from unittest.mock import patch
from core.transactional_mail import (
    CoreTransactionalMailer, PUBLIC_BASE_URL, SMTP_HOST, SMTP_PORT, SUPPORT_ADDRESS,
    SMTPSenderPolicy, SMTPTransportConfig,
)
from core.mail_templates import CoreMailTemplateRegistry


class FakeSMTP:
    def __init__(self, refused=None, error=None, login_error=None):
        self.refused = refused
        self.error = error
        self.login_error = login_error
        self.logged_in = None
        self.sent = None
        self.closed = False
        self.tls_context = None

    def ehlo(self):
        return 250, b"ok"

    def login(self, username, password):
        if self.login_error:
            raise self.login_error
        self.logged_in = (username, password)

    def starttls(self, context=None):
        self.tls_context = context
        return 220, b"ready"

    def send_message(self, message, **kwargs):
        if self.error:
            raise self.error
        self.sent = (message, kwargs)
        return self.refused or {}

    def quit(self):
        self.closed = True

    def close(self):
        self.closed = True


class CoreTransactionalMailTests(unittest.TestCase):
    def test_configured_starttls_endpoint_and_sender_are_used_without_network(self):
        calls = []
        smtp = FakeSMTP()
        config = SMTPTransportConfig(host="smtp.lab.invalid", port=587,
            security="starttls", username="gateway@lab.invalid",
            sender_email="notifications@lab.invalid", sender_name="Lab Core",
            public_base_url="https://core.lab.invalid")

        def factory(host, port, **kwargs):
            calls.append((host, port, kwargs))
            return smtp

        mailer = CoreTransactionalMailer("synthetic-only", config=config,
            starttls_factory=factory,
            sender_policy=SMTPSenderPolicy(("notifications@lab.invalid",)))
        result = mailer.send_activation_invite(recipient="client@lab.invalid",
            display_name="Lab User", token="synthetic-token",
            expires_at="2030-01-02T00:00:00+00:00")
        self.assertEqual(result.state, "sent")
        self.assertEqual(calls[0][:2], ("smtp.lab.invalid", 587))
        self.assertEqual(calls[0][2], {"timeout": 12.0})
        self.assertIsInstance(smtp.tls_context, ssl.SSLContext)
        self.assertEqual(smtp.logged_in, ("gateway@lab.invalid", "synthetic-only"))
        message, kwargs = smtp.sent
        self.assertEqual(message["From"], "Lab Core <notifications@lab.invalid>")
        self.assertIn("https://core.lab.invalid/dashboard/activate#synthetic-token",
                      message.get_body(preferencelist=("plain",)).get_content())
        self.assertEqual(kwargs["from_addr"], "notifications@lab.invalid")

    def test_invalid_environment_configuration_fails_closed(self):
        with patch.dict("os.environ", {
                "FLAREBO_SMTP_PASSWORD": "synthetic-only",
                "FLAREBO_SMTP_PORT": "not-a-port"}, clear=True):
            mailer = CoreTransactionalMailer.from_environment()
        called = []
        mailer._smtp_factory = lambda *args, **kwargs: called.append(True)
        result = mailer.send_activation_invite(recipient="client@lab.invalid",
            display_name="Lab", token="synthetic-token",
            expires_at="2030-01-02T00:00:00+00:00")
        self.assertEqual((result.state, result.error_code),
                         ("unavailable", "smtp_not_configured"))
        self.assertFalse(called)

    def test_environment_sender_outside_host_allowlist_fails_closed(self):
        with patch.dict("os.environ", {
                "FLAREBO_SMTP_PASSWORD": "synthetic-only",
                "FLAREBO_SMTP_SENDER": "attacker@example.test"}, clear=True):
            mailer = CoreTransactionalMailer.from_environment()
        self.assertFalse(mailer.configured)
        self.assertEqual(mailer.config.sender_email, SUPPORT_ADDRESS)

    def test_transport_configuration_rejects_plaintext_and_header_injection(self):
        with self.assertRaisesRegex(ValueError, "smtp_configuration_invalid"):
            SMTPTransportConfig(security="plain")
        with self.assertRaisesRegex(ValueError, "smtp_configuration_invalid"):
            SMTPTransportConfig(sender_name="Core\r\nBcc: victim@example.test")

    def test_invitation_uses_verified_tls_and_support_identity(self):
        calls = []
        smtp = FakeSMTP()

        def factory(host, port, **kwargs):
            calls.append((host, port, kwargs))
            return smtp

        mailer = CoreTransactionalMailer("synthetic-only", smtp_factory=factory)
        result = mailer.send_activation_invite(
            recipient="synthetic@example.invalid", display_name="Synthetic Client",
            token="TOKEN", expires_at="2030-01-02T00:00:00+00:00")

        self.assertEqual(result.state, "sent")
        self.assertEqual(calls[0][0:2], (SMTP_HOST, SMTP_PORT))
        self.assertIsInstance(calls[0][2]["context"], ssl.SSLContext)
        self.assertEqual(calls[0][2]["context"].verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(smtp.logged_in, (SUPPORT_ADDRESS, "synthetic-only"))
        self.assertEqual(smtp.sent[1], {"from_addr": SUPPORT_ADDRESS,
                                        "to_addrs": ["synthetic@example.invalid"]})
        message = smtp.sent[0]
        body = message.get_body(preferencelist=("plain",)).get_content()
        self.assertEqual(message["To"], "synthetic@example.invalid")
        self.assertIn(PUBLIC_BASE_URL + "/dashboard/activate#TOKEN", body)
        self.assertEqual(message.get_content_type(), "multipart/alternative")
        self.assertEqual(message.get_body(preferencelist=("html",)).get_content_type(), "text/html")
        self.assertTrue(smtp.closed)

    def test_invitation_can_select_english_core_template(self):
        smtp = FakeSMTP()
        mailer = CoreTransactionalMailer("synthetic-only", smtp_factory=lambda *a, **k: smtp)
        result = mailer.send_activation_invite(recipient="synthetic@example.invalid",
            display_name="Synthetic Client", token="TOKEN", expires_at="2030-01-02",
            locale="en")
        self.assertEqual(result.state, "sent")
        message = smtp.sent[0]
        self.assertEqual(message["Subject"], "47Flare invitation to Mission Control")
        self.assertIn("Hello Synthetic Client", message.get_body(preferencelist=("plain",)).get_content())

    def test_missing_registered_template_fails_before_smtp(self):
        called = []
        mailer = CoreTransactionalMailer("synthetic-only",
            smtp_factory=lambda *a, **k: called.append(True),
            template_registry=CoreMailTemplateRegistry())
        result = mailer.send_activation_invite(recipient="synthetic@example.invalid",
            display_name="Synthetic", token="TOKEN", expires_at="2030-01-02")
        self.assertEqual((result.state, result.error_code),
                         ("failed", "template_unavailable"))
        self.assertEqual(called, [])

    def test_refusal_and_uncertain_result_are_not_retried(self):
        refused = FakeSMTP(refused={"synthetic@example.invalid": (550, "refused")})
        mailer = CoreTransactionalMailer("synthetic-only", smtp_factory=lambda *a, **k: refused)
        result = mailer.send_activation_invite(
            recipient="synthetic@example.invalid", display_name="Synthetic",
            token="TOKEN", expires_at="2030-01-02T00:00:00+00:00")
        self.assertEqual((result.state, result.error_code),
                         ("failed", "smtp_recipient_rejected"))

        disconnected = FakeSMTP(error=TimeoutError("synthetic test error"))
        mailer = CoreTransactionalMailer("synthetic-only", smtp_factory=lambda *a, **k: disconnected)
        result = mailer.send_activation_invite(
            recipient="synthetic@example.invalid", display_name="Synthetic",
            token="TOKEN", expires_at="2030-01-02T00:00:00+00:00")
        self.assertEqual((result.state, result.error_code),
                         ("uncertain", "smtp_result_uncertain"))

    def test_unconfigured_mailer_does_not_open_transport(self):
        called = []
        mailer = CoreTransactionalMailer("", smtp_factory=lambda *a, **k: called.append(True))
        result = mailer.send_activation_invite(
            recipient="synthetic@example.invalid", display_name="Synthetic",
            token="TOKEN", expires_at="2030-01-02T00:00:00+00:00")
        self.assertEqual((result.state, result.error_code), ("unavailable", "smtp_not_configured"))
        self.assertFalse(called)

    def test_authentication_probe_uses_tls_and_never_submits_message(self):
        calls = []
        smtp = FakeSMTP()
        mailer = CoreTransactionalMailer(
            "synthetic-only", smtp_factory=lambda host, port, **kwargs:
                calls.append((host, port, kwargs)) or smtp)
        result = mailer.verify_authentication()
        self.assertEqual((result.state, result.error_code), ("authenticated", None))
        self.assertEqual(calls[0][0:2], (SMTP_HOST, SMTP_PORT))
        self.assertIsInstance(calls[0][2]["context"], ssl.SSLContext)
        self.assertEqual(calls[0][2]["context"].verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(smtp.logged_in, (SUPPORT_ADDRESS, "synthetic-only"))
        self.assertIsNone(smtp.sent)
        self.assertTrue(smtp.closed)

    def test_authentication_failure_is_redacted_and_sends_nothing(self):
        smtp = FakeSMTP(login_error=smtplib.SMTPAuthenticationError(
            535, b"synthetic rejection detail"))
        mailer = CoreTransactionalMailer("synthetic-only", smtp_factory=lambda *a, **k: smtp)
        result = mailer.verify_authentication()
        self.assertEqual((result.state, result.error_code), ("failed", "smtp_auth_rejected"))
        self.assertIsNone(smtp.sent)


if __name__ == "__main__":
    unittest.main()
