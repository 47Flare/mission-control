import ssl
import smtplib
import unittest
from html.parser import HTMLParser
from core.transactional_mail import (
    CoreTransactionalMailer, PUBLIC_BASE_URL, SMTP_HOST, SMTP_PORT, SUPPORT_ADDRESS,
)


ACTIVATION_TOKEN = "synthetic_activation_token_32_characters_plus"


class EmailMarkupParser(HTMLParser):
    pass


class FakeSMTP:
    def __init__(self, refused=None, error=None, login_error=None):
        self.refused = refused
        self.error = error
        self.login_error = login_error
        self.logged_in = None
        self.sent = None
        self.closed = False

    def ehlo(self):
        return 250, b"ok"

    def login(self, username, password):
        if self.login_error:
            raise self.login_error
        self.logged_in = (username, password)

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
    def test_invitation_uses_verified_tls_and_support_identity(self):
        calls = []
        smtp = FakeSMTP()

        def factory(host, port, **kwargs):
            calls.append((host, port, kwargs))
            return smtp

        mailer = CoreTransactionalMailer("synthetic-only", smtp_factory=factory)
        result = mailer.send_activation_invite(
            recipient="synthetic@example.invalid", display_name="Synthetic Client",
            token=ACTIVATION_TOKEN, expires_at="2030-01-02T00:00:00+00:00")

        self.assertEqual(result.state, "sent")
        self.assertEqual(calls[0][0:2], (SMTP_HOST, SMTP_PORT))
        self.assertIsInstance(calls[0][2]["context"], ssl.SSLContext)
        self.assertEqual(calls[0][2]["context"].verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(smtp.logged_in, (SUPPORT_ADDRESS, "synthetic-only"))
        self.assertEqual(smtp.sent[1], {"from_addr": SUPPORT_ADDRESS,
                                        "to_addrs": ["synthetic@example.invalid"]})
        message = smtp.sent[0]
        body = message.get_body(preferencelist=("plain",)).get_content()
        html = message.get_body(preferencelist=("html",)).get_content()
        self.assertEqual(message["To"], "synthetic@example.invalid")
        self.assertIn(PUBLIC_BASE_URL + "/dashboard/activate?lang=pt#" + ACTIVATION_TOKEN, body)
        self.assertIn("Google", body)
        self.assertNotIn("Hello Synthetic Client", body)
        self.assertIn("47flare-mark.svg", html)
        self.assertIn("prefers-color-scheme: dark", html)
        self.assertIn("2030", body)
        parser = EmailMarkupParser()
        parser.feed(html)
        parser.close()
        self.assertTrue(smtp.closed)

    def test_resend_is_distinct_and_uses_only_the_configured_language(self):
        smtp = FakeSMTP()
        mailer = CoreTransactionalMailer("synthetic-only", smtp_factory=lambda *a, **k: smtp)
        result = mailer.send_activation_invite(
            recipient="synthetic@example.invalid", display_name="Synthetic Client",
            token=ACTIVATION_TOKEN, expires_at="2030-01-02T00:00:00+00:00",
            language="en", resend=True)
        self.assertEqual(result.state, "sent")
        message = smtp.sent[0]
        self.assertIn("new activation link", message["Subject"].lower())
        body = message.get_body(preferencelist=("plain",)).get_content()
        self.assertIn("new link to activate", body)
        self.assertNotIn("Olá", body)

    def test_password_reset_has_localized_html_and_plain_text_without_invitation_copy(self):
        smtp = FakeSMTP()
        mailer = CoreTransactionalMailer("synthetic-only", smtp_factory=lambda *a, **k: smtp)
        result = mailer.send_password_reset(
            recipient="synthetic@example.invalid",
            reset_url="https://mc.47flare.com/dashboard/reset-password#token=synthetic-reset-token-0123456789abcdef",
            language="en")
        self.assertEqual(result.state, "sent")
        message = smtp.sent[0]
        body = message.get_body(preferencelist=("plain",)).get_content()
        html = message.get_body(preferencelist=("html",)).get_content()
        self.assertIn("password reset", body.lower())
        self.assertNotIn("invitation", body.lower())
        self.assertNotIn("password local", body.lower())
        self.assertIn("single-use link expires", body)
        self.assertIn("47Flare Mission Control", html)
        self.assertIn("Set a new password", html)
        self.assertNotIn("Activate my access", html)
        parser = EmailMarkupParser()
        parser.feed(html)
        parser.close()

    def test_refusal_and_uncertain_result_are_not_retried(self):
        refused = FakeSMTP(refused={"synthetic@example.invalid": (550, "refused")})
        mailer = CoreTransactionalMailer("synthetic-only", smtp_factory=lambda *a, **k: refused)
        result = mailer.send_activation_invite(
            recipient="synthetic@example.invalid", display_name="Synthetic",
            token=ACTIVATION_TOKEN, expires_at="2030-01-02T00:00:00+00:00")
        self.assertEqual((result.state, result.error_code),
                         ("failed", "smtp_recipient_rejected"))

        disconnected = FakeSMTP(error=TimeoutError("synthetic test error"))
        mailer = CoreTransactionalMailer("synthetic-only", smtp_factory=lambda *a, **k: disconnected)
        result = mailer.send_activation_invite(
            recipient="synthetic@example.invalid", display_name="Synthetic",
            token=ACTIVATION_TOKEN, expires_at="2030-01-02T00:00:00+00:00")
        self.assertEqual((result.state, result.error_code),
                         ("uncertain", "smtp_result_uncertain"))

    def test_unconfigured_mailer_does_not_open_transport(self):
        called = []
        mailer = CoreTransactionalMailer("", smtp_factory=lambda *a, **k: called.append(True))
        result = mailer.send_activation_invite(
            recipient="synthetic@example.invalid", display_name="Synthetic",
            token=ACTIVATION_TOKEN, expires_at="2030-01-02T00:00:00+00:00")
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
