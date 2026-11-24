import ssl
import smtplib
import unittest
from core.transactional_mail import (
    CoreTransactionalMailer, PUBLIC_BASE_URL, SMTP_HOST, SMTP_PORT, SUPPORT_ADDRESS,
)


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
    def test_smtp_uses_the_public_mail_submission_hostname(self):
        self.assertEqual(SMTP_HOST, "smtp.47flare.com")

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
        body = message.get_content()
        self.assertEqual(message["To"], "synthetic@example.invalid")
        self.assertIn(PUBLIC_BASE_URL + "/dashboard/activate#TOKEN", body)
        self.assertTrue(smtp.closed)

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

    def test_password_recovery_message_uses_https_fragment_and_never_sends_password(self):
        smtp = FakeSMTP()
        mailer = CoreTransactionalMailer(
            "synthetic-only", smtp_factory=lambda *a, **k: smtp)
        result = mailer.send_password_reset(
            recipient="synthetic@example.invalid",
            reset_url="https://mc.47flare.com/dashboard/reset-password#token=opaque-test-token")
        self.assertEqual((result.state, result.error_code), ("sent", None))
        message = smtp.sent[0]
        self.assertIn("https://mc.47flare.com/dashboard/reset-password#token=opaque-test-token",
                      message.get_content())
        self.assertNotIn("password=", message.get_content())
        self.assertEqual(message["To"], "synthetic@example.invalid")

    def test_password_recovery_rejects_non_https_or_wrong_path(self):
        mailer = CoreTransactionalMailer("synthetic-only", smtp_factory=lambda *a, **k: self.fail())
        for url in ("http://mc.47flare.com/dashboard/reset-password#token=x",
                    "https://mc.47flare.com/other#token=x",
                    "https://mc.47flare.com/dashboard/reset-password?token=x"):
            result = mailer.send_password_reset(
                recipient="synthetic@example.invalid", reset_url=url)
            self.assertEqual((result.state, result.error_code), ("failed", "reset_url_invalid"))


if __name__ == "__main__":
    unittest.main()
