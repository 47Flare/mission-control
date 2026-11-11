import ssl
import unittest
from core.transactional_mail import (
    CoreTransactionalMailer, PUBLIC_BASE_URL, SMTP_HOST, SMTP_PORT, SUPPORT_ADDRESS,
)


class FakeSMTP:
    def __init__(self, refused=None, error=None):
        self.refused = refused
        self.error = error
        self.logged_in = None
        self.sent = None
        self.closed = False

    def ehlo(self):
        return 250, b"ok"

    def login(self, username, password):
        self.logged_in = (username, password)

    def send_message(self, message, **kwargs):
        if self.error:
            raise self.error
        self.sent = (message, kwargs)
        return self.refused or {}

    def quit(self):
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


if __name__ == "__main__":
    unittest.main()
