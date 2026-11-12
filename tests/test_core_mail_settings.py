"""Synthetic integration tests for Core Settings and the transactional mailer."""
from pathlib import Path
import json
import tempfile
import unittest

from core.configuration import CoreSettingsStore
from core.mail_settings import core_mail_settings_schema
from core.secret_store import SecretStore
from core.transactional_mail import (
    CoreTransactionalMailer, SMTPSenderPolicy, SMTPTransportConfig,
)


class SyntheticKeyProvider:
    def active_key(self):
        return "synthetic-mail-key", b"m" * 32

    def key(self, key_id):
        return b"m" * 32 if key_id == "synthetic-mail-key" else None


class SyntheticSMTP:
    def __init__(self):
        self.logins = []
        self.sent = []
        self.closed = False

    def ehlo(self):
        return 250, b"ok"

    def starttls(self, *, context):
        return 220, b"ready"

    def login(self, username, password):
        self.logins.append((username, password))

    def send_message(self, message, **kwargs):
        self.sent.append((message, kwargs))
        return {}

    def quit(self):
        self.closed = True


class CoreMailSettingsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="core-mail-settings-")
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "synthetic.sqlite3"
        self.schema = core_mail_settings_schema()
        self.secrets = SecretStore(self.database, SyntheticKeyProvider())
        self.secrets.initialize_schema()
        self.store = CoreSettingsStore(self.database, self.secrets)
        self.store.initialize_schema()
        self.store.register_schema(self.schema)

    def _configure_password(self, password):
        reference, _revision = self.secrets.put(
            plugin_id="core", scope="core", scope_id="global",
            name="mail.smtp_password", value=password,
            actor_ref="synthetic-superadmin")
        self.store.write(self.schema, scope="core", scope_id="global",
            values={"mail.smtp_password": reference},
            actor_ref="synthetic-superadmin", expected_revision=0)

    def test_mailer_uses_registered_core_values_and_resolves_secret_at_send_time(self):
        self._configure_password("synthetic-password-one")
        self.store.write(self.schema, scope="core", scope_id="global", values={
            "mail.smtp_host": "smtp.example.test",
            "mail.smtp_port": 587,
            "mail.smtp_security": "starttls",
            "mail.smtp_username": "gateway@example.test",
            "mail.sender_email": "gateway@example.test",
            "mail.sender_name": "Synthetic Gateway",
            "mail.public_base_url": "https://console.example.test",
        }, actor_ref="synthetic-superadmin", expected_revision=1)
        sessions = []

        def smtp_factory(*_args, **_kwargs):
            result = SyntheticSMTP()
            sessions.append(result)
            return result

        mailer = CoreTransactionalMailer.from_core_settings(self.store, self.schema,
            sender_policy=SMTPSenderPolicy(("gateway@example.test",)))
        mailer._smtp_factory = smtp_factory
        mailer._starttls_factory = smtp_factory
        self.assertTrue(mailer.configured)
        self.assertEqual(mailer.config, SMTPTransportConfig(
            host="smtp.example.test", port=587, security="starttls",
            username="gateway@example.test", sender_email="gateway@example.test",
            sender_name="Synthetic Gateway", public_base_url="https://console.example.test"))
        first = mailer.send_activation_invite(recipient="lab@example.test",
            display_name="Synthetic User", token="synthetic-token", expires_at="synthetic")
        self.assertEqual(first.state, "sent")
        self.assertEqual(sessions[-1].logins, [("gateway@example.test", "synthetic-password-one")])
        self.assertEqual(sessions[-1].sent[0][0]["From"].addresses[0].addr_spec,
                         "gateway@example.test")
        self.assertIn("https://console.example.test/dashboard/activate#synthetic-token",
                      sessions[-1].sent[0][0].get_body(
                          preferencelist=("plain",)).get_content())

        reference = self.store._connect()
        try:
            secret_ref = reference.execute("""SELECT value_json FROM core_setting_values
                WHERE plugin_id='core' AND scope='core' AND scope_id='global'
                AND setting_key='mail.smtp_password'""").fetchone()[0]
        finally:
            reference.close()
        self.secrets.put(plugin_id="core", scope="core", scope_id="global",
            name="mail.smtp_password", value="synthetic-password-two",
            actor_ref="synthetic-superadmin", expected_revision=1)
        self.assertEqual(self.secrets.get(json.loads(secret_ref),
            plugin_id="core", scope="core", scope_id="global",
            name="mail.smtp_password"), "synthetic-password-two")
        second = mailer.verify_authentication()
        self.assertEqual(second.state, "authenticated")
        self.assertEqual(sessions[-1].logins, [("gateway@example.test", "synthetic-password-two")])

    def test_missing_secret_keeps_core_mailer_dormant_without_environment_fallback(self):
        mailer = CoreTransactionalMailer.from_core_settings(self.store, self.schema)
        calls = []
        mailer._smtp_factory = lambda *_args, **_kwargs: calls.append(True)
        self.assertFalse(mailer.configured)
        result = mailer.send_activation_invite(recipient="lab@example.test",
            display_name="Synthetic User", token="synthetic-token", expires_at="synthetic")
        self.assertEqual((result.state, result.error_code), ("unavailable", "smtp_not_configured"))
        self.assertEqual(calls, [])

    def test_unapproved_sender_setting_is_rejected_before_transport(self):
        self.store.write(self.schema, scope="core", scope_id="global", values={
            "mail.sender_email": "attacker@example.test",
        }, actor_ref="synthetic-superadmin", expected_revision=0)
        with self.assertRaisesRegex(ValueError, "smtp_sender_not_allowed"):
            CoreTransactionalMailer.from_core_settings(self.store, self.schema)
        approved = SMTPSenderPolicy(("support@47flare.com", "billing@47flare.com"))
        self.assertTrue(approved.allows("BILLING@47FLARE.COM"))
        self.assertFalse(approved.allows("attacker@example.test"))

    def test_secret_store_read_failure_fails_closed(self):
        self._configure_password("synthetic-password")
        mailer = CoreTransactionalMailer.from_core_settings(self.store, self.schema)
        self.secrets.key_provider = type("UnavailableKeys", (), {
            "active_key": lambda _self: (_ for _ in ()).throw(RuntimeError("synthetic unavailable")),
            "key": lambda _self, _key_id: None,
        })()
        self.assertFalse(mailer.configured)
        self.assertEqual(mailer.verify_authentication().state, "unavailable")

    def test_host_secret_resolution_is_limited_to_global_core_schema(self):
        from core.configuration import ConfigurationError, ConfigurationSchema

        plugin_schema = ConfigurationSchema.from_mapping("maily", 1, {
            "version": 1,
            "fields": [{"key": "smtp_password", "type": "secret",
                        "scopes": ["plugin"]}],
        })
        with self.assertRaisesRegex(ConfigurationError, "global Core"):
            self.store.resolve_secret_for_host(plugin_schema, "smtp_password",
                scope="plugin", scope_id="global")


if __name__ == "__main__":
    unittest.main()
