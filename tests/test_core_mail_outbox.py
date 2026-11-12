import sqlite3
import tempfile
import threading
import unittest
from hashlib import sha256
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

from core.mail_outbox import (CoreMailEnvelope, CoreMailOutboxError,
                              CoreMailOutboxStore, CoreMailService)
from core.transactional_mail import MailSubmission


class _SyntheticKeys:
    def __init__(self):
        self.value = sha256(b"synthetic mail outbox test key").digest()

    def active_key(self):
        return "lab-key-1", self.value

    def key(self, key_id):
        return self.value if key_id == "lab-key-1" else None


class _SenderPolicy:
    def __init__(self, allowed=True):
        self.allowed = allowed

    def allows(self, _sender):
        return self.allowed


class _RecipientPolicy:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.calls = []

    def allows(self, **context):
        self.calls.append(context)
        return self.allowed


class _SyntheticTransport:
    def __init__(self, result="sent", sender="support@47flare.example"):
        self.result = result
        self.config = SimpleNamespace(sender_email=sender)
        self.sender_policy = _SenderPolicy()
        self.configured = True
        self.messages = []

    def submit(self, message):
        self.messages.append(message)
        return MailSubmission(self.result)


class CoreMailOutboxTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / "core.sqlite3"
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("CREATE TABLE existing_core_rows(value TEXT)")
            db.execute("INSERT INTO existing_core_rows VALUES('preserve')")
            db.commit()
        self.store = CoreMailOutboxStore(self.database, _SyntheticKeys())
        self.store.initialize_schema()
        self.addCleanup(self.temp.cleanup)

    def envelope(self, **changes):
        values = {
            "sender": "support@47flare.example",
            "recipient": "client@example.invalid",
            "subject": "Ticket update",
            "text": "A synthetic message body",
            "html": "<p>A synthetic message body</p>",
            "message_id": "<reply-1@47flare.example>",
            "in_reply_to": "<request-1@example.invalid>",
            "references": ("<root@example.invalid>", "<request-1@example.invalid>"),
        }
        values.update(changes)
        return CoreMailEnvelope(**values)

    def test_schema_is_explicit_additive_and_idempotent(self):
        self.store.initialize_schema()
        self.store.initialize_schema()
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT value FROM existing_core_rows").fetchone(),
                             ("preserve",))
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            names = {row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"core_mail_outbox", "core_mail_outbox_attempts",
                         "core_mail_outbox_audit"}.issubset(names))

    def test_enqueue_is_idempotent_encrypted_and_preserves_threading(self):
        message = self.envelope()
        first = self.store.enqueue(message, producer="core.invites", idempotency_key="invite-1")
        duplicate = self.store.enqueue(message, producer="core.invites", idempotency_key="invite-1")
        self.assertFalse(first.duplicate)
        self.assertTrue(duplicate.duplicate)
        self.assertEqual(first.outbox_id, duplicate.outbox_id)
        self.assertEqual(first.state, "pending")
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT ciphertext FROM core_mail_outbox WHERE outbox_id=?",
                             (first.outbox_id,)).fetchone()
            raw_db = Path(self.database).read_bytes()
        self.assertNotIn(b"client@example.invalid", raw_db)
        self.assertNotIn(b"A synthetic message body", raw_db)
        self.assertNotIn(b"client@example.invalid", row[0])
        claim = self.store.claim(first.outbox_id, worker_ref="worker:synthetic")
        self.assertEqual(claim.envelope, message)
        rendered = claim.envelope.to_email_message(message_id="<fallback@47flare.example>")
        self.assertEqual(rendered["Message-ID"], "<reply-1@47flare.example>")
        self.assertEqual(rendered["In-Reply-To"], "<request-1@example.invalid>")
        self.assertEqual(rendered["References"],
                         "<root@example.invalid> <request-1@example.invalid>")
        self.assertTrue(self.store.complete(claim, result="accepted"))
        self.assertEqual(self.store.metadata(first.outbox_id)["state"], "accepted")
        self.assertEqual(self.store.attempts(first.outbox_id)[0]["state"], "accepted")
        self.assertEqual([row["event"] for row in self.store.audit(first.outbox_id)],
                         ["queued", "claimed", "accepted"])

    def test_idempotency_key_cannot_be_reused_for_different_message(self):
        self.store.enqueue(self.envelope(), producer="core.invites", idempotency_key="same")
        with self.assertRaisesRegex(CoreMailOutboxError, "idempotency_conflict"):
            self.store.enqueue(self.envelope(subject="Changed"),
                               producer="core.invites", idempotency_key="same")

    def test_two_workers_cannot_claim_the_same_outbox_row(self):
        receipt = self.store.enqueue(self.envelope(), producer="core.ticker", idempotency_key="reply-1")
        barrier = threading.Barrier(2)
        claims = []

        def run(worker):
            barrier.wait()
            claims.append(self.store.claim(receipt.outbox_id, worker_ref=worker))

        threads = [threading.Thread(target=run, args=(f"worker:{index}",)) for index in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(sum(claim is not None for claim in claims), 1)
        self.assertEqual(self.store.metadata(receipt.outbox_id)["attempts"], 1)

    def test_uncertain_result_and_expired_claim_are_never_requeued(self):
        receipt = self.store.enqueue(self.envelope(), producer="core.ticker", idempotency_key="uncertain")
        claim = self.store.claim(receipt.outbox_id, worker_ref="worker:lab", lease_seconds=10)
        self.assertTrue(self.store.complete(claim, result="uncertain", error_code="smtp_timeout"))
        self.assertIsNone(self.store.claim(receipt.outbox_id, worker_ref="worker:retry"))

        second = self.store.enqueue(self.envelope(subject="Interrupted"),
                                    producer="core.ticker", idempotency_key="interrupted")
        interrupted_claim = self.store.claim(second.outbox_id, worker_ref="worker:crash")
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("UPDATE core_mail_outbox SET lease_expires_at='2000-01-01T00:00:00+00:00' "
                       "WHERE outbox_id=?", (second.outbox_id,))
            db.commit()
        self.assertEqual(self.store.expire_claims(), 1)
        self.assertEqual(self.store.metadata(second.outbox_id)["state"], "uncertain")
        self.assertFalse(self.store.complete(interrupted_claim, result="accepted"))
        self.assertIsNone(self.store.claim(second.outbox_id, worker_ref="worker:retry"))

    def test_metadata_and_audit_never_return_message_content_or_recipient(self):
        receipt = self.store.enqueue(self.envelope(), producer="core.security", idempotency_key="safe")
        encoded = repr(self.store.metadata(receipt.outbox_id)) + repr(self.store.audit(receipt.outbox_id))
        self.assertNotIn("client@example.invalid", encoded)
        self.assertNotIn("synthetic message body", encoded)

    def test_envelope_rejects_header_injection_and_invalid_thread_ids(self):
        with self.assertRaisesRegex(ValueError, "subject_invalid"):
            self.envelope(subject="subject\r\nBcc: attacker@example.invalid")
        with self.assertRaisesRegex(ValueError, "in_reply_to_invalid"):
            self.envelope(in_reply_to="not-a-message-id")
        with self.assertRaisesRegex(ValueError, "references_invalid"):
            self.envelope(references=("<valid@example.invalid>", "bad"))

    def test_missing_historical_encryption_key_fails_closed(self):
        receipt = self.store.enqueue(self.envelope(), producer="core.security", idempotency_key="key-loss")

        class MissingKeys(_SyntheticKeys):
            def key(self, _key_id):
                return None

        store = CoreMailOutboxStore(self.database, MissingKeys())
        with self.assertRaisesRegex(CoreMailOutboxError, "payload_unavailable"):
            store.claim(receipt.outbox_id, worker_ref="worker:lab")
        self.assertEqual(self.store.metadata(receipt.outbox_id)["state"], "pending")

    def service(self, *, recipient_policy=None, sender_policy=None, transport=None):
        return CoreMailService(self.store,
            sender_policy=sender_policy or _SenderPolicy(),
            recipient_policy=recipient_policy or _RecipientPolicy(),
            transport=transport or _SyntheticTransport(), dispatch_enabled=True)

    def test_dispatch_is_disabled_by_default_and_does_not_claim(self):
        transport = _SyntheticTransport()
        service = CoreMailService(self.store, sender_policy=_SenderPolicy(),
                                  recipient_policy=_RecipientPolicy(), transport=transport)
        receipt = service.scoped("plugin.ticker").enqueue(
            self.envelope(), idempotency_key="closed-default")
        result = service.dispatch_once(receipt.outbox_id, worker_ref="worker:closed")
        self.assertEqual((result.state, result.error_code),
                         ("unavailable", "mail_dispatch_disabled"))
        self.assertEqual(transport.messages, [])
        self.assertEqual(self.store.metadata(receipt.outbox_id)["state"], "pending")
        self.assertEqual(self.store.metadata(receipt.outbox_id)["attempts"], 0)

    def test_scoped_port_pins_producer_and_enqueue_never_submits(self):
        transport = _SyntheticTransport()
        service = self.service(transport=transport)
        port = service.scoped("plugin.ticker")
        receipt = port.enqueue(self.envelope(authorization_ref="ticket:47FL-000001"),
                               idempotency_key="reply-1")
        self.assertEqual(receipt.state, "pending")
        self.assertEqual(transport.messages, [])
        self.assertEqual(self.store.metadata(receipt.outbox_id)["producer"], "plugin.ticker")
        self.assertFalse(hasattr(port, "dispatch_once"))

    def test_host_plugin_port_bindings_are_immutable_and_producer_scoped(self):
        transport = _SyntheticTransport()
        service = self.service(transport=transport)
        ports = service.scoped_plugin_ports({
            "sample-mail": "plugin.sample",
            "alerts-mail": "core.alerts",
        })
        self.assertEqual(set(ports), {"sample-mail", "alerts-mail"})
        with self.assertRaises(TypeError):
            ports["unapproved"] = service.scoped("plugin.unapproved")

        receipt = ports["sample-mail"].enqueue(
            self.envelope(), idempotency_key="host-binding")
        self.assertEqual(self.store.metadata(receipt.outbox_id)["producer"],
                         "plugin.sample")
        self.assertFalse(hasattr(ports["sample-mail"], "dispatch_once"))
        self.assertEqual(transport.messages, [])

    def test_host_plugin_port_bindings_reject_invalid_or_reused_producers(self):
        service = self.service()
        for bindings in ({}, [], {"bad key": "plugin.sample"},
                         {"sample-mail": "plugin.sample",
                          "other-mail": "plugin.sample"}):
            with self.subTest(bindings=bindings):
                with self.assertRaises(ValueError):
                    service.scoped_plugin_ports(bindings)

    def test_core_app_composes_only_allowlisted_enqueue_port_not_dispatcher(self):
        from core.app import create_core_app
        from core.contracts import CORE_API_VERSION, CoreServices, PluginManifest
        from core.csrf import SessionCSRF
        from core.plugins import PluginSource

        transport = _SyntheticTransport()
        mail_service = CoreMailService(
            self.store, sender_policy=_SenderPolicy(),
            recipient_policy=_RecipientPolicy(), transport=transport)
        observed = {}

        class MailProbe:
            def register(self, context):
                port = context.services.plugin_ports["sample-mail"]
                from core.contracts import CoreMailEnqueuePort
                observed["conforms_to_public_contract"] = isinstance(
                    port, CoreMailEnqueuePort)
                observed["has_dispatch"] = hasattr(port, "dispatch_once")
                receipt = port.enqueue(self.envelope, idempotency_key="app-compose")
                observed["receipt"] = receipt

            def initialize(self, _context):
                pass

            def shutdown(self, _context):
                pass

        plugin = MailProbe()
        plugin.envelope = self.envelope()
        manifest = PluginManifest(
            name="sample", version="1.0.0", entrypoint="sample:create_plugin",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION)
        source = PluginSource(manifest, lambda: plugin,
                              port_keys=("sample-mail",))
        services = CoreServices(identity=object(), authorization=object(), audit=object())
        app = create_core_app(
            secret_key="synthetic-session-key-for-mail-composition",
            services=services, sources=(source,), enabled_plugins=("sample",),
            trusted_plugins=("sample",), csrf_protector=SessionCSRF(),
            mail_service=mail_service,
            mail_plugin_bindings={"sample-mail": "plugin.sample"})

        self.assertEqual(app.extensions["47flare.plugin_manager"].states["sample"],
                         "enabled")
        self.assertTrue(observed["conforms_to_public_contract"])
        self.assertFalse(observed["has_dispatch"])
        receipt = observed["receipt"]
        self.assertEqual(receipt.state, "pending")
        self.assertEqual(self.store.metadata(receipt.outbox_id)["producer"],
                         "plugin.sample")
        self.assertEqual(transport.messages, [])
        self.assertEqual(mail_service.dispatch_once(
            receipt.outbox_id, worker_ref="host:closed").error_code,
            "mail_dispatch_disabled")

    def test_core_app_refuses_untrusted_or_non_allowlisted_mail_binding(self):
        from core.app import create_core_app
        from core.contracts import CORE_API_VERSION, CoreServices, PluginManifest
        from core.csrf import SessionCSRF
        from core.plugins import PluginSource

        service = self.service()
        services = CoreServices(identity=object(), authorization=object(), audit=object())
        manifest = PluginManifest(
            name="sample", version="1.0.0", entrypoint="sample:create_plugin",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION)
        cases = (
            (PluginSource(manifest, object, port_keys=()), ("sample",)),
            (PluginSource(manifest, object, port_keys=("mail",)), ()),
        )
        for source, trusted in cases:
            with self.subTest(trusted=trusted, port_keys=source.port_keys):
                with self.assertRaisesRegex(ValueError, "not allowlisted"):
                    create_core_app(
                        secret_key="synthetic-session-key-for-mail-composition",
                        services=services, sources=(source,), trusted_plugins=trusted,
                        csrf_protector=SessionCSRF(), mail_service=service,
                        mail_plugin_bindings={"mail": "plugin.sample"})

    def test_explicit_dispatch_rechecks_policy_and_records_smtp_acceptance(self):
        recipient_policy = _RecipientPolicy()
        transport = _SyntheticTransport()
        service = self.service(recipient_policy=recipient_policy, transport=transport)
        receipt = service.scoped("plugin.ticker").enqueue(
            self.envelope(authorization_ref="ticket:47FL-000001"), idempotency_key="reply-2")
        self.assertEqual(len(recipient_policy.calls), 1)
        result = service.dispatch_once(receipt.outbox_id, worker_ref="worker:explicit")
        self.assertEqual(result.state, "accepted")
        self.assertEqual(len(transport.messages), 1)
        self.assertEqual(len(recipient_policy.calls), 2)
        self.assertEqual(self.store.metadata(receipt.outbox_id)["state"], "accepted")
        self.assertEqual(transport.messages[0]["Message-ID"],
                         "<reply-1@47flare.example>")

    def test_dispatch_uses_stable_fallback_message_id_when_absent(self):
        transport = _SyntheticTransport()
        service = self.service(transport=transport)
        envelope = self.envelope(message_id=None)
        receipt = service.scoped("plugin.ticker").enqueue(
            envelope, idempotency_key="reply-fallback")
        result = service.dispatch_once(receipt.outbox_id, worker_ref="worker:fallback")
        self.assertEqual(result.state, "accepted")
        self.assertEqual(transport.messages[0]["Message-ID"],
                         f"<{receipt.outbox_id.replace('_', '-') }@47flare.example>")

    def test_revoked_recipient_is_denied_immediately_before_submit(self):
        recipient_policy = _RecipientPolicy()
        transport = _SyntheticTransport()
        service = self.service(recipient_policy=recipient_policy, transport=transport)
        receipt = service.scoped("plugin.ticker").enqueue(
            self.envelope(authorization_ref="ticket:47FL-000001"), idempotency_key="reply-3")
        recipient_policy.allowed = False
        result = service.dispatch_once(receipt.outbox_id, worker_ref="worker:explicit")
        self.assertEqual(result.state, "failed")
        self.assertEqual(transport.messages, [])
        self.assertEqual(self.store.metadata(receipt.outbox_id)["error_code"],
                         "recipient_not_authorized")

    def test_uncertain_submission_is_not_dispatched_twice(self):
        transport = _SyntheticTransport(result="uncertain")
        service = self.service(transport=transport)
        receipt = service.scoped("plugin.ticker").enqueue(
            self.envelope(), idempotency_key="reply-uncertain")
        self.assertEqual(service.dispatch_once(receipt.outbox_id,
                         worker_ref="worker:one").state, "uncertain")
        self.assertIsNone(service.dispatch_once(receipt.outbox_id,
                                                worker_ref="worker:two"))
        self.assertEqual(len(transport.messages), 1)

    def test_sender_and_recipient_policies_fail_closed(self):
        service = self.service(sender_policy=_SenderPolicy(allowed=False))
        with self.assertRaisesRegex(CoreMailOutboxError, "sender_not_authorized"):
            service.scoped("plugin.ticker").enqueue(self.envelope(), idempotency_key="denied")
        service = self.service(recipient_policy=_RecipientPolicy(allowed=False))
        with self.assertRaisesRegex(CoreMailOutboxError, "recipient_not_authorized"):
            service.scoped("plugin.ticker").enqueue(self.envelope(), idempotency_key="denied2")


if __name__ == "__main__":
    unittest.main(verbosity=2)
