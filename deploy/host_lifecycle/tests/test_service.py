from contextlib import contextmanager
from dataclasses import replace
import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from deploy.host_lifecycle.service import (
    ApprovedRelease,
    Ed25519LeaseVerifier,
    FlockDeploymentLock,
    HostLifecycleCatalog,
    HostLifecycleService,
    HostOperationIntent,
    LeaseClaims,
    LifecycleError,
    SQLiteOperationLedger,
)


class FakeVerifier:
    def __init__(self, claims):
        self.claims = claims

    def verify(self, signed_lease):
        if signed_lease != b"signed":
            raise ValueError("bad signature")
        return self.claims


class FakeLock:
    def __init__(self):
        self.entries = 0

    @contextmanager
    def exclusive(self):
        self.entries += 1
        yield


class AdvancingLock(FakeLock):
    def __init__(self, clock, advance):
        super().__init__()
        self.clock = clock
        self.advance = advance

    @contextmanager
    def exclusive(self):
        self.entries += 1
        self.clock[0] += self.advance
        yield


class FakeAdapter:
    def __init__(self, result=None, error=None):
        self.result = result or {"status": "installed", "release_id": "mcp-07b618f",
                                 "archive_hash_attested": False}
        self.error = error
        self.calls = []

    def execute(self, intent, release, operation_id, referenced_operation=None):
        self.calls.append((intent.action, release.release_id, operation_id))
        if self.error:
            raise self.error
        return self.result


class HostLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.ledger = SQLiteOperationLedger(
            Path(self.temp.name) / "state" / "operations.sqlite3", require_root_owner=False)
        self.adapter = FakeAdapter()
        self.release = ApprovedRelease(
            "mcp-07b618f", "a" * 64, "f" * 40, self.adapter,
            frozenset({"install", "verify", "rollback", "recover"}))
        self.catalog = HostLifecycleCatalog({"mission-control-mcp": {self.release.release_id: self.release}})
        self.raw = {
            "component_id": "mission-control-mcp",
            "host_id": "lab-host",
            "action": "install",
            "release_id": self.release.release_id,
            "artifact_sha256": self.release.artifact_sha256,
            "idempotency_key": "operation-key-0001",
            "request_id": "1" * 32,
            "desired_generation": 7,
        }
        self.intent = HostOperationIntent.parse(self.raw)
        self.clock_value = 2_000_000_000
        self.claims = LeaseClaims(
            lease_id="2" * 32,
            principal_ref="3" * 64,
            host_id="lab-host", component_id="mission-control-mcp", action="install",
            release_id=self.release.release_id, artifact_sha256=self.release.artifact_sha256,
            session_version=1, gateway_id="core-gateway",
            capability="host-lifecycle:mission-control-mcp:install",
            intent_digest=self.intent.digest,
            request_id=self.intent.request_id,
            nonce="4" * 32,
            issued_at=self.clock_value,
            expires_at=self.clock_value + 60,
            policy_revision=4,
        )
        self.lock = FakeLock()
        self.service = HostLifecycleService(
            lease_verifier=FakeVerifier(self.claims), catalog=self.catalog,
            ledger=self.ledger, deployment_lock=self.lock, host_id="lab-host",
            gateway_id="core-gateway", authorization_revalidator=lambda claims, intent: True,
            clock=lambda: self.clock_value)

    def test_host_ledger_schema_v2_reopens_idempotently(self):
        reopened = SQLiteOperationLedger(self.ledger.path, require_root_owner=False)
        self.assertEqual(reopened.path, self.ledger.path)
        db = sqlite3.connect(self.ledger.path)
        try:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
        finally:
            db.close()

    def test_host_ledger_rejects_invalid_v2_schema(self):
        path = Path(self.temp.name) / "state" / "invalid.sqlite3"
        db = sqlite3.connect(path)
        try:
            db.execute("PRAGMA user_version=2")
        finally:
            db.close()
        path.chmod(0o600)
        with self.assertRaisesRegex(LifecycleError, "host_ledger_schema_invalid"):
            SQLiteOperationLedger(path, require_root_owner=False)

    def test_host_ledger_rejects_unknown_schema_version(self):
        path = Path(self.temp.name) / "state" / "future.sqlite3"
        db = sqlite3.connect(path)
        try:
            db.execute("PRAGMA user_version=99")
        finally:
            db.close()
        path.chmod(0o600)
        with self.assertRaisesRegex(LifecycleError, "host_ledger_schema_unsupported"):
            SQLiteOperationLedger(path, require_root_owner=False)

    def test_strict_request_rejects_paths_commands_and_urls(self):
        for key, value in (("path", "/etc/passwd"), ("command", "id"),
                           ("url", "https://example.invalid/artifact")):
            with self.subTest(key=key):
                raw = dict(self.raw, **{key: value})
                with self.assertRaisesRegex(LifecycleError, "host_operation_shape_invalid"):
                    HostOperationIntent.parse(raw)

    def test_unhashable_action_is_rejected_with_bounded_error(self):
        raw = dict(self.raw, action=["install"])
        with self.assertRaisesRegex(LifecycleError, "host_action_invalid"):
            HostOperationIntent.parse(raw)

    def test_dispatch_requires_matching_lease_catalog_and_global_lock(self):
        result = self.service.execute(self.raw, b"signed")
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(result["result"]["archive_hash_attested"], False)
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.lock.entries, 1)
        events = self.ledger.pending_audit()
        self.assertEqual([row["payload"]["event"] for row in events], [
            "host_lifecycle.operation_accepted", "host_lifecycle.operation_succeeded"])

    def test_repeat_same_idempotency_returns_record_without_second_mutation(self):
        first = self.service.execute(self.raw, b"signed")
        retry_request = dict(self.raw, request_id="a" * 32)
        retry_intent = HostOperationIntent.parse(retry_request)
        refreshed = replace(self.claims, nonce="5" * 32,
                            request_id=retry_intent.request_id,
                            intent_digest=retry_intent.digest,
                            issued_at=self.clock_value + 1,
                            expires_at=self.clock_value + 61)
        retry = HostLifecycleService(
            lease_verifier=FakeVerifier(refreshed), catalog=self.catalog, ledger=self.ledger,
            deployment_lock=self.lock, host_id="lab-host", gateway_id="core-gateway",
            authorization_revalidator=lambda claims, intent: True,
            clock=lambda: self.clock_value + 1)
        second = retry.execute(retry_request, b"signed")
        self.assertEqual(second["operation_id"], first["operation_id"])
        self.assertTrue(second["replayed"])
        self.assertEqual(len(self.adapter.calls), 1)

    def test_idempotency_key_cannot_be_reused_for_another_intent(self):
        self.service.execute(self.raw, b"signed")
        changed = dict(self.raw, desired_generation=8, request_id="b" * 32)
        intent = HostOperationIntent.parse(changed)
        claims = replace(self.claims, intent_digest=intent.digest,
                         request_id=intent.request_id, nonce="6" * 32)
        service = HostLifecycleService(
            lease_verifier=FakeVerifier(claims), catalog=self.catalog, ledger=self.ledger,
            deployment_lock=self.lock, host_id="lab-host", gateway_id="core-gateway",
            authorization_revalidator=lambda claims, intent: True,
            clock=lambda: self.clock_value)
        with self.assertRaisesRegex(LifecycleError, "host_idempotency_conflict"):
            service.execute(changed, b"signed")
        self.assertEqual(len(self.adapter.calls), 1)

    def test_replay_expiry_scope_and_intent_binding_fail_closed(self):
        self.service.execute(self.raw, b"signed")
        with self.assertRaisesRegex(LifecycleError, "host_lease_invalid"):
            self.service.execute(dict(self.raw, idempotency_key="another-key-00001"), b"wrong")
        replay = HostLifecycleService(
            lease_verifier=FakeVerifier(self.claims), catalog=self.catalog, ledger=self.ledger,
            deployment_lock=self.lock, host_id="lab-host", gateway_id="core-gateway",
            authorization_revalidator=lambda claims, intent: True,
            clock=lambda: self.clock_value)
        with self.assertRaisesRegex(LifecycleError, "host_lease_replay"):
            replay.execute(self.raw, b"signed")

        bad_scope_claims = replace(self.claims, nonce="7" * 32,
                                   capability="host-lifecycle:mission-control-mcp:rollback")
        bad_scope = HostLifecycleService(
            lease_verifier=FakeVerifier(bad_scope_claims), catalog=self.catalog,
            ledger=self.ledger, deployment_lock=self.lock, host_id="lab-host",
            gateway_id="core-gateway", authorization_revalidator=lambda claims, intent: True,
            clock=lambda: self.clock_value)
        with self.assertRaisesRegex(LifecycleError, "host_lease_scope_mismatch"):
            bad_scope.execute(dict(self.raw, idempotency_key="another-key-00001"), b"signed")

    def test_approval_hash_mismatch_is_rejected_before_adapter(self):
        wrong = dict(self.raw, artifact_sha256="b" * 64,
                     idempotency_key="another-key-00001")
        intent = HostOperationIntent.parse(wrong)
        claims = replace(self.claims, nonce="8" * 32, intent_digest=intent.digest,
                         artifact_sha256=wrong["artifact_sha256"])
        service = HostLifecycleService(
            lease_verifier=FakeVerifier(claims), catalog=self.catalog, ledger=self.ledger,
            deployment_lock=self.lock, host_id="lab-host", gateway_id="core-gateway",
            authorization_revalidator=lambda claims, intent: True,
            clock=lambda: self.clock_value)
        with self.assertRaisesRegex(LifecycleError, "host_artifact_not_approved"):
            service.execute(wrong, b"signed")
        self.assertEqual(self.adapter.calls, [])

    def test_invalid_lease_window_is_rejected(self):
        invalid = replace(self.claims, nonce="9" * 32,
                          issued_at=self.clock_value, expires_at=self.clock_value + 121)
        service = HostLifecycleService(
            lease_verifier=FakeVerifier(invalid), catalog=self.catalog, ledger=self.ledger,
            deployment_lock=self.lock, host_id="lab-host", gateway_id="core-gateway",
            authorization_revalidator=lambda claims, intent: True,
            clock=lambda: self.clock_value)
        with self.assertRaisesRegex(LifecycleError, "host_lease_expired"):
            service.execute(self.raw, b"signed")
        self.assertEqual(self.adapter.calls, [])

    def test_lease_is_revalidated_after_lock_acquisition(self):
        clock = [self.clock_value]
        claims = replace(self.claims, expires_at=self.clock_value + 1)
        lock = AdvancingLock(clock, 2)
        service = HostLifecycleService(
            lease_verifier=FakeVerifier(claims), catalog=self.catalog,
            ledger=self.ledger, deployment_lock=lock, host_id="lab-host",
            gateway_id="core-gateway", authorization_revalidator=lambda claims, intent: True,
            clock=lambda: clock[0])
        with self.assertRaisesRegex(LifecycleError, "host_lease_expired"):
            service.execute(self.raw, b"signed")
        self.assertEqual(lock.entries, 1)
        self.assertEqual(self.adapter.calls, [])

    def test_adapter_uncertain_outcome_is_not_reported_as_success(self):
        self.adapter.error = RuntimeError("never exposed")
        result = self.service.execute(self.raw, b"signed")
        self.assertEqual(result["status"], "recovery_required")
        self.assertEqual(result["reason_code"], "host_adapter_outcome_unknown")
        status = self.ledger.status(result["operation_id"])
        self.assertEqual(status["status"], "recovery_required")

    def test_adapter_cannot_write_arbitrary_result_fields_to_journal(self):
        self.adapter.result = {"status": "installed", "secret": "redacted"}
        result = self.service.execute(self.raw, b"signed")
        self.assertEqual(result["status"], "recovery_required")
        self.assertEqual(result["reason_code"], "host_adapter_result_invalid")
        self.assertNotIn("secret", json.dumps(self.ledger.status(result["operation_id"])))

    def test_recovery_and_rollback_require_operation_reference(self):
        for action in ("rollback", "recover"):
            raw = dict(self.raw, action=action, idempotency_key=f"operation-key-{action}")
            with self.assertRaisesRegex(LifecycleError, "host_operation_reference_invalid"):
                HostOperationIntent.parse(raw)
            raw["referenced_operation_id"] = "a" * 32
            self.assertEqual(HostOperationIntent.parse(raw).referenced_operation_id, "a" * 32)

    def test_missing_rollback_reference_is_failed_before_adapter_not_recovery_required(self):
        raw = dict(self.raw, action="rollback", release_id="mcp-07b618f",
                   idempotency_key="rollback-reference-0001",
                   request_id="e" * 32, referenced_operation_id="f" * 32)
        intent = HostOperationIntent.parse(raw)
        release = ApprovedRelease(
            "mcp-07b618f", "a" * 64, "f" * 40, self.adapter,
            frozenset({"rollback"}))
        catalog = HostLifecycleCatalog({"mission-control-mcp": {release.release_id: release}})
        claims = replace(self.claims,
                         capability="host-lifecycle:mission-control-mcp:rollback",
                         action="rollback", release_id=intent.release_id,
                         artifact_sha256=intent.artifact_sha256,
                         intent_digest=intent.digest, request_id=intent.request_id,
                         nonce="a" * 32)
        service = HostLifecycleService(
            lease_verifier=FakeVerifier(claims), catalog=catalog, ledger=self.ledger,
            deployment_lock=self.lock, host_id="lab-host", gateway_id="core-gateway",
            authorization_revalidator=lambda claims, intent: True,
            clock=lambda: self.clock_value)

        with self.assertRaisesRegex(LifecycleError, "host_operation_reference_not_found"):
            service.execute(raw, b"signed")

        rows = self.ledger.pending_audit()
        self.assertEqual([row["payload"]["event"] for row in rows], [
            "host_lifecycle.operation_accepted", "host_lifecycle.operation_failed"])
        operation = self.ledger.status(rows[-1]["payload"]["operation_id"])
        self.assertEqual(operation["status"], "failed")
        self.assertEqual(operation["reason_code"], "host_operation_reference_not_found")
        self.assertEqual(self.adapter.calls, [])

    def test_gateway_ed25519_lease_format_validates_signature_issuer_audience_and_request(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw)
        claims = {
            "iss": "mission-control-core", "aud": "47flare-host-lifecycle",
            "lease_id": "2" * 32, "principal_ref": "3" * 64,
            "host_id": "lab-host", "component_id": "mission-control-mcp",
            "action": "install", "release_id": self.release.release_id,
            "artifact_sha256": self.release.artifact_sha256,
            "session_version": 1, "gateway_id": "core-gateway",
            "capability": "host-lifecycle:mission-control-mcp:install",
            "intent_digest": self.intent.digest, "request_id": self.intent.request_id,
            "nonce": "4" * 32, "issued_at": self.clock_value,
            "expires_at": self.clock_value + 60, "policy_revision": 4,
        }
        payload = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()
        payload_part = base64.urlsafe_b64encode(payload).decode().rstrip("=")
        key_id = "devops-2026-01"
        signing_input = b"47flare-host-lifecycle-lease-v1\n" + key_id.encode() + b"\n" + payload
        signature = base64.urlsafe_b64encode(key.sign(signing_input)).decode().rstrip("=")
        verifier = Ed25519LeaseVerifier({key_id: public})
        token = f"v1.{key_id}.{payload_part}.{signature}".encode()
        verified = verifier.verify(token)
        self.assertEqual(verified.request_id, self.intent.request_id)
        self.assertEqual(verified.intent_digest, self.intent.digest)

        with self.assertRaisesRegex(LifecycleError, "host_lease_invalid"):
            verifier.verify(token[:-1] + (b"A" if token[-1:] != b"A" else b"B"))

        claims["iss"] = "other-service"
        bad_payload = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()
        bad_part = base64.urlsafe_b64encode(bad_payload).decode().rstrip("=")
        bad_sig = base64.urlsafe_b64encode(key.sign(
            b"47flare-host-lifecycle-lease-v1\n" + key_id.encode() + b"\n" + bad_payload
        )).decode().rstrip("=")
        with self.assertRaisesRegex(LifecycleError, "host_lease_invalid"):
            verifier.verify(f"v1.{key_id}.{bad_part}.{bad_sig}".encode())

    def test_shared_lock_is_existing_only(self):
        path = Path(self.temp.name) / "missing.lock"
        lock = FlockDeploymentLock(path)
        with self.assertRaisesRegex(LifecycleError, "host_lock_unavailable|host_lock_platform_unsupported"):
            with lock.exclusive():
                pass
        self.assertFalse(path.exists())

    def test_mcp_archive_hash_attestation_remains_false_in_audit(self):
        result = self.service.execute(self.raw, b"signed")
        self.assertFalse(result["result"]["archive_hash_attested"])
        audit = json.dumps([event["payload"] for event in self.ledger.pending_audit()])
        self.assertIn('"archive_hash_attested":false', json.dumps(result["result"], separators=(",", ":")))
        self.assertNotIn("path", audit)


if __name__ == "__main__":
    unittest.main()
