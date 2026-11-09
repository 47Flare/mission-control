"""Adversarial synthetic tests for one-time OAuth state consumption."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import json
import sqlite3
import tempfile
from threading import Barrier
import unittest

from core.audit_sqlite_lab import SQLiteLabAuditSink
from core.contracts import Identity
from core.oauth import (CoreOAuthFlow, OAuthConfiguration, OAuthFlowError,
                        VerifiedOAuthIdentity)
from core.oauth_lab import SQLiteLabOAuthStateStore


class _Provider:
    def __init__(self, *, fail_start=False, fail_callback=False):
        self.fail_start = fail_start
        self.fail_callback = fail_callback
        self.exchange_calls = 0

    def authorization_url(self, _configuration, state, _nonce):
        if self.fail_start:
            raise RuntimeError("synthetic provider start detail")
        return "https://provider.example.invalid/authorize?state=" + state

    def exchange_and_validate(self, _code, configuration, nonce):
        self.exchange_calls += 1
        if self.fail_callback:
            raise RuntimeError("synthetic provider callback detail")
        return VerifiedOAuthIdentity(
            configuration.issuer, "synthetic-subject", nonce, True,
            (configuration.client_id,),
        )


class _Audit:
    def __init__(self, sink):
        self.sink = sink

    def emit(self, event, fields):
        self.sink.emit(event, fields)


class _Sessions:
    """Minimal synthetic session collaborator; these tests target state handling."""
    def establish(self, _identity):
        pass

    def invalidate(self):
        pass


class G47OAuthStateAtomicityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="g47-oauth-state-")
        self.root = Path(self.temp.name)
        self.clock = [datetime(2026, 11, 9, tzinfo=timezone.utc).timestamp()]
        self.store = SQLiteLabOAuthStateStore(
            "state.sqlite", lab_root=self.root,
            clock=lambda: self.clock[0], max_age_seconds=30,
        )
        self.audit = SQLiteLabAuditSink("audit.sqlite", lab_root=self.root)
        self.provider = _Provider()
        self.sessions = _Sessions()
        self.configuration = OAuthConfiguration(
            issuer="https://issuer.example.invalid",
            client_id="synthetic-client",
            redirect_uri="https://app.example.invalid/callback",
        )

    def tearDown(self):
        self.temp.cleanup()

    def flow(self, store=None, provider=None):
        return CoreOAuthFlow(
            configuration=self.configuration,
            provider=provider or self.provider,
            identity_resolver=lambda verified: Identity(
                verified.subject_id, "synthetic-account", "client", True),
            state_store=store or self.store,
            sessions=self.sessions,
            identity_service=self.sessions,
            audit=_Audit(self.audit),
        )

    def test_two_concurrent_callbacks_have_exactly_one_winner(self):
        state, nonce = "s" * 48, "n" * 48
        self.store.store(state, nonce)
        barrier = Barrier(2)

        def callback():
            flow = self.flow()
            barrier.wait(timeout=5)
            try:
                flow.callback(state=state, code="synthetic-code")
                return "won"
            except OAuthFlowError as exc:
                return exc.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: callback(), range(2)))
        self.assertCountEqual(outcomes, ["won", "invalid_state"])
        self.assertEqual(self.provider.exchange_calls, 1)
        self.assertIsNone(self.store.consume(state))

    def test_replay_and_expiry_at_boundary_fail_closed(self):
        state, nonce = "r" * 48, "m" * 48
        self.store.store(state, nonce)
        self.assertEqual(self.store.consume(state), nonce)
        self.assertIsNone(self.store.consume(state))
        self.store.store(state, nonce)
        self.clock[0] += 30
        self.assertIsNone(self.store.consume(state))
        self.assertIsNone(self.store.consume(state))

    def test_unavailable_store_fails_closed_without_raw_values_in_audit(self):
        class Unavailable:
            def store(self, _state, _nonce):
                raise OSError("private store detail")
            def consume(self, _state):
                raise OSError("private store detail")

        flow = self.flow(store=Unavailable())
        with self.assertRaisesRegex(OAuthFlowError, "state_store_unavailable"):
            flow.start()
        with self.assertRaisesRegex(OAuthFlowError, "state_store_unavailable"):
            flow.callback(state="x" * 48, code="synthetic-code")
        payload = self.audit_payload()
        self.assertNotIn("private store detail", payload)
        self.assertNotIn("synthetic-code", payload)
        self.assertNotIn("x" * 48, payload)
        self.assertNotIn("n" * 48, payload)

    def test_pending_state_is_discarded_if_provider_start_fails(self):
        provider = _Provider(fail_start=True)
        flow = self.flow(provider=provider)
        with self.assertRaisesRegex(OAuthFlowError, "provider_error"):
            flow.start()
        with closing(sqlite3.connect(self.store.path)) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM core_lab_oauth_state").fetchone()[0], 0)
        payload = self.audit_payload()
        self.assertNotIn("synthetic provider start detail", payload)

    def test_consumed_state_cannot_be_replayed_after_provider_callback_failure(self):
        state, nonce = "f" * 48, "v" * 48
        self.store.store(state, nonce)
        flow = self.flow(provider=_Provider(fail_callback=True))
        with self.assertRaisesRegex(OAuthFlowError, "provider_error"):
            flow.callback(state=state, code="synthetic-code")
        with self.assertRaisesRegex(OAuthFlowError, "invalid_state"):
            flow.callback(state=state, code="synthetic-code")
        self.assertEqual(flow.provider.exchange_calls, 1)
        payload = self.audit_payload()
        self.assertNotIn(state, payload)
        self.assertNotIn(nonce, payload)
        self.assertNotIn("synthetic-code", payload)
        self.assertNotIn("synthetic provider callback detail", payload)

    def audit_payload(self):
        with closing(sqlite3.connect(self.root / "audit.sqlite")) as db:
            rows = db.execute(
                "SELECT event,fields_json FROM core_lab_audit ORDER BY id"
            ).fetchall()
        return json.dumps(rows)


if __name__ == "__main__":
    unittest.main(verbosity=2)
