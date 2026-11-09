"""Cross-process tests for the isolated G48 bound OAuth state store."""
from datetime import datetime, timezone
import multiprocessing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from contextlib import closing
from hashlib import sha256
from urllib.parse import parse_qs, urlsplit

from flask import Flask, session

from core.audit_sqlite_lab import SQLiteLabAuditSink
from core.contracts import Identity
from core.oauth import (CoreOAuthFlow, OAuthConfiguration, OAuthFlowError,
                        VerifiedOAuthIdentity)

from core.oauth_lab import (OAuthStateConsumeResult,
                            FlaskSessionBoundOAuthStateStore,
                            SQLiteLabBoundOAuthStateStore)


class _Provider:
    def authorization_url(self, _configuration, state, _nonce):
        return "https://provider.example.invalid/authorize?state=" + state

    def exchange_and_validate(self, _code, configuration, nonce):
        return VerifiedOAuthIdentity(
            configuration.issuer, "synthetic-subject", nonce, True,
            (configuration.client_id,),
        )


class _Sessions:
    def establish(self, _identity):
        pass

    def invalidate(self):
        pass


def _build_flow(lab_root, now):
    app = Flask("g48-synthetic-oauth")
    app.secret_key = "g48-synthetic-session-key-not-real"
    backend = SQLiteLabBoundOAuthStateStore(
        "state.sqlite", lab_root=lab_root, clock=lambda: now, max_age_seconds=60)
    state_store = FlaskSessionBoundOAuthStateStore(backend)
    sessions = _Sessions()
    audit = SQLiteLabAuditSink("audit.sqlite", lab_root=lab_root)
    config = OAuthConfiguration(
        issuer="https://issuer.example.invalid", client_id="synthetic-client",
        redirect_uri="https://app.example.invalid/callback",
    )
    flow = CoreOAuthFlow(
        configuration=config, provider=_Provider(),
        identity_resolver=lambda verified: Identity(
            verified.subject_id, "synthetic-account", "client", True),
        state_store=state_store, sessions=sessions,
        identity_service=sessions, audit=audit,
    )
    return app, flow


def _core_callback_in_process(lab_root, now, state, cookie, code, result_queue):
    app, flow = _build_flow(lab_root, now)
    try:
        with app.test_request_context("/callback", headers={"Cookie": "session=" + cookie}):
            identity = flow.callback(state=state, code=code)
            result_queue.put(("ok", identity.subject_id))
    except OAuthFlowError as exc:
        result_queue.put(("error", exc.code))


def _consume_in_process(database_path, lab_root, state, binding, now, result_queue):
    store = SQLiteLabBoundOAuthStateStore(
        database_path, lab_root=lab_root, clock=lambda: now)
    try:
        result = store.consume(state, binding)
        result_queue.put((result.consumed, result.nonce))
    except Exception as exc:  # report only the exception type to the parent
        result_queue.put(("error", type(exc).__name__))


class G48OAuthStateProcessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="g48-oauth-state-")
        self.root = Path(self.temp.name)
        self.now = datetime(2026, 11, 9, tzinfo=timezone.utc).timestamp()
        self.database = self.root / "state.sqlite"
        self.store = SQLiteLabBoundOAuthStateStore(
            self.database, lab_root=self.root, clock=lambda: self.now,
            max_age_seconds=60,
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_competing_processes_have_exactly_one_consumer(self):
        state, nonce, binding = "s" * 48, "n" * 48, "b" * 48
        self.store.store(state, nonce, binding)
        context = multiprocessing.get_context("spawn")
        results = context.Queue()
        processes = [context.Process(
            target=_consume_in_process,
            args=(str(self.database), str(self.root), state, binding, self.now, results),
        ) for _ in range(2)]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=15)
        try:
            self.assertEqual([process.exitcode for process in processes], [0, 0])
            outcomes = [results.get(timeout=3), results.get(timeout=3)]
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=3)
            results.close()
        self.assertCountEqual(outcomes, [(True, nonce), (False, None)])

    def test_binding_mismatch_does_not_consume_valid_transaction(self):
        state, nonce, binding = "r" * 48, "m" * 48, "b" * 48
        self.store.store(state, nonce, binding)
        rejected = self.store.consume(state, "x" * 48)
        self.assertEqual(rejected, OAuthStateConsumeResult(False))
        accepted = self.store.consume(state, binding)
        self.assertEqual(accepted, OAuthStateConsumeResult(True, nonce))

    def test_state_and_binding_are_not_persisted_in_clear(self):
        state, nonce, binding = "h" * 48, "z" * 48, "q" * 48
        self.store.store(state, nonce, binding)
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute(
                "SELECT state_hash,nonce,binding_hash FROM core_lab_oauth_state_g48"
            ).fetchone()
        self.assertEqual(row[0], sha256(state.encode()).hexdigest())
        self.assertEqual(row[2], sha256(binding.encode()).hexdigest())
        self.assertNotIn(state, row)
        self.assertNotIn(binding, row)
        self.assertEqual(row[1], nonce)  # synthetic nonce needed by the provider fake

    def _start_core_flow(self):
        app, flow = _build_flow(self.root, self.now)
        with app.test_request_context("/start"):
            url = flow.start()
            state = parse_qs(urlsplit(url).query)["state"][0]
            serializer = app.session_interface.get_signing_serializer(app)
            cookie = serializer.dumps(dict(session))
        return app, flow, state, cookie

    def test_core_flow_rejects_other_session_and_replay(self):
        app, flow, state, cookie = self._start_core_flow()
        empty_cookie = app.session_interface.get_signing_serializer(app).dumps({})
        with app.test_request_context("/callback", headers={"Cookie": "session=" + empty_cookie}):
            with self.assertRaisesRegex(OAuthFlowError, "invalid_state"):
                flow.callback(state=state, code="synthetic-code")
        with app.test_request_context("/callback", headers={"Cookie": "session=" + cookie}):
            self.assertEqual(flow.callback(state=state, code="synthetic-code").subject_id,
                             "synthetic-subject")
        with app.test_request_context("/callback", headers={"Cookie": "session=" + cookie}):
            with self.assertRaisesRegex(OAuthFlowError, "invalid_state"):
                flow.callback(state=state, code="synthetic-code")

    def test_core_callbacks_compete_across_processes_and_audit_stays_sanitized(self):
        _app, _flow, state, cookie = self._start_core_flow()
        context = multiprocessing.get_context("spawn")
        results = context.Queue()
        processes = [context.Process(
            target=_core_callback_in_process,
            args=(str(self.root), self.now, state, cookie, "synthetic-code", results),
        ) for _ in range(2)]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=20)
        try:
            self.assertEqual([process.exitcode for process in processes], [0, 0])
            outcomes = [results.get(timeout=3), results.get(timeout=3)]
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=3)
            results.close()
        self.assertCountEqual(outcomes, [
            ("ok", "synthetic-subject"), ("error", "invalid_state")])
        with closing(sqlite3.connect(self.root / "audit.sqlite")) as db:
            payload = repr(db.execute(
                "SELECT event,fields_json FROM core_lab_audit").fetchall())
        self.assertNotIn(state, payload)
        self.assertNotIn("synthetic-code", payload)
        self.assertNotIn("synthetic-subject", payload)

    def test_expiry_and_replay_are_rejected(self):
        state, nonce, binding = "e" * 48, "k" * 48, "c" * 48
        self.store.store(state, nonce, binding)
        self.now += 60
        expired = self.store.consume(state, binding)
        self.assertEqual(expired, OAuthStateConsumeResult(False))
        self.assertEqual(self.store.consume(state, binding), OAuthStateConsumeResult(False))

    def test_store_failure_is_an_exception_not_a_valid_rejection(self):
        unavailable_dir = self.root / "gone"
        unavailable_dir.mkdir()
        path = unavailable_dir / "state.sqlite"
        store = SQLiteLabBoundOAuthStateStore(path, lab_root=self.root)
        path.unlink()
        unavailable_dir.rmdir()
        with self.assertRaises(Exception) as error:
            store.consume("f" * 48, "d" * 48)
        self.assertIn(type(error.exception).__name__, {"OperationalError", "DatabaseError"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
