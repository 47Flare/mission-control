"""Synthetic tests for the persistent Core OAuth state store."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
import logging
import multiprocessing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from flask import Flask, session

from core.oauth_state_sqlite import (
    FlaskSessionBoundOAuthStateStore,
    OAuthStateConsumeResult,
    SQLiteOAuthStateStore,
)


def _consume_process(path, state, binding, now, output):
    store = SQLiteOAuthStateStore(
        lambda: sqlite3.connect(path, timeout=5), clock=lambda: now,
        max_age_seconds=60,
    )
    result = store.consume(state, binding)
    output.put((result.consumed, result.nonce))


class G49OAuthStateStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="g49-oauth-state-")
        self.root = Path(self.temp.name)
        self.database = self.root / "state.sqlite"
        self.now = datetime(2026, 11, 9, tzinfo=timezone.utc).timestamp()
        self.store = SQLiteOAuthStateStore(
            lambda: sqlite3.connect(self.database, timeout=5),
            clock=lambda: self.now, max_age_seconds=60,
        )
        self.store.prepare_schema()

    def tearDown(self):
        self.temp.cleanup()

    def test_constructor_does_not_open_database_or_create_schema(self):
        calls = []
        store = SQLiteOAuthStateStore(lambda: calls.append(True))
        self.assertEqual(calls, [])
        self.assertIsInstance(store, SQLiteOAuthStateStore)

    def test_thread_consumers_have_exactly_one_winner(self):
        state, nonce, binding = "s" * 48, "n" * 48, "b" * 48
        self.store.store(state, nonce, binding)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.store.consume(state, binding), range(8)))
        self.assertEqual(sum(result.consumed for result in results), 1)
        self.assertEqual(sum(result == OAuthStateConsumeResult(False) for result in results), 7)

    def test_process_consumers_have_exactly_one_winner(self):
        state, nonce, binding = "p" * 48, "q" * 48, "r" * 48
        self.store.store(state, nonce, binding)
        context = multiprocessing.get_context("spawn")
        output = context.Queue()
        processes = [context.Process(
            target=_consume_process,
            args=(str(self.database), state, binding, self.now, output),
        ) for _ in range(2)]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=15)
        try:
            self.assertEqual([process.exitcode for process in processes], [0, 0])
            results = [output.get(timeout=3), output.get(timeout=3)]
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=3)
            output.close()
        self.assertCountEqual(results, [(True, nonce), (False, None)])

    def test_wrong_binding_does_not_consume_and_replay_fails(self):
        state, nonce, binding = "w" * 48, "x" * 48, "y" * 48
        self.store.store(state, nonce, binding)
        self.assertEqual(self.store.consume(state, "z" * 48), OAuthStateConsumeResult(False))
        self.assertEqual(self.store.consume_diagnostic(state, "z" * 48).reason,
                         "binding_mismatch")
        self.assertEqual(self.store.consume(state, binding), OAuthStateConsumeResult(True, nonce))
        self.assertEqual(self.store.consume(state, binding), OAuthStateConsumeResult(False))
        self.assertEqual(self.store.consume_diagnostic(state, binding).reason,
                         "state_not_found")

    def test_expiry_is_rejected_and_removed(self):
        state, nonce, binding = "e" * 48, "f" * 48, "g" * 48
        self.store.store(state, nonce, binding)
        self.now += 60
        self.assertEqual(self.store.consume_diagnostic(state, binding).reason,
                         "state_expired")
        with closing(sqlite3.connect(self.database)) as db:
            count = db.execute("SELECT count(*) FROM core_oauth_state").fetchone()[0]
        self.assertEqual(count, 0)

    def test_schema_is_explicit_and_constructor_does_not_migrate(self):
        path = self.root / "unprepared.sqlite"
        store = SQLiteOAuthStateStore(lambda: sqlite3.connect(path))
        self.assertFalse(path.exists())
        with self.assertRaises(sqlite3.OperationalError):
            store.store("a" * 48, "b" * 48, "c" * 48)

    def test_session_wrapper_keeps_two_pending_tabs_independent(self):
        app = Flask("g49-synthetic-oauth")
        app.secret_key = "synthetic-test-key-only"
        wrapper = FlaskSessionBoundOAuthStateStore(self.store)
        state_a, nonce_a = "a" * 48, "1" * 48
        state_b, nonce_b = "b" * 48, "2" * 48
        with app.test_request_context("/start"):
            wrapper.store(state_a, nonce_a)
            wrapper.store(state_b, nonce_b)
            self.assertEqual(wrapper.consume(state_a), nonce_a)
            self.assertEqual(wrapper.consume(state_a), None)
            self.assertEqual(wrapper.consume(state_b), nonce_b)
            self.assertNotIn(state_a, repr(dict(session)))

    def test_session_binding_is_stable_and_legacy_per_state_markers_are_removed(self):
        app = Flask("g49-synthetic-oauth-binding-migration")
        app.secret_key = "synthetic-test-key-only"
        wrapper = FlaskSessionBoundOAuthStateStore(self.store)
        state_a, nonce_a = "m" * 48, "n" * 48
        state_b, nonce_b = "o" * 48, "p" * 48
        with app.test_request_context("/start"):
            session[wrapper.LEGACY_KEY_PREFIX + "a" * 64] = "old-binding-marker"
            wrapper.store(state_a, nonce_a)
            binding = session[wrapper.SESSION_BINDING_KEY]
            wrapper.store(state_b, nonce_b)
            self.assertEqual(session[wrapper.SESSION_BINDING_KEY], binding)
            self.assertFalse(any(
                key.startswith(wrapper.LEGACY_KEY_PREFIX) for key in session))
            self.assertEqual(wrapper.consume(state_a), nonce_a)
            self.assertEqual(wrapper.consume(state_b), nonce_b)

    def test_session_wrapper_rejects_a_different_session(self):
        app = Flask("g49-synthetic-other-session")
        app.secret_key = "synthetic-test-key-only"
        wrapper = FlaskSessionBoundOAuthStateStore(self.store)
        state, nonce = "c" * 48, "d" * 48
        with app.test_request_context("/start"):
            wrapper.store(state, nonce)
        with app.test_request_context("/callback"):
            self.assertIsNone(wrapper.consume(state))
        with app.test_request_context("/callback"):
            self.assertEqual(wrapper.consume_diagnostic(state).reason,
                             "session_binding_missing")
        with app.test_request_context("/callback"):
            self.assertIsNone(wrapper.consume(state))

    def test_store_failure_is_raised_without_logging_secrets(self):
        state, nonce, binding = "l" * 48, "m" * 48, "n" * 48

        def unavailable():
            raise sqlite3.OperationalError("synthetic store unavailable")

        store = SQLiteOAuthStateStore(unavailable, clock=lambda: self.now)
        with self.assertNoLogs(level="DEBUG"):
            with self.assertRaises(sqlite3.OperationalError):
                store.store(state, nonce, binding)

    def test_state_and_binding_are_hashed_in_database(self):
        state, nonce, binding = "h" * 48, "i" * 48, "j" * 48
        self.store.store(state, nonce, binding)
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute(
                "SELECT state_hash,nonce,binding_hash FROM core_oauth_state"
            ).fetchone()
        self.assertEqual(row[0], sha256(state.encode()).hexdigest())
        self.assertEqual(row[2], sha256(binding.encode()).hexdigest())
        self.assertEqual(row[1], nonce)
        self.assertNotIn(state, row)
        self.assertNotIn(binding, row)


if __name__ == "__main__":
    unittest.main(verbosity=2)
