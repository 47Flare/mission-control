"""Synthetic Core session lifecycle and durable lab audit contract tests."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from contextlib import closing

from flask import Flask, session

from core.audit_sqlite_lab import SQLiteLabAuditSink
from core.csrf import SessionCSRF
from core.legacy_adapters import LegacySessionLifecycle


class CoreSessionAndLabAuditTests(unittest.TestCase):
    def test_session_transition_rotates_csrf_and_logout_invalidates_identity(self):
        app = Flask("synthetic-session-lifecycle")
        app.secret_key = "synthetic-session-key-with-32-bytes-min"
        app.extensions["47flare.csrf"] = SessionCSRF(
            session_token_key="csrf", form_token_fields=("csrf",))
        lifecycle = LegacySessionLifecycle()
        with app.test_request_context("/"):
            session.update(admin_sub="synthetic-admin", csrf="a" * 40)
            original = session["csrf"]
            rotated = lifecycle.rotate_csrf()
            self.assertNotEqual(rotated, original)
            self.assertEqual(session["csrf"], rotated)
            lifecycle.invalidate()
            self.assertNotIn("admin_sub", session)
            self.assertGreaterEqual(len(session["csrf"]), 32)

    def test_lab_audit_persists_synthetic_actor_scope_and_event(self):
        with tempfile.TemporaryDirectory(prefix="core-audit-lab-") as directory:
            sink = SQLiteLabAuditSink("audit.sqlite", lab_root=directory)
            sink.emit("authorization.delegation_revoked", {
                "actor": "synthetic-user-1",
                "scope": {"client": "a" * 32, "permission": "tickets:view"},
                "result": "revoked",
            })
            with closing(sqlite3.connect(Path(directory) / "audit.sqlite")) as db:
                row = db.execute(
                    "SELECT occurred_at,event,fields_json FROM core_lab_audit"
                ).fetchone()
            self.assertIsNotNone(row)
            self.assertTrue(row[0].endswith("+00:00"))
            self.assertEqual(row[1], "authorization.delegation_revoked")
            self.assertEqual(json.loads(row[2])["result"], "revoked")

    def test_lab_audit_rejects_paths_outside_root_and_sensitive_fields(self):
        with tempfile.TemporaryDirectory(prefix="core-audit-lab-") as directory:
            sink = SQLiteLabAuditSink("audit.sqlite", lab_root=directory)
            with self.assertRaisesRegex(ValueError, "inside lab_root"):
                SQLiteLabAuditSink(Path(directory).parent / "outside.sqlite",
                                   lab_root=directory)
            with self.assertRaisesRegex(ValueError, "sensitive audit field"):
                sink.emit("auth.login", {"access_token": "synthetic-secret"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
