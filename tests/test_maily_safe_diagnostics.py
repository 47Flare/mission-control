import io
import logging
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from flask import Flask
from maily.handlers import email_manager


class SafeDiagnosticTests(unittest.TestCase):
    def test_structured_log_excludes_address_password_and_exception_text(self):
        app = Flask(__name__)
        audit = Mock()
        app.extensions["maily.core"] = SimpleNamespace(audit=audit)
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        app.logger.addHandler(handler)
        app.logger.setLevel(logging.INFO)
        try:
            with app.app_context():
                email_manager._log_mailbox_create_failure(
                    "c0ffee001122334455667788", "unexpected_failure",
                    "operation_journal_and_pre_jmap_authorization",
                    "maily-test@meireles.47flare.com", exception_type="ProgrammingError")
            output = stream.getvalue()
            self.assertIn("c0ffee001122334455667788", output)
            self.assertIn("ProgrammingError", output)
            self.assertNotIn("maily-test@meireles.47flare.com", output)
            self.assertNotIn("password", output.lower())
            self.assertNotIn("Synthetic-", output)
            audit.record.assert_called_once()
            self.assertNotIn("Synthetic-", repr(audit.record.call_args))
            self.assertNotIn("maily-test@meireles.47flare.com", repr(audit.record.call_args))
        finally:
            app.logger.removeHandler(handler)

    def test_confirmed_create_uses_operation_id_for_safe_correlation(self):
        app = Flask(__name__)
        audit = Mock()
        app.extensions["maily.core"] = SimpleNamespace(audit=audit)
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        app.logger.addHandler(handler)
        app.logger.setLevel(logging.INFO)
        operation_id = "d" * 32
        try:
            with app.app_context():
                email_manager._log_mailbox_create_success(operation_id)
            output = stream.getvalue()
            self.assertIn(f"correlation_id={operation_id}", output)
            self.assertIn(f"operation_id={operation_id}", output)
            self.assertNotIn("maily-test@meireles.47flare.com", output)
            self.assertNotIn("password", output.lower())
            audit.record.assert_called_once()
            self.assertEqual(audit.record.call_args.args[1:3],
                             ("account_create.confirmed", operation_id))
            self.assertIn(f"correlation_id={operation_id}",
                          audit.record.call_args.args[3])
        finally:
            app.logger.removeHandler(handler)


if __name__ == "__main__":
    unittest.main()
