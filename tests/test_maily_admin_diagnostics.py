import unittest

from maily.plugin import _CoreAuditAdapter


class AuditSink:
    def __init__(self):
        self.events = []
        self.logs = []

    def emit(self, event, fields):
        self.events.append((event, fields))
        return True

    def emit_log(self, event, fields):
        self.logs.append((event, fields))
        return True


class MailyAdminDiagnosticTests(unittest.TestCase):
    def test_refusal_emits_stable_reason_without_caller_supplied_identifiers(self):
        sink = AuditSink()
        audit = _CoreAuditAdapter(sink)
        audit.record('superadmin', 'operation_refused', 'synthetic-address',
            'operation=quota; correlation_id=' + 'a' * 32 +
            '; operation_id=' + 'b' * 32 +
            '; phase=operation_journal; reason_code=operation_conflict; password=never-copy')
        event, fields = sink.events[0]
        self.assertEqual(event, 'mailbox.operation_refused')
        self.assertEqual(fields['reason_code'], 'operation_conflict')
        self.assertEqual(fields['metadata']['phase'], 'operation_journal')
        self.assertEqual(fields['metadata']['operation'], 'quota')
        self.assertNotIn('correlation_id', fields['metadata'])
        self.assertNotIn('operation_id', fields['metadata'])
        self.assertNotIn('password', str(fields))
        self.assertNotIn('synthetic-address', str(fields))

    def test_technical_failure_emits_only_contract_fields(self):
        sink = AuditSink()
        audit = _CoreAuditAdapter(sink)
        audit.technical('stalwart.operation_failed', reason_code='remote_rejected')
        event, fields = sink.logs[0]
        self.assertEqual(event, 'stalwart.operation_failed')
        self.assertEqual(fields['reason_code'], 'remote_rejected')
        self.assertNotIn('password', str(fields))


if __name__ == '__main__':
    unittest.main()
