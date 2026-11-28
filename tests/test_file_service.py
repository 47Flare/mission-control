"""Core file-read contract and audit tests use synthetic identities and data."""
import json
import os
import tempfile
import unittest

from file_audit import FileAuditError, FileAuditLog
from file_service import (FileAccessContext, FileReadService,
                          FileServiceContractError, FileServiceUnavailable,
                          StorageMeasureContext)


HOST = '1' * 32
OWNER = 'a' * 32
DELEGATE = 'b' * 32


def context(owner=OWNER, access=OWNER, actor='user:fixture-user', delegated=False):
    return FileAccessContext(HOST, actor, 'user', owner, access, 'files:view', delegated)


class FileServiceTests(unittest.TestCase):
    def test_core_context_is_forwarded_as_signed_claim(self):
        calls = []
        service = FileReadService(lambda *args, **kwargs: calls.append((args, kwargs)) or [])
        auth = context(OWNER, DELEGATE, delegated=True)
        self.assertEqual(service.execute(auth, 'list', 'wp-content', query='style'), [])
        args, kwargs = calls[0]
        self.assertEqual(args, (HOST, auth.actor, 'list', 'wp-content'))
        self.assertEqual(kwargs['authorization_context'], auth.to_claim())
        self.assertEqual(kwargs['query'], 'style')

    def test_context_rejects_missing_or_inconsistent_authorization(self):
        with self.assertRaises(FileServiceUnavailable):
            FileReadService(None)
        with self.assertRaises(FileServiceContractError):
            FileAccessContext(HOST, 'user:x', 'user', OWNER, DELEGATE,
                              'files:view', False)
        with self.assertRaises(FileServiceContractError):
            FileAccessContext.from_claim(HOST, 'user:x', {'issuer': 'browser'})
        with self.assertRaises(FileServiceContractError):
            FileAccessContext.from_claim(HOST, 'user:x', {
                'issuer': 'mission-control-core', 'actor_type': 'user',
                'owner_account_id': OWNER, 'access_account_id': OWNER,
                'permission': 'hosting:view', 'delegated': False})

    def test_service_has_no_write_or_unbounded_argument_surface(self):
        service = FileReadService(lambda *args, **kwargs: None)
        auth = context()
        for operation, kwargs in (('write', {}), ('read', {'query': 'x'}),
                                  ('list', {'unexpected': 'x'})):
            with self.subTest(operation=operation, kwargs=kwargs):
                with self.assertRaises(FileServiceContractError):
                    service.execute(auth, operation, **kwargs)

    def test_storage_measure_context_is_specific_to_core_servers_manager(self):
        context = StorageMeasureContext(HOST, "registry-hosting-a", OWNER)
        claim = context.to_claim()
        self.assertEqual(StorageMeasureContext.from_claim(
            HOST, "plugin:servers-manager", claim), context)
        with self.assertRaises(FileServiceContractError):
            StorageMeasureContext.from_claim(HOST, "user:fixture-user", claim)
        claim["provider_id"] = "sql-manager"
        with self.assertRaises(FileServiceContractError):
            StorageMeasureContext.from_claim(HOST, "plugin:servers-manager", claim)


class FileAuditTests(unittest.TestCase):
    def record(self):
        return {
            'timestamp': '2026-11-07T00:00:00.000+00:00',
            'hosting_id': HOST, 'account_id': OWNER, 'access_account_id': DELEGATE,
            'delegated': True, 'permission': 'files:view',
            'authorization_source': 'mission-control-core-hmac-assertion',
            'actor': 'user:fixture-user',
            'actor_source': 'hmac_authenticated_dashboard_assertion',
            'service_uid': 1001, 'service_gid': 1001,
            'operation': 'read', 'path_sha256': '2' * 64, 'result': 'ok',
            'correlation_id': '3' * 64,
        }

    def test_audit_persists_context_without_path_or_content(self):
        with tempfile.TemporaryDirectory(prefix='filer-audit-') as temp:
            path = os.path.join(temp, 'audit.jsonl')
            event = self.record()
            FileAuditLog(path).write(event)
            with open(path, encoding='utf-8') as stream:
                stored = json.loads(stream.readline())
            self.assertEqual(stored, event)
            serialized = json.dumps(stored)
            self.assertNotIn('/var/www', serialized)
            self.assertNotIn('file contents', serialized)

    def test_audit_rejects_full_path_or_content_fields(self):
        with tempfile.TemporaryDirectory(prefix='filer-audit-') as temp:
            event = self.record()
            event['path'] = '/synthetic/private.txt'
            with self.assertRaises(FileAuditError):
                FileAuditLog(os.path.join(temp, 'audit.jsonl')).write(event)
            self.assertFalse(os.path.exists(os.path.join(temp, 'audit.jsonl')))

    def test_audit_accepts_canonical_core_account_ids_for_storage_measurement(self):
        with tempfile.TemporaryDirectory(prefix='filer-audit-') as temp:
            event = self.record()
            event.update({
                'account_id': 'acc_' + 'a' * 32,
                'access_account_id': 'acc_' + 'a' * 32,
                'delegated': False,
                'permission': 'hosting:storage:measure',
                'actor': 'plugin:servers-manager',
                'actor_source': 'core_service_hmac_assertion',
            })
            path = os.path.join(temp, 'audit.jsonl')
            FileAuditLog(path).write(event)
            with open(path, encoding='utf-8') as stream:
                self.assertEqual(json.loads(stream.readline()), event)

    def test_audit_still_rejects_noncanonical_account_ids(self):
        with tempfile.TemporaryDirectory(prefix='filer-audit-') as temp:
            event = self.record()
            event['account_id'] = 'account-unknown'
            with self.assertRaises(FileAuditError):
                FileAuditLog(os.path.join(temp, 'audit.jsonl')).write(event)


if __name__ == '__main__':
    unittest.main(verbosity=2)
