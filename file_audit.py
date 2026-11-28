"""Append-only JSONL audit writer for the laboratory file agent."""
import json
import os
import re


_FIELDS = {
    'timestamp', 'hosting_id', 'account_id', 'access_account_id', 'delegated',
    'permission', 'authorization_source', 'actor', 'actor_source', 'service_uid',
    'service_gid', 'operation', 'path_sha256', 'result', 'correlation_id',
}
_HOSTING_IDENTIFIER = re.compile(r'^[0-9a-f]{32}$')
_ACCOUNT_IDENTIFIER = re.compile(r'^(?:[0-9a-f]{32}|acc_[0-9a-f]{32})$')
_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_MAX_RECORD_BYTES = 16 * 1024


class FileAuditError(RuntimeError):
    """Audit state could not be safely persisted."""


class FileAuditLog:
    def __init__(self, path):
        self.path = os.fspath(path)

    @staticmethod
    def _validate(record):
        if not isinstance(record, dict) or set(record) != _FIELDS:
            raise FileAuditError('invalid audit record shape')
        if not isinstance(record['timestamp'], str) or len(record['timestamp']) > 64:
            raise FileAuditError('invalid audit timestamp')
        hosting_id = record['hosting_id']
        if (hosting_id is not None and
                (not isinstance(hosting_id, str) or not _HOSTING_IDENTIFIER.fullmatch(hosting_id))):
            raise FileAuditError('invalid audit identity')
        for field in ('account_id', 'access_account_id'):
            value = record[field]
            if value is not None and (
                    not isinstance(value, str) or not _ACCOUNT_IDENTIFIER.fullmatch(value)):
                raise FileAuditError('invalid audit identity')
        if not isinstance(record['delegated'], bool):
            raise FileAuditError('invalid audit delegation state')
        if record['permission'] is not None and record['permission'] not in (
                'files:view', 'superadmin', 'hosting:storage:measure'):
            raise FileAuditError('invalid audit permission')
        if record['authorization_source'] not in (None, 'mission-control-core-hmac-assertion'):
            raise FileAuditError('invalid audit authorization source')
        if not isinstance(record['actor'], str) or len(record['actor']) > 140:
            raise FileAuditError('invalid audit actor')
        if record['actor_source'] not in (
                'hmac_authenticated_dashboard_assertion',
                'core_service_hmac_assertion', 'agent_service_identity'):
            raise FileAuditError('invalid audit actor source')
        for field in ('service_uid', 'service_gid'):
            if record[field] is not None and (not isinstance(record[field], int) or isinstance(record[field], bool)):
                raise FileAuditError('invalid service identity')
        if record['operation'] not in ('list', 'read', 'measure') or record['result'] not in ('started', 'ok', 'error'):
            raise FileAuditError('invalid audit operation result')
        if not isinstance(record['path_sha256'], str) or not _SHA256.fullmatch(record['path_sha256']):
            raise FileAuditError('invalid audit path digest')
        if record['correlation_id'] is not None and (
                not isinstance(record['correlation_id'], str) or
                not _SHA256.fullmatch(record['correlation_id'])):
            raise FileAuditError('invalid audit correlation')

    def write(self, record):
        self._validate(record)
        line = (json.dumps(record, ensure_ascii=True, separators=(',', ':')) + '\n').encode('utf-8')
        if len(line) > _MAX_RECORD_BYTES:
            raise FileAuditError('audit record too large')
        flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0)
        try:
            fd = os.open(self.path, flags, 0o600)
            try:
                view = memoryview(line)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError('short audit write')
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            raise FileAuditError('audit store unavailable') from exc
