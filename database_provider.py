"""Backend-only provider selection for authorized database reads."""
from __future__ import annotations

import json
import configparser
import os
import stat
from pathlib import Path

from database_authorization import MissionControlDatabaseAuthorizer
from database_read_service import DatabaseReadService
from mariadb_connection_factory import MariaDBConnectionSettings, PyMySQLConnectionFactory
from mariadb_read_adapter import MariaDBReadAdapter
from sql_read_adapter import AccessDenied, AdapterUnavailable, SqlEndpoint


class ProtectedSqlConfig:
    """Load non-secret endpoint, CA and credential-file references from JSON."""

    def __init__(self, path):
        self.path = Path(path)
        self._config = self._read_json(self.path, require_private=True)

    @staticmethod
    def _read_json(path, *, require_private):
        try:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode) or (require_private and info.st_mode & 0o077):
                raise AdapterUnavailable('SQL configuration permissions are unsafe')
            return json.loads(path.read_text(encoding='utf-8'))
        except AdapterUnavailable:
            raise
        except Exception:
            raise AdapterUnavailable('SQL configuration unavailable') from None

    def endpoint(self, server_id):
        row = self._config.get('servers', {}).get(server_id)
        if not isinstance(row, dict):
            raise AdapterUnavailable('SQL endpoint unavailable')
        return SqlEndpoint(server_id=server_id, driver='mariadb', hostname=row['host'],
                           port=int(row.get('port', 3306)), tls_required=True,
                           credential_ref=row['credentials_file'])

    def credentials(self, reference):
        try:
            if not hasattr(os, 'geteuid') or not hasattr(os, 'O_NOFOLLOW'):
                raise ValueError('Secure file validation unsupported')
            fd = os.open(reference, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0))
            with os.fdopen(fd, 'r', encoding='utf-8') as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o077 or info.st_size > 16384:
                    raise ValueError('Unsafe credential file')
                parser = configparser.ConfigParser(interpolation=None, strict=True)
                parser.read_file(stream)
            if parser.defaults() or parser.sections() != ['client'] or set(parser['client']) != {'user', 'password', 'host', 'port'}:
                raise ValueError('Invalid credential fields')
            data = parser['client']
            port = int(data['port'])
            if not all(data[key].strip() for key in ('user', 'password', 'host')) or not 1 <= port <= 65535:
                raise ValueError('Invalid credential values')
            return {'username': data['user'], 'password': data['password'], 'host': data['host'], 'port': port}
        except Exception:
            raise AdapterUnavailable('SQL credentials unavailable') from None

    def factory(self, server_id):
        endpoint = self.endpoint(server_id)
        row = self._config['servers'][server_id]
        def checked_credentials(reference):
            data = self.credentials(reference)
            if data['host'] != endpoint.hostname or data['port'] != endpoint.port:
                raise AdapterUnavailable('SQL endpoint mismatch')
            return {'username': data['username'], 'password': data['password']}
        connection_factory = PyMySQLConnectionFactory(
            endpoint, checked_credentials,
            MariaDBConnectionSettings(ca_file=row['ca_file']))
        key = bytes.fromhex(row['cursor_hmac_key'])
        if len(key) < 32:
            raise AdapterUnavailable('SQL cursor configuration unavailable')
        return endpoint, connection_factory, key


class SqlProviderService:
    """Production read orchestration; all scopes resolve through Mission Control ACLs."""

    def __init__(self, config, *, cursor_store, adapter_type=MariaDBReadAdapter, audit_event=None):
        self._config = config
        self._cursor_store = cursor_store
        self._adapter_type = adapter_type
        self._audit_event = audit_event or (lambda *_args: None)
        self._authorizer = MissionControlDatabaseAuthorizer()

    def _audit(self, principal, database_id, operation, outcome, access=None):
        try:
            self._audit_event(getattr(principal, 'actor_id', 'unknown'), database_id, operation, outcome, access)
        except Exception:
            pass

    def _execute(self, principal, database_id, operation, *args):
        if os.environ.get('FLAREBO_LAB') == '1':
            raise AdapterUnavailable('Real SQL provider is unavailable in laboratory mode')
        try:
            access = self._authorizer.resolve(principal, database_id)
        except Exception:
            self._audit(principal, database_id, operation, 'denied')
            raise
        adapter = None
        try:
            endpoint, connection_factory, key = self._config.factory(access.server_id)
            if endpoint.server_id != access.server_id:
                raise AdapterUnavailable('SQL endpoint mismatch')
            adapter = self._adapter_type(access, connection_factory, cursor_key=key,
                                         cursor_store=self._cursor_store)
            if self._authorizer.revalidate(access) != access:
                raise AdapterUnavailable('Database authorization changed')
            result = getattr(adapter, operation)(access, *args)
            if self._authorizer.revalidate(access) != access:
                raise AdapterUnavailable('Database authorization changed')
            self._audit(principal, database_id, operation, 'success', access)
            return result
        except Exception as exc:
            self._audit(principal, database_id, operation,
                        'denied' if isinstance(exc, AccessDenied) else 'failed', access)
            raise
        finally:
            if adapter is not None:
                adapter.close()

    def list_tables(self, principal, database_id):
        return self._execute(principal, database_id, 'list_tables')

    def describe_table(self, principal, database_id, table):
        return self._execute(principal, database_id, 'describe_table', table)

    def read_page(self, principal, database_id, table, columns, cursor=None, page_size=50):
        return self._execute(principal, database_id, 'read_page', table, columns, cursor, page_size)

    def describe_table(self, principal, database_id, table):
        return self._execute(principal, database_id, 'describe_table', table)

    def read_page(self, principal, database_id, table, columns, cursor=None, page_size=50):
        return self._execute(principal, database_id, 'read_page', table, columns, cursor, page_size)
