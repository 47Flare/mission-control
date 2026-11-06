"""Laboratory-only orchestration of the authorizer and in-memory provider."""
import os
from types import MappingProxyType

from database_authorization import MissionControlDatabaseAuthorizer
from sql_read_adapter import AccessDenied, AdapterUnavailable, FakeReadOnlySqlAdapter


class DatabaseReadService:
    def __init__(self, fixtures):
        if os.environ.get('FLAREBO_LAB') != '1':
            raise AdapterUnavailable('Laboratory mode required')
        self._fixtures = MappingProxyType({key: tuple(value) for key, value in fixtures.items()})
        self._authorizer = MissionControlDatabaseAuthorizer()

    def _execute(self, principal, database_id, operation, *args):
        if os.environ.get('FLAREBO_LAB') != '1':
            raise AdapterUnavailable('Laboratory mode required')
        access = self._authorizer.resolve(principal, database_id)
        if access.database_id != database_id:
            raise AccessDenied('Database scope changed')
        tables = self._fixtures.get(access.database_id)
        if tables is None:
            raise AdapterUnavailable('Fake database unavailable')
        adapter = FakeReadOnlySqlAdapter(access, tables)
        try:
            before = self._authorizer.revalidate(access)
            if before != access or before.database_id != database_id:
                raise AccessDenied('Database scope changed')
            result = getattr(adapter, operation)(before, *args)
            after = self._authorizer.revalidate(access)
            if after != access or after.database_id != database_id:
                raise AccessDenied('Database scope changed')
            return result
        finally:
            adapter.close()

    def list_tables(self, principal, database_id):
        return self._execute(principal, database_id, 'list_tables')

    def describe_table(self, principal, database_id, table):
        return self._execute(principal, database_id, 'describe_table', table)

    def read_page(self, principal, database_id, table, columns, cursor=None, page_size=50):
        return self._execute(principal, database_id, 'read_page', table, columns, cursor, page_size)
