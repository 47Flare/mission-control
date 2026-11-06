"""Unwired MariaDB read adapter; connection creation is injected by the caller."""
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import asdict

from sql_read_adapter import (AccessDenied, AdapterUnavailable, ColumnInfo, ForeignKey,
    IndexColumn, InvalidIdentifier, InvalidPageRequest, ObjectNotFound, Page,
    ResourceLimitExceeded, TableDescription, TableInfo)


class MariaDBReadAdapter:
    def __init__(self, access, connection_factory, *, cursor_key, cursor_store, clock=time.time):
        if not isinstance(cursor_key, bytes) or len(cursor_key) < 32:
            raise ValueError('Cursor key must contain at least 32 bytes')
        self._cursor_key = cursor_key
        self._cursor_store = cursor_store
        self._clock = clock
        self._access = access
        self._connection = None
        self._closed = False
        try:
            self._connection = connection_factory()
        except Exception as exc:
            raise AdapterUnavailable('Database connection unavailable') from None

    @staticmethod
    def _quote(value):
        if not isinstance(value, str) or not value or len(value) > 64 or '\x00' in value:
            raise InvalidIdentifier('Invalid identifier')
        return '`' + value.replace('`', '``') + '`'

    def _check(self, access):
        if self._closed:
            raise AdapterUnavailable('Adapter is closed')
        if access != self._access:
            raise AccessDenied('Database scope mismatch')

    def _query(self, sql, params):
        cursor = None
        try:
            cursor = self._connection.cursor()
            cursor.execute(sql, params)
            return cursor.fetchall()
        except Exception:
            self.close()
            raise AdapterUnavailable('Database read unavailable') from None
        finally:
            if cursor is not None:
                cursor.close()

    def list_tables(self, access):
        self._check(access)
        rows = self._query('SELECT TABLE_NAME,TABLE_TYPE,TABLE_ROWS,DATA_LENGTH,INDEX_LENGTH,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=%s ORDER BY TABLE_NAME LIMIT 201', (access.database_name,))
        if len(rows) > 200:
            raise ResourceLimitExceeded('Table limit exceeded')
        return tuple(TableInfo(r[0], 'view' if r[1] == 'VIEW' else 'table', r[2], r[3], r[4], r[5]) for r in rows)

    def describe_table(self, access, table):
        self._check(access)
        if table not in {item.name for item in self.list_tables(access)}:
            raise ObjectNotFound('Table not found')
        params = (access.database_name, table)
        cols = self._query('SELECT COLUMN_NAME,ORDINAL_POSITION,DATA_TYPE,COLUMN_TYPE,IS_NULLABLE,COLUMN_DEFAULT,EXTRA FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s ORDER BY ORDINAL_POSITION LIMIT 201', params)
        if len(cols) > 200:
            raise ResourceLimitExceeded('Metadata limit exceeded')
        indexes = self._query('SELECT INDEX_NAME,SEQ_IN_INDEX,COLUMN_NAME,NON_UNIQUE,COLLATION FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s ORDER BY INDEX_NAME,SEQ_IN_INDEX LIMIT 201', params)
        keys = self._query('SELECT CONSTRAINT_NAME,COLUMN_NAME,REFERENCED_TABLE_SCHEMA,REFERENCED_TABLE_NAME,REFERENCED_COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s AND REFERENCED_TABLE_NAME IS NOT NULL ORDER BY CONSTRAINT_NAME,ORDINAL_POSITION LIMIT 201', params)
        if len(indexes) > 200 or len(keys) > 200:
            raise ResourceLimitExceeded('Metadata limit exceeded')
        columns = tuple(ColumnInfo(r[0],r[1],r[2],r[3],r[4]=='YES',r[5], 'GENERATED' in (r[6] or '').upper()) for r in cols)
        idx = tuple(IndexColumn(r[0],r[1],r[2],not bool(r[3]),r[0]=='PRIMARY', 'DESC' if r[4]=='D' else 'ASC') for r in indexes)
        # Restrict cross-schema relationships; unreported rules remain unknown.
        fk = tuple(ForeignKey(r[0],(r[1],),r[2],r[3],(r[4],),'UNKNOWN','UNKNOWN') for r in keys if r[2]==access.database_name)
        return TableDescription(columns,idx,fk)

    def read_page(self, access, table, columns, cursor=None, page_size=50):
        self._check(access)
        if type(page_size) is not int or not 1 <= page_size <= 200 or not columns or len(columns)>20 or len(set(columns)) != len(columns):
            raise InvalidPageRequest('Invalid page request')
        description = self.describe_table(access, table)
        allowed = {c.name for c in description.columns}
        if any(c not in allowed for c in columns):
            raise ObjectNotFound('Column not found')
        primary = [i.column_name for i in description.indexes if i.primary]
        if len(primary) != 1:
            raise InvalidPageRequest('A single-column primary key is required')
        key = primary[0]
        schema = hashlib.sha256(json.dumps(asdict(description), sort_keys=True, default=str).encode()).hexdigest()
        binding = {'access': asdict(access), 'table': table, 'columns': list(columns),
                   'order': [key, 'ASC'], 'schema': schema}
        last = None
        if cursor is not None:
            try:
                if not isinstance(cursor, str) or len(cursor) > 256: raise ValueError
                token, signature = cursor.split('.')
                expected = hmac.new(self._cursor_key, token.encode('ascii'), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(signature, expected): raise ValueError
                data = self._cursor_store.get(token)
                if not data or data['expires'] <= self._clock() or data['binding'] != binding: raise ValueError
                last = data['last']
                if type(last) not in (int, str): raise ValueError
            except Exception:
                raise InvalidPageRequest('Invalid cursor') from None
        names = list(columns)
        sql = 'SELECT ' + ','.join(self._quote(c) for c in names + ([] if key in names else [key]))
        sql += ' FROM ' + self._quote(access.database_name) + '.' + self._quote(table)
        params = []
        if last is not None:
            sql += ' WHERE ' + self._quote(key) + ' > %s'
            params.append(last)
        sql += ' ORDER BY ' + self._quote(key) + ' ASC LIMIT %s'
        params.append(page_size + 1)
        rows = self._query(sql, tuple(params))
        more = len(rows)>page_size
        rows = rows[:page_size]
        key_index = names.index(key) if key in names else len(names)
        next_cursor = None
        if more and rows:
            last_value = rows[-1][key_index]
            if type(last_value) not in (int, str):
                raise InvalidPageRequest('Unsupported pagination key type')
            token = secrets.token_urlsafe(32)
            self._cursor_store[token] = {'binding': binding, 'last': last_value, 'expires': self._clock() + 300}
            signature = hmac.new(self._cursor_key, token.encode('ascii'), hashlib.sha256).hexdigest()
            next_cursor = token + '.' + signature
        output=[]; truncated=False
        for row in rows:
            values=[]
            for value in row[:len(names)]:
                if isinstance(value, (bytes,bytearray,memoryview)):
                    value='[BLOB omitted]'; truncated=True
                elif isinstance(value,str) and len(value.encode())>16384:
                    value=value.encode()[:16384].decode('utf-8','ignore'); truncated=True
                values.append(value)
            output.append(tuple(values))
        if len(json.dumps(output,default=str,ensure_ascii=False).encode()) > 1048576:
            raise ResourceLimitExceeded('Response limit exceeded')
        return Page(tuple(names),tuple(output),next_cursor,None,truncated)

    def close(self):
        if not self._closed:
            self._closed = True
            if self._connection is not None:
                self._connection.close()
