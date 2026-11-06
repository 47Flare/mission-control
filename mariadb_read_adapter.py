"""Unwired MariaDB read adapter; connection creation is injected by the caller."""
import hashlib
import base64
import json
import secrets
import socket
import time
from dataclasses import asdict
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sql_read_adapter import (AccessDenied, AdapterUnavailable, ColumnInfo, ForeignKey,
    IndexColumn, InvalidIdentifier, InvalidPageRequest, ObjectNotFound, Page,
    QueryTimeout, ResourceLimitExceeded, TableDescription, TableInfo)


class MariaDBReadAdapter:
    def __init__(self, access, connection_factory, *, cursor_key, cursor_store, clock=time.time):
        if not isinstance(cursor_key, bytes) or len(cursor_key) < 32:
            raise ValueError('Cursor key must contain at least 32 bytes')
        self._cursor_key = hashlib.sha256(b'sql-eler-cursor-aead-v1\x00' + cursor_key).digest()
        self._clock = clock
        self._access = access
        self._connection = None
        self._closed = False
        try:
            self._connection = connection_factory(access.database_name)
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

    def _query(self, sql, params, max_rows):
        cursor = None
        try:
            cursor = self._connection.cursor()
            # MariaDB server-side execution ceiling, independent of socket timeout.
            cursor.execute('SET STATEMENT max_statement_time=5 FOR ' + sql, params)
            # The factory must configure an unbuffered/server-side cursor. Read
            # at most the requested bound plus one row to detect overflow.
            rows = cursor.fetchmany(max_rows + 1)
            if len(rows) > max_rows:
                raise ResourceLimitExceeded('Query result limit exceeded')
            return rows
        except ResourceLimitExceeded:
            self.close()
            raise
        except Exception as exc:
            self.close()
            code = exc.args[0] if getattr(exc, 'args', None) and type(exc.args[0]) is int else None
            if isinstance(exc, (TimeoutError, socket.timeout)) or code in (1969, 3024):
                raise QueryTimeout('Database read timed out') from None
            raise AdapterUnavailable('Database read unavailable') from None
        finally:
            if cursor is not None:
                try:
                    cursor.close()
                except Exception:
                    self.close()

    @staticmethod
    def _binding_hash(binding):
        return hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()

    def _encode_cursor(self, binding, last_value):
        data = json.dumps({'b': self._binding_hash(binding), 'p': last_value,
                           'e': int(self._clock()) + 300}, separators=(',', ':'), ensure_ascii=False).encode()
        nonce = secrets.token_bytes(12)
        token = base64.urlsafe_b64encode(nonce + AESGCM(self._cursor_key).encrypt(nonce, data, b'sql-eler-cursor-v1')).rstrip(b'=').decode('ascii')
        if len(token) > 8192:
            raise InvalidPageRequest('Pagination key exceeds cursor limit')
        return token

    def _decode_cursor(self, cursor, binding):
        try:
            if not isinstance(cursor, str) or not cursor or len(cursor) > 8192:
                raise ValueError
            raw = base64.b64decode(cursor + '=' * (-len(cursor) % 4), altchars=b'-_', validate=True)
            if base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii') != cursor:
                raise ValueError
            if len(raw) < 29:
                raise ValueError
            data = json.loads(AESGCM(self._cursor_key).decrypt(raw[:12], raw[12:], b'sql-eler-cursor-v1'))
            if set(data) != {'b', 'p', 'e'} or type(data['e']) is not int or data['e'] <= self._clock() or data['b'] != self._binding_hash(binding):
                raise ValueError
            return data['p']
        except Exception:
            raise InvalidPageRequest('Invalid cursor') from None

    def list_tables(self, access):
        self._check(access)
        rows = self._query('SELECT TABLE_NAME,TABLE_TYPE,TABLE_ROWS,DATA_LENGTH,INDEX_LENGTH,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=%s ORDER BY TABLE_NAME LIMIT 201', (access.database_name,), 200)
        result = tuple(TableInfo(r[0], 'view' if r[1] == 'VIEW' else 'table', r[2], r[3], r[4], r[5]) for r in rows)
        if len(json.dumps([asdict(item) for item in result], default=str, ensure_ascii=False).encode('utf-8')) > 1_048_576:
            self.close()
            raise ResourceLimitExceeded('Metadata response limit exceeded')
        return result

    def describe_table(self, access, table):
        self._check(access)
        if table not in {item.name for item in self.list_tables(access)}:
            raise ObjectNotFound('Table not found')
        params = (access.database_name, table)
        cols = self._query('SELECT COLUMN_NAME,ORDINAL_POSITION,DATA_TYPE,COLUMN_TYPE,IS_NULLABLE,COLUMN_DEFAULT,EXTRA FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s ORDER BY ORDINAL_POSITION LIMIT 201', params, 200)
        indexes = self._query('SELECT INDEX_NAME,SEQ_IN_INDEX,COLUMN_NAME,NON_UNIQUE,COLLATION FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s ORDER BY INDEX_NAME,SEQ_IN_INDEX LIMIT 201', params, 200)
        keys = self._query('SELECT k.CONSTRAINT_NAME,k.COLUMN_NAME,k.REFERENCED_TABLE_SCHEMA,k.REFERENCED_TABLE_NAME,k.REFERENCED_COLUMN_NAME,r.UPDATE_RULE,r.DELETE_RULE FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r ON r.CONSTRAINT_SCHEMA=k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME=k.CONSTRAINT_NAME AND r.TABLE_NAME=k.TABLE_NAME WHERE k.TABLE_SCHEMA=%s AND k.TABLE_NAME=%s AND k.REFERENCED_TABLE_NAME IS NOT NULL ORDER BY k.CONSTRAINT_NAME,k.ORDINAL_POSITION LIMIT 201', params, 200)
        columns = tuple(ColumnInfo(r[0],r[1],r[2],r[3],r[4]=='YES',r[5], 'GENERATED' in (r[6] or '').upper()) for r in cols)
        idx = tuple(IndexColumn(r[0],r[1],r[2],not bool(r[3]),r[0]=='PRIMARY', 'DESC' if r[4]=='D' else 'ASC') for r in indexes)
        grouped = {}
        for name, column, schema, target, target_column, update, delete in keys:
            if schema != access.database_name:
                continue
            entry = grouped.setdefault((name, schema, target, update, delete), [[], []])
            entry[0].append(column)
            entry[1].append(target_column)
        fk = tuple(ForeignKey(name,tuple(parts[0]),schema,target,tuple(parts[1]),update,delete)
                   for (name,schema,target,update,delete),parts in grouped.items())
        result = TableDescription(columns,idx,fk)
        if len(json.dumps(asdict(result), default=str, ensure_ascii=False).encode('utf-8')) > 1_048_576:
            self.close()
            raise ResourceLimitExceeded('Metadata response limit exceeded')
        return result

    def read_page(self, access, table, columns, cursor=None, page_size=50):
        self._check(access)
        if type(page_size) is not int or not 1 <= page_size <= 200 or not columns or len(columns)>20 or len(set(columns)) != len(columns):
            raise InvalidPageRequest('Invalid page request')
        description = self.describe_table(access, table)
        allowed = {c.name for c in description.columns}
        if any(c not in allowed for c in columns):
            raise ObjectNotFound('Column not found')
        primary = [i.column_name for i in sorted(description.indexes, key=lambda i:i.ordinal) if i.primary]
        if not primary or any(key not in allowed for key in primary):
            raise InvalidPageRequest('A stable primary key is required')
        schema = hashlib.sha256(json.dumps(asdict(description), sort_keys=True, default=str).encode()).hexdigest()
        binding = {'access': asdict(access), 'table': table, 'columns': list(columns),
                   'order': [[key, 'ASC'] for key in primary], 'schema': schema}
        last = None
        if cursor is not None:
            try:
                if not isinstance(cursor, str) or len(cursor) > 8192: raise ValueError
                last = self._decode_cursor(cursor, binding)
                if not isinstance(last, list) or len(last) != len(primary) or any(type(value) not in (int,str) for value in last): raise ValueError
            except Exception:
                raise InvalidPageRequest('Invalid cursor') from None
        names = list(columns)
        hidden_keys = [key for key in primary if key not in names]
        selected = names + hidden_keys
        column_info = {item.name: item for item in description.columns}
        binary_types = {'binary','varbinary','tinyblob','blob','mediumblob','longblob','geometry'}
        projections = []
        for name in names:
            quoted = self._quote(name)
            if column_info[name].data_type.lower() in binary_types:
                projections.extend(('NULL', '1'))
            else:
                projections.extend((f'CASE WHEN OCTET_LENGTH({quoted}) > 16384 THEN NULL ELSE {quoted} END',
                                    f'(OCTET_LENGTH({quoted}) > 16384)'))
        projections.extend(self._quote(key) for key in hidden_keys)
        sql = 'SELECT ' + ','.join(projections)
        sql += ' FROM ' + self._quote(access.database_name) + '.' + self._quote(table)
        params = []
        if last is not None:
            parts = []
            for index, key in enumerate(primary):
                parts.append('(' + ' AND '.join([self._quote(primary[j])+' = %s' for j in range(index)] + [self._quote(key)+' > %s']) + ')')
                params.extend(last[:index+1])
            sql += ' WHERE ' + ' OR '.join(parts)
        sql += ' ORDER BY ' + ','.join(self._quote(key)+' ASC' for key in primary) + ' LIMIT %s'
        params.append(page_size + 1)
        # The SQL limit and server-side cursor bound memory to page_size + 1.
        rows = self._query(sql, tuple(params), page_size + 1)
        more = len(rows)>page_size
        rows = rows[:page_size]
        key_indexes = [names.index(key) * 2 if key in names else len(names) * 2 + hidden_keys.index(key) for key in primary]
        next_cursor = None
        if more and rows:
            last_value = [rows[-1][index] for index in key_indexes]
            if any(type(value) not in (int, str) for value in last_value):
                raise InvalidPageRequest('Unsupported pagination key type')
            next_cursor = self._encode_cursor(binding, last_value)
        output=[]; truncated=False
        for row in rows:
            values=[]
            for index, _name in enumerate(names):
                value = row[index * 2]
                was_oversized = bool(row[index * 2 + 1])
                if was_oversized or column_info[_name].data_type.lower() in binary_types:
                    value='[CELL OMITTED: size or binary limit]'; truncated=True
                elif isinstance(value, (bytes,bytearray,memoryview)):
                    value='[BINARY OMITTED]'; truncated=True
                values.append(value)
            output.append(tuple(values))
        response = {'columns': names, 'rows': output, 'cursor': next_cursor, 'truncated': truncated}
        if len(json.dumps(response,default=str,ensure_ascii=False,separators=(',', ':')).encode()) > 1048576:
            self.close()
            raise ResourceLimitExceeded('Response limit exceeded')
        return Page(tuple(names),tuple(output),next_cursor,None,truncated)

    def close(self):
        if not self._closed:
            self._closed = True
            if self._connection is not None:
                try:
                    self._connection.close()
                except Exception:
                    # Never expose driver details during cleanup.
                    pass
