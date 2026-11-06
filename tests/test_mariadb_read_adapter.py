import unittest
from dataclasses import replace
from unittest.mock import patch
from mariadb_read_adapter import MariaDBReadAdapter
from sql_read_adapter import (AuthorizedDatabase, AdapterUnavailable, InvalidPageRequest,
                              ObjectNotFound, ResourceLimitExceeded)


class Cursor:
    def __init__(self, connection): self.connection = connection
    def execute(self, sql, params): self.connection.calls.append((sql, params)); self.sql = sql
    def fetchall(self):
        if 'information_schema.TABLES' in self.sql: return [('items','BASE TABLE',3,10,5,'InnoDB')]
        if 'information_schema.COLUMNS' in self.sql: return [('id',1,'int','int','NO',None,''),('title',2,'varchar','varchar','YES',None,'')]
        if 'information_schema.STATISTICS' in self.sql: return [('PRIMARY',1,'id',0,'A')]
        if 'information_schema.KEY_COLUMN_USAGE' in self.sql: return []
        return [(1,'a'),(2,'b'),(3,'c')]
    def close(self): self.connection.closed_cursors += 1


class Connection:
    def __init__(self): self.calls=[]; self.closed=False; self.closed_cursors=0
    def cursor(self): return Cursor(self)
    def close(self): self.closed=True


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.access=AuthorizedDatabase('actor','user','owner','access','hosting','db','server','fixture','rev')
        self.connection=Connection()
        self.key=b'fixture-signing-key-' + b'x'*32
        self.store={}
        self.now=1000
        self.adapter=MariaDBReadAdapter(self.access,lambda:self.connection,cursor_key=self.key,cursor_store=self.store,clock=lambda:self.now)

    def test_metadata_queries_bind_schema_and_table(self):
        self.assertEqual(self.adapter.list_tables(self.access)[0].name,'items')
        description=self.adapter.describe_table(self.access,'items')
        self.assertEqual(description.columns[0].name,'id')
        self.assertEqual(description.indexes[0].column_name,'id')
        self.assertIn(('fixture','items'),[params for _,params in self.connection.calls])

    def test_paginated_query_and_invalid_identifiers(self):
        page=self.adapter.read_page(self.access,'items',('id','title'),page_size=2)
        self.assertEqual(page.rows,((1,'a'),(2,'b')))
        self.assertEqual(self.connection.calls[-1][1],(3,))
        self.assertIsNotNone(page.next_cursor)
        with self.assertRaises(ObjectNotFound): self.adapter.read_page(self.access,'items; DROP TABLE x',('id',))
        with self.assertRaises(ObjectNotFound): self.adapter.read_page(self.access,'items',('id` OR 1',))
        with self.assertRaises(InvalidPageRequest): self.adapter.read_page(self.access,'items',('id',),page_size=201)

    def test_failure_and_close(self):
        with self.assertRaises(AdapterUnavailable): MariaDBReadAdapter(self.access,lambda:1/0,cursor_key=self.key,cursor_store=self.store)
        self.adapter.list_tables(self.access)
        self.assertEqual(self.connection.closed_cursors,1)
        self.adapter.close()
        self.assertTrue(self.connection.closed)
        with self.assertRaises(AdapterUnavailable): self.adapter.list_tables(self.access)

    def test_authenticated_cursor_valid_and_opaque(self):
        first=self.adapter.read_page(self.access,'items',('id','title'),page_size=2)
        self.assertNotIn('fixture',first.next_cursor)
        self.assertNotIn('owner',first.next_cursor)
        self.adapter.read_page(self.access,'items',('id','title'),cursor=first.next_cursor,page_size=2)
        self.assertEqual(self.connection.calls[-1][1],(2,3))

    def test_tampered_and_expired_cursors_are_denied(self):
        token=self.adapter.read_page(self.access,'items',('id',),page_size=2).next_cursor
        with self.assertRaises(InvalidPageRequest): self.adapter.read_page(self.access,'items',('id',),cursor=token[:-1] + ('a' if token[-1]!='a' else 'b'))
        self.now += 301
        with self.assertRaises(InvalidPageRequest): self.adapter.read_page(self.access,'items',('id',),cursor=token)

    def test_cursor_bound_to_context_server_database_and_authorization(self):
        token=self.adapter.read_page(self.access,'items',('id',),page_size=2).next_cursor
        for field in ('actor_id','user_id','owner_client_id','access_client_id','hosting_id','server_id','database_id','authorization_revision'):
            with self.subTest(field=field):
                changed=replace(self.access,**{field:'different'})
                adapter=MariaDBReadAdapter(changed,Connection,cursor_key=self.key,cursor_store=self.store,clock=lambda:self.now)
                with self.assertRaises(InvalidPageRequest): adapter.read_page(changed,'items',('id',),cursor=token)

    def test_cursor_bound_to_table_columns_and_schema(self):
        token=self.adapter.read_page(self.access,'items',('id',),page_size=2).next_cursor
        with self.assertRaises(InvalidPageRequest): self.adapter.read_page(self.access,'items',('title',),cursor=token)
        description=self.adapter.describe_table(self.access,'items')
        with patch.object(self.adapter,'describe_table',return_value=description):
            with self.assertRaises(InvalidPageRequest): self.adapter.read_page(self.access,'other',('id',),cursor=token)
            altered=replace(description,columns=description.columns[:-1])
            with patch.object(self.adapter,'describe_table',return_value=altered):
                with self.assertRaises(InvalidPageRequest): self.adapter.read_page(self.access,'items',('id',),cursor=token)

    def test_cursor_key_is_required(self):
        with self.assertRaises(ValueError): MariaDBReadAdapter(self.access,Connection,cursor_key=b'short',cursor_store={})

    def test_composite_primary_key_uses_lexicographic_parameters(self):
        original=Cursor.fetchall
        def rows(cursor):
            if 'information_schema.STATISTICS' in cursor.sql:
                return [('PRIMARY',1,'id',0,'A'),('PRIMARY',2,'title',0,'A')]
            return original(cursor)
        with patch.object(Cursor,'fetchall',new=rows):
            page=self.adapter.read_page(self.access,'items',('id','title'),page_size=2)
            self.adapter.read_page(self.access,'items',('id','title'),cursor=page.next_cursor,page_size=2)
        sql,params=self.connection.calls[-1]
        self.assertIn('`id` > %s',sql)
        self.assertIn('`id` = %s AND `title` > %s',sql)
        self.assertEqual(params,(2,2,'b',3))

    def test_composite_foreign_key_rules_and_no_primary(self):
        original=Cursor.fetchall
        def rows(cursor):
            if 'information_schema.STATISTICS' in cursor.sql: return [('idx',1,'id',1,'A'),('idx',2,'title',1,'A')]
            if 'information_schema.KEY_COLUMN_USAGE' in cursor.sql:
                return [('fk','id','fixture','parent','id','CASCADE','RESTRICT'),('fk','title','fixture','parent','title','CASCADE','RESTRICT')]
            return original(cursor)
        with patch.object(Cursor,'fetchall',new=rows):
            description=self.adapter.describe_table(self.access,'items')
            self.assertEqual(description.foreign_keys[0].columns,('id','title'))
            self.assertEqual(description.foreign_keys[0].on_update,'CASCADE')
            self.assertEqual(description.foreign_keys[0].on_delete,'RESTRICT')
            self.assertEqual(len(description.indexes),2)
            with self.assertRaises(InvalidPageRequest): self.adapter.read_page(self.access,'items',('id',))


if __name__ == '__main__': unittest.main()
