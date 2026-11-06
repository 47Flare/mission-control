import unittest

from sql_read_adapter import (
    AccessDenied, AdapterUnavailable, AuthorizedDatabase, ColumnInfo, FakeColumn,
    FakeForeignKey, FakeIndex, FakeReadOnlySqlAdapter, FakeTable, InvalidPageRequest,
    ObjectNotFound, QueryTimeout, ResourceLimitExceeded, SchemaChanged,
)


def col(name, ordinal, dtype='varchar', values=(), *, nullable=True):
    return FakeColumn(ColumnInfo(name, ordinal, dtype, dtype, nullable, None, False), tuple(values))


def fixtures():
    parent = FakeTable('parent', 'table', (
        col('id', 1, 'int', (1, 2, 3), nullable=False),
        col('label', 2, 'varchar', ('one', 'two', 'three')),
        col('payload', 3, 'blob', (b'private-binary', b'x', b'y')),
    ), indexes=(FakeIndex('PRIMARY', ('id',), unique=True, primary=True),), data_bytes=8192)
    child = FakeTable('child_view', 'view', (col('value', 1, 'int', (8, 9)),),
                      foreign_keys=(FakeForeignKey('fk_parent', ('value',), 'fixture_db', 'parent', ('id',)),))
    access = AuthorizedDatabase('actor', 'user', 'owner', 'access', 'hosting', 'db-id', 'server-id',
                               'fixture_db', 'auth-rev-1')
    return access, (parent, child)


class FakeReadOnlyAdapterTests(unittest.TestCase):
    def setUp(self):
        self.access, tables = fixtures()
        self.adapter = FakeReadOnlySqlAdapter(self.access, tables)

    def test_lists_tables_and_views(self):
        result = self.adapter.list_tables(self.access)
        self.assertEqual([(item.name, item.kind) for item in result],
                         [('child_view', 'view'), ('parent', 'table')])
        self.assertEqual(next(item for item in result if item.name == 'parent').approximate_rows, 3)

    def test_describes_columns_indexes_and_foreign_keys(self):
        result = self.adapter.describe_table(self.access, 'parent')
        self.assertEqual([item.name for item in result.columns], ['id', 'label', 'payload'])
        self.assertTrue(result.indexes[0].primary)
        child = self.adapter.describe_table(self.access, 'child_view')
        self.assertEqual(child.foreign_keys[0].referenced_table, 'parent')

    def test_pagination_and_row_limit(self):
        first = self.adapter.read_page(self.access, 'parent', ('id',), page_size=2)
        self.assertEqual(first.rows, ((1,), (2,)))
        self.assertIsNotNone(first.next_cursor)
        second = self.adapter.read_page(self.access, 'parent', ('id',), first.next_cursor, 2)
        self.assertEqual(second.rows, ((3,),))
        self.assertIsNone(second.next_cursor)
        with self.assertRaises(InvalidPageRequest):
            self.adapter.read_page(self.access, 'parent', ('id',), page_size=201)

    def test_missing_table_and_column(self):
        with self.assertRaises(ObjectNotFound):
            self.adapter.describe_table(self.access, 'missing')
        with self.assertRaises(ObjectNotFound):
            self.adapter.read_page(self.access, 'parent', ('missing',))

    def test_large_cells_are_truncated_and_blobs_omitted(self):
        table = FakeTable('large', 'table', (
            col('text', 1, values=('a' * 20_000,)),
            col('blob', 2, 'blob', (b'secret',)),
        ))
        adapter = FakeReadOnlySqlAdapter(self.access, (table,))
        page = adapter.read_page(self.access, 'large', ('text', 'blob'))
        self.assertTrue(page.truncated)
        self.assertLessEqual(len(page.rows[0][0].encode()), adapter.MAX_CELL_BYTES)
        self.assertEqual(page.rows[0][1], '[BLOB omitted]')
        self.assertNotIn(b'secret', repr(page).encode())

    def test_schema_change_invalidates_existing_cursor(self):
        page = self.adapter.read_page(self.access, 'parent', ('id',), page_size=1)
        self.adapter.replace_schema((FakeTable('parent', 'table', (col('id', 1, 'int', (1,)),)),))
        with self.assertRaises(SchemaChanged):
            self.adapter.read_page(self.access, 'parent', ('id',), page.next_cursor)

    def test_unavailable_and_timeout_errors_are_simulated(self):
        self.adapter.set_unavailable()
        with self.assertRaises(AdapterUnavailable):
            self.adapter.list_tables(self.access)
        timed_out = FakeReadOnlySqlAdapter(self.access, fixtures()[1], fail_with=QueryTimeout('Fake timeout'))
        with self.assertRaises(QueryTimeout):
            timed_out.read_page(self.access, 'parent', ('id',))

    def test_close_and_access_context_mismatch_are_rejected(self):
        wrong = AuthorizedDatabase('other', 'user', 'owner', 'access', 'hosting', 'db-id', 'server-id',
                                   'fixture_db', 'auth-rev-1')
        with self.assertRaises(AccessDenied):
            self.adapter.list_tables(wrong)
        self.adapter.close()
        with self.assertRaises(AdapterUnavailable):
            self.adapter.list_tables(self.access)

    def test_table_and_column_resource_caps(self):
        many = tuple(FakeTable('t' + str(i), 'table', ()) for i in range(201))
        with self.assertRaises(ResourceLimitExceeded):
            FakeReadOnlySqlAdapter(self.access, many)
        too_many = FakeTable('wide', 'table', tuple(col('c' + str(i), i + 1) for i in range(21)))
        with self.assertRaises(ResourceLimitExceeded):
            FakeReadOnlySqlAdapter(self.access, (too_many,))


if __name__ == '__main__':
    unittest.main(verbosity=2)
