import unittest
from dataclasses import replace
from unittest.mock import patch

import test_panel as f
from tests import test_database_authorizer as authorizer_fixture
from database_read_service import DatabaseReadService
from sql_read_adapter import (AccessDenied, AdapterUnavailable, ColumnInfo, FakeColumn,
                              FakeReadOnlySqlAdapter, FakeTable, QueryTimeout)


class DatabaseReadServiceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = authorizer_fixture.DatabaseAuthorizerTests()
        self.fixture.setUp()
        self.user = self.fixture.principal(self.fixture.owner_client, f.CA)
        self.a = self.fixture.ids['authorized_a']
        self.b = self.fixture.ids['authorized_b']
        column = ColumnInfo('id', 1, 'int', 'int', False, None, False)
        table = FakeTable('items', 'table', (FakeColumn(column, (1, 2)),))
        self.service = DatabaseReadService({self.a: (table,), self.b: (table,)})

    def invoke(self, client, fn):
        return self.fixture.invoke_as(client, fn)

    def revoke(self):
        with f.app.app_context(), f.clients.connect() as db:
            db.execute("UPDATE user_client_module_permissions SET can_view=0,can_manage=0 WHERE user_id=? AND client_id=? AND module='databases'", (self.user.user_id, f.CA))

    def test_owner_reads_all_three_operations(self):
        def read():
            self.assertEqual(self.service.list_tables(self.user, self.a)[0].name, 'items')
            self.assertEqual(self.service.describe_table(self.user, self.a, 'items').columns[0].name, 'id')
            self.assertEqual(self.service.read_page(self.user, self.a, 'items', ('id',)).rows, ((1,), (2,)))
        self.invoke(self.fixture.owner_client, read)

    def test_delegate_reads_selected_context_only(self):
        self.fixture._grant_delegate(True)
        principal = self.fixture.principal(self.fixture.delegate_client, f.CA)
        result = self.invoke(self.fixture.delegate_client, lambda: self.service.list_tables(principal, self.b))
        self.assertEqual(result[0].name, 'items')
        with self.assertRaises(AccessDenied):
            self.invoke(self.fixture.delegate_client, lambda: self.service.list_tables(principal, self.a))

    def test_no_permission_and_other_customer_are_denied(self):
        with self.assertRaises(AccessDenied):
            self.invoke(self.fixture.owner_client, lambda: self.service.list_tables(self.user, self.b))
        self.revoke()
        with self.assertRaises(AccessDenied):
            self.invoke(self.fixture.owner_client, lambda: self.service.list_tables(self.user, self.a))

    def test_revocation_before_operation_closes_adapter(self):
        resolve = self.service._authorizer.resolve
        def revoke_after_resolve(*args):
            result = resolve(*args)
            self.revoke()
            return result
        with patch.object(self.service._authorizer, 'resolve', side_effect=revoke_after_resolve), \
             patch.object(FakeReadOnlySqlAdapter, 'close', autospec=True) as close, \
             patch.object(FakeReadOnlySqlAdapter, 'list_tables', autospec=True) as read:
            with self.assertRaises(AccessDenied):
                self.invoke(self.fixture.owner_client, lambda: self.service.list_tables(self.user, self.a))
            read.assert_not_called()
            close.assert_called_once()

    def test_revocation_during_operation_discards_result_and_closes(self):
        original = FakeReadOnlySqlAdapter.list_tables
        def read_then_revoke(adapter, access):
            result = original(adapter, access)
            self.revoke()
            return result
        with patch.object(FakeReadOnlySqlAdapter, 'list_tables', new=read_then_revoke), \
             patch.object(FakeReadOnlySqlAdapter, 'close', autospec=True) as close:
            with self.assertRaises(AccessDenied):
                self.invoke(self.fixture.owner_client, lambda: self.service.list_tables(self.user, self.a))
            close.assert_called_once()

    def test_revocation_after_sensitive_rows_produced_discards_all_data(self):
        marker = 'fixture-sensitive-value-not-for-response'
        column = ColumnInfo('value', 1, 'varchar', 'varchar', False, None, False)
        table = FakeTable('items', 'table', (FakeColumn(column, (marker,)),))
        service = DatabaseReadService({self.a: (table,)})
        observed = []
        closed = []
        original_read = FakeReadOnlySqlAdapter.read_page
        original_close = FakeReadOnlySqlAdapter.close

        def produce_then_revoke(adapter, access, *args):
            page = original_read(adapter, access, *args)
            observed.append(page.rows)
            self.revoke()
            return page

        def record_close(adapter):
            original_close(adapter)
            closed.append(adapter._closed)

        returned = []
        with patch.object(FakeReadOnlySqlAdapter, 'read_page', new=produce_then_revoke), \
             patch.object(FakeReadOnlySqlAdapter, 'close', new=record_close):
            with self.assertRaises(AccessDenied) as error:
                returned.append(self.invoke(self.fixture.owner_client,
                    lambda: service.read_page(self.user, self.a, 'items', ('value',))))
        self.assertEqual(observed, [((marker,),)])
        self.assertEqual(returned, [])
        self.assertEqual(closed, [True])
        self.assertNotIn(marker, str(error.exception))
        self.assertNotIn(marker, repr(error.exception.args))

    def test_timeout_and_success_both_close_adapter(self):
        with patch.object(FakeReadOnlySqlAdapter, 'close', autospec=True) as close:
            self.invoke(self.fixture.owner_client, lambda: self.service.list_tables(self.user, self.a))
            close.assert_called_once()
        with patch.object(FakeReadOnlySqlAdapter, 'list_tables', side_effect=QueryTimeout('fixture')), \
             patch.object(FakeReadOnlySqlAdapter, 'close', autospec=True) as close:
            with self.assertRaises(QueryTimeout):
                self.invoke(self.fixture.owner_client, lambda: self.service.list_tables(self.user, self.a))
            close.assert_called_once()

    def test_swapped_database_scope_is_rejected_before_execution(self):
        revalidate = self.service._authorizer.revalidate
        def swap(access):
            return replace(revalidate(access), database_id=self.b)
        with patch.object(self.service._authorizer, 'revalidate', side_effect=swap), \
             patch.object(FakeReadOnlySqlAdapter, 'list_tables', autospec=True) as read:
            with self.assertRaises(AccessDenied):
                self.invoke(self.fixture.owner_client, lambda: self.service.list_tables(self.user, self.a))
            read.assert_not_called()

    def test_unknown_fake_fixture_is_unavailable(self):
        service = DatabaseReadService({})
        with self.assertRaises(AdapterUnavailable):
            self.invoke(self.fixture.owner_client, lambda: service.list_tables(self.user, self.a))


if __name__ == '__main__':
    unittest.main(verbosity=2)
