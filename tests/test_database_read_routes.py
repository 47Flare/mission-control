import os
import unittest
from unittest.mock import patch

import test_panel as f
import databases
from tests.test_database_authorizer import DatabaseAuthorizerTests
from database_authorization import MissionControlDatabaseAuthorizer
from database_provider import SqlProviderService
from sql_read_adapter import AccessDenied, AdapterUnavailable, ColumnInfo, InvalidPageRequest, Page, TableDescription, TableInfo


class FakeConfig:
    def __init__(self, access): self.access=access
    def factory(self, server_id):
        class Endpoint: pass
        endpoint=Endpoint(); endpoint.server_id=server_id
        return endpoint, lambda _name: object(), b'x'*32


class FakeAdapter:
    def __init__(self, access, _factory, **_kw): self.access=access
    def list_tables(self, access):
        if access != self.access: raise AccessDenied('scope')
        return (TableInfo('synthetic','table',1,0,0,'InnoDB'),)
    def describe_table(self, access, table):
        if access != self.access: raise AccessDenied('scope')
        if table != 'synthetic': raise AdapterUnavailable('missing table')
        return TableDescription((ColumnInfo('id',1,'int','int',False,None,False),),(),())
    def read_page(self, access, table, columns, cursor=None, page_size=50):
        if access != self.access: raise AccessDenied('scope')
        if table != 'synthetic' or columns != ('id',): raise AdapterUnavailable('invalid table or column')
        return Page(('id',),((1,),),None,1,False)
    def close(self): pass


class DatabaseReadRouteTests(unittest.TestCase):
    def setUp(self):
        self.fixture=DatabaseAuthorizerTests(); self.fixture.setUp()
        self.database_id=self.fixture.ids['authorized_a']
        self.principal=self.fixture.principal(self.fixture.owner_client,f.CA)
        with self.fixture.owner_client.session_transaction() as sess: self.session=dict(sess)
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            with f.app.test_request_context('/'):
                from flask import session
                session.update(self.session)
                access=MissionControlDatabaseAuthorizer().resolve(self.principal,self.database_id)
        self.service=SqlProviderService(FakeConfig(access),cursor_store={},adapter_type=FakeAdapter)
        f.app.config['SQL_READ_PROVIDER']='mariadb'
        f.app.config['SQL_READ_CONFIG_FILE']='fixture-only'
        f.app.config['SQL_READ_SERVICE']=self.service

    def tearDown(self):
        for key in ('SQL_READ_PROVIDER','SQL_READ_CONFIG_FILE','SQL_READ_SERVICE'):
            f.app.config.pop(key,None)

    def get(self, database_id):
        return self.fixture.owner_client.get('/dashboard/databases/'+database_id+'/tables',headers=f.H)

    def test_authenticated_owner_gets_tables(self):
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            response=self.get(self.database_id)
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json['tables'][0]['name'],'synthetic')

    def test_cross_client_database_is_denied(self):
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            response=self.get(self.fixture.ids['authorized_b'])
        self.assertEqual(response.status_code,403)

    def test_revocation_after_query_discards_result(self):
        real=MissionControlDatabaseAuthorizer.revalidate
        calls={'n':0}
        def revoke_on_final(auth, access):
            calls['n']+=1
            if calls['n']==2:
                with f.app.app_context(), f.clients.connect() as db:
                    db.execute("UPDATE user_client_module_permissions SET can_view=0,can_manage=0 WHERE user_id=? AND client_id=? AND module='databases'",(self.principal.user_id,f.CA))
            return real(auth,access)
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}), patch.object(MissionControlDatabaseAuthorizer,'revalidate',new=revoke_on_final):
            response=self.get(self.database_id)
        self.assertEqual(response.status_code,403)
        self.assertNotIn(b'synthetic',response.data)

    def test_provider_is_disabled_by_default(self):
        f.app.config.pop('SQL_READ_PROVIDER',None)
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}): response=self.get(self.database_id)
        self.assertEqual(response.status_code,404)

    def test_missing_session_is_denied(self):
        client=f.app.test_client()
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            response=client.get('/dashboard/databases/'+self.database_id+'/tables',headers=f.H)
        self.assertIn(response.status_code,(403,500))

    def test_provider_failure_is_redacted(self):
        marker='private-host-password-sql-detail'
        with patch.object(self.service,'list_tables',side_effect=AdapterUnavailable(marker)), \
             patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            response=self.get(self.database_id)
        self.assertEqual(response.status_code,503)
        self.assertNotIn(marker.encode(),response.data)

    def test_columns_route_returns_structure_for_authorized_table(self):
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            response=self.fixture.owner_client.get('/dashboard/databases/'+self.database_id+'/tables/synthetic/columns',headers=f.H)
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json['columns'][0]['name'],'id')

    def test_columns_route_rejects_unavailable_table_and_other_client(self):
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            bad_table=self.fixture.owner_client.get('/dashboard/databases/'+self.database_id+'/tables/nope/columns',headers=f.H)
            other=self.fixture.owner_client.get('/dashboard/databases/'+self.fixture.ids['authorized_b']+'/tables/synthetic/columns',headers=f.H)
        self.assertEqual(bad_table.status_code,503)
        self.assertEqual(other.status_code,403)

    def test_rows_route_paginates_and_rejects_bad_cursor_or_parameters(self):
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            ok=self.fixture.owner_client.get('/dashboard/databases/'+self.database_id+'/tables/synthetic/rows?column=id&page_size=10',headers=f.H)
            bad=self.fixture.owner_client.get('/dashboard/databases/'+self.database_id+'/tables/synthetic/rows?column=id&cursor=bad!',headers=f.H)
        self.assertEqual(ok.status_code,200)
        self.assertEqual(ok.json['rows'],[[1]])
        self.assertEqual(bad.status_code,400)

    def test_rows_post_accepts_large_tokens_and_small_get(self):
        url='/dashboard/databases/'+self.database_id+'/tables/synthetic/rows'
        headers={**f.H, 'X-CSRF-Token':'client-csrf'}
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            first=self.fixture.owner_client.get(url+'?column=id',headers=f.H)
            small=self.fixture.owner_client.get(url+'?column=id&cursor=small',headers=f.H)
            self.assertEqual((first.status_code,small.status_code),(200,200))
            self.assertEqual(self.fixture.owner_client.get(url+'?column=id&page_size='+('9'*1000),headers=f.H).status_code,400)
            for length in (4254,8192):
                with self.subTest(length=length):
                    response=self.fixture.owner_client.post(url,headers=headers,json={'columns':['id'],'page_size':1,'cursor':'a'*length})
                    self.assertEqual(response.status_code,200)

    def test_rows_post_enforces_csrf_shape_and_body_limits(self):
        url='/dashboard/databases/'+self.database_id+'/tables/synthetic/rows'
        headers={**f.H, 'X-CSRF-Token':'client-csrf'}
        payload={'columns':['id'],'page_size':1,'cursor':'a'}
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            self.assertEqual(self.fixture.owner_client.post(url,headers=f.H,json=payload).status_code,403)
            self.assertEqual(f.app.test_client().post(url,headers=headers,json=payload).status_code,403)
            self.assertEqual(self.fixture.owner_client.post(url,headers=headers,json={**payload,'extra':1}).status_code,400)
            self.assertEqual(self.fixture.owner_client.post('/dashboard/databases/'+self.database_id+'/tables/'+('z'*65)+'/rows',headers=headers,json=payload).status_code,404)
            self.assertEqual(self.fixture.owner_client.post(url,headers=headers,json={**payload,'cursor':'a'*8193}).status_code,400)
            self.assertEqual(self.fixture.owner_client.post(url,headers=headers,json={**payload,'columns':[1]}).status_code,400)
            self.assertEqual(self.fixture.owner_client.post(url,headers=headers,json={**payload,'page_size':True}).status_code,400)
            self.assertEqual(self.fixture.owner_client.post(url,headers=headers,data='{'+'x'*12288,content_type='application/json').status_code,413)
            self.assertEqual(self.fixture.owner_client.post(url,headers=headers,data='{"cursor":',content_type='application/json').status_code,400)
            self.assertEqual(self.fixture.owner_client.post(url,headers=headers,data='{"columns":["id"],"page_size":1,"cursor":"a","cursor":"b"}',content_type='application/json').status_code,400)
            self.assertEqual(self.fixture.owner_client.post('/dashboard/logout',headers=f.H,data={'csrf':'client-csrf','padding':'x'*9000}).status_code,413)

    def test_rows_post_rechecks_permission_after_revocation(self):
        url='/dashboard/databases/'+self.database_id+'/tables/synthetic/rows'
        headers={**f.H, 'X-CSRF-Token':'client-csrf'}
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            f.set_client_permission(f.CA,'databases',False)
            response=self.fixture.owner_client.post(url,headers=headers,json={'columns':['id'],'page_size':1,'cursor':'valid'})
        self.assertEqual(response.status_code,403)

    def test_rows_post_discards_page_when_revoked_during_read(self):
        real=MissionControlDatabaseAuthorizer.revalidate
        calls={'n':0}
        def revoke(auth, access):
            calls['n']+=1
            if calls['n']==2: raise AccessDenied('revoked')
            return real(auth,access)
        url='/dashboard/databases/'+self.database_id+'/tables/synthetic/rows'
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}), patch.object(MissionControlDatabaseAuthorizer,'revalidate',new=revoke):
            response=self.fixture.owner_client.post(url,headers={**f.H,'X-CSRF-Token':'client-csrf'},
                json={'columns':['id'],'page_size':1,'cursor':'valid'})
        self.assertEqual(response.status_code,403)
        self.assertNotIn(b'rows',response.data)

    def test_rows_post_allows_authorized_delegate_and_audits_success(self):
        self.fixture._grant_delegate(True)
        client=self.fixture.delegate_client
        ident=self.fixture.ids['authorized_b']
        events=[]
        self.service._audit_event=lambda *event: events.append(event)
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            response=client.post('/dashboard/databases/'+ident+'/tables/synthetic/rows',
                headers={**f.H,'X-CSRF-Token':'client-csrf'},
                json={'columns':['id'],'page_size':1,'cursor':'valid'})
        self.assertEqual(response.status_code,200)
        self.assertEqual([(event[2],event[3]) for event in events],[('read_page','success')])
        self.assertEqual(events[0][4].owner_client_id,f.CB)

    def test_rows_post_invalid_authenticated_cursor_is_controlled(self):
        url='/dashboard/databases/'+self.database_id+'/tables/synthetic/rows'
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}), patch.object(FakeAdapter,'read_page',side_effect=InvalidPageRequest('invalid cursor')):
            response=self.fixture.owner_client.post(url,headers={**f.H,'X-CSRF-Token':'client-csrf'},
                json={'columns':['id'],'page_size':1,'cursor':'invalid'})
        self.assertEqual(response.status_code,400)

    def test_database_detail_shows_safe_sql_browser_only_when_enabled(self):
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            response=self.fixture.admin_client.get('/dashboard/databases/'+self.database_id,headers=f.H)
        self.assertEqual(response.status_code,200)
        self.assertIn(b'/dashboard/sql-browser.js',response.data)
        script=self.fixture.admin_client.get('/dashboard/sql-browser.js',headers=f.H)
        self.assertEqual(script.status_code,200)
        script.close()
        f.app.config.pop('SQL_READ_PROVIDER',None)
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            disabled=self.fixture.admin_client.get('/dashboard/databases/'+self.database_id,headers=f.H)
        self.assertNotIn(b'id="sql-browser"',disabled.data)

    def test_rows_route_denies_other_client_and_redacts_provider_error(self):
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            denied=self.fixture.owner_client.get('/dashboard/databases/'+self.fixture.ids['authorized_b']+'/tables/synthetic/rows?column=id',headers=f.H)
            with patch.object(self.service,'read_page',side_effect=AdapterUnavailable('password sql private')):
                failed=self.fixture.owner_client.get('/dashboard/databases/'+self.database_id+'/tables/synthetic/rows?column=id',headers=f.H)
        self.assertEqual(denied.status_code,403)
        self.assertEqual(failed.status_code,503)
        self.assertNotIn(b'password sql private',failed.data)

    def test_revocation_between_page_requests_denies_continuation(self):
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
            first = self.fixture.owner_client.get('/dashboard/databases/'+self.database_id+'/tables/synthetic/rows?column=id', headers=f.H)
            self.assertEqual(first.status_code, 200)
            f.set_client_permission(f.CA, 'databases', False)
            second = self.fixture.owner_client.get('/dashboard/databases/'+self.database_id+'/tables/synthetic/rows?column=id&cursor=validtoken', headers=f.H)
        self.assertEqual(second.status_code, 403)
        self.assertNotIn(b'rows', second.data)

    def test_provider_audits_success_with_context_without_rows(self):
        events=[]
        service=SqlProviderService(FakeConfig(self.service._config.access),
                                   cursor_store={},adapter_type=FakeAdapter,
                                   audit_event=lambda *event: events.append(event))
        with patch.dict(os.environ, {'FLAREBO_LAB':'0'}), f.app.test_request_context('/'):
            from flask import session
            session.update(self.session)
            service.list_tables(self.principal,self.database_id)
        self.assertEqual(events[0][3],'success')
        self.assertEqual(events[0][4].owner_client_id,f.CA)
        self.assertEqual(len(events),1)

    def test_audit_failure_does_not_turn_denial_into_success(self):
        service=SqlProviderService(FakeConfig(None),cursor_store={},adapter_type=FakeAdapter,
                                   audit_event=lambda *_: (_ for _ in ()).throw(RuntimeError('audit failed')))
        with patch.object(service._authorizer,'resolve',side_effect=AccessDenied('denied')):
            with patch.dict(os.environ, {'FLAREBO_LAB':'0'}):
                with self.assertRaises(AccessDenied): service.list_tables(self.principal,self.database_id)

    def test_rows_route_audits_outcomes_without_sensitive_content(self):
        marker = 'secret-password-private-row-sql'
        real_revalidate = MissionControlDatabaseAuthorizer.revalidate
        for scenario, expected_status, outcome in (
            ('success', 200, 'success'), ('denied', 403, 'denied'),
            ('revoked', 403, 'denied'), ('failed', 503, 'failed')):
            with self.subTest(scenario=scenario):
                with f.app.app_context(), f.clients.connect() as db:
                    db.execute('DELETE FROM database_audit')
                f.app.config.pop('SQL_READ_SERVICE', None)
                calls = {'n': 0}
                def revalidate(auth, access):
                    calls['n'] += 1
                    if scenario == 'revoked' and calls['n'] == 2:
                        raise AccessDenied(marker)
                    return real_revalidate(auth, access)
                def make_service(config, *, cursor_store, audit_event=None):
                    return SqlProviderService(config, cursor_store=cursor_store,
                                              adapter_type=FakeAdapter, audit_event=audit_event)
                ident = self.fixture.ids['authorized_b'] if scenario == 'denied' else self.database_id
                with patch.dict(os.environ, {'FLAREBO_LAB':'0'}), \
                     patch.object(databases, 'ProtectedSqlConfig', return_value=FakeConfig(self.service._config.access)), \
                     patch.object(databases, 'SqlProviderService', side_effect=make_service), \
                     patch.object(MissionControlDatabaseAuthorizer, 'revalidate', new=revalidate), \
                     patch.object(FakeAdapter, 'read_page', side_effect=AdapterUnavailable(marker) if scenario == 'failed' else None, wraps=FakeAdapter.read_page) as read:
                    if scenario != 'failed':
                        read.side_effect = lambda access, table, columns, cursor=None, page_size=50: Page(('id',), ((marker,),), None, None, False)
                    response = self.fixture.owner_client.get('/dashboard/databases/'+ident+'/tables/synthetic/rows?column=id', headers=f.H)
                self.assertEqual(response.status_code, expected_status)
                with f.app.app_context(), f.clients.connect() as db:
                    rows = db.execute('SELECT action, detail FROM database_audit WHERE database_id=?', (ident,)).fetchall()
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]['action'], 'sql_read_page')
                self.assertIn('outcome='+outcome, rows[0]['detail'])
                self.assertNotIn(marker, rows[0]['detail'])


if __name__ == '__main__': unittest.main()
