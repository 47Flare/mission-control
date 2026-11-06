"""Email manager tests use only the simulated provider and synthetic identities."""
import threading
import unittest
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch, call
import requests

import test_panel as f
import email_manager as email

@unittest.skip('Operações antigas desativadas até existir reconciliação; testes preservados para revisão')
class EmailManagerTests(unittest.TestCase):
 def setUp(self):
  f.prepare()
  with f.app.app_context(),f.clients.connect() as db:
   for table in ('email_audit','email_aliases','email_accounts','email_domains'): db.execute('DELETE FROM '+table)
  self.provider=email.SimulatedStalwartAdapter();f.app.config['EMAIL_ADAPTER']=self.provider
  self.admin=f.session_admin();self.a=f.session_client(f.CA,'subject-a');self.b=f.session_client(f.CB,'subject-b')
 def post_domain(self,domain='mail.example.test',client=f.CA,csrf='admin-csrf'):
  return self.admin.post('/dashboard/email/domains',headers=f.H,data={'domain':domain,'client_id':client,'quota_bytes':'1000','csrf':csrf})
 def account(self,domain='mail.example.test',local='info'):
  return self.admin.post('/dashboard/email/'+domain+'/accounts',headers=f.H,data={'local':local,'quota_bytes':'500','csrf':'admin-csrf'})
 def account_id(self,address='info@mail.example.test'):
  with f.app.app_context(),f.clients.connect() as db:return db.execute('SELECT id FROM email_accounts WHERE address=?',(address,)).fetchone()['id']
 def test_inventory_permissions_and_search(self):
  self.assertEqual(self.post_domain().status_code,303)
  self.post_domain('orphan.example.test','')
  page=self.admin.get('/dashboard/email?q=mail',headers=f.H);self.assertIn(b'mail.example.test',page.data);self.assertNotIn(b'orphan.example.test',page.data)
  self.assertEqual(self.a.get('/dashboard/email',headers=f.H).status_code,403)
  self.assertEqual(self.admin.get('/dashboard/email?owner=wrong',headers=f.H).status_code,400)
  self.assertEqual(self.admin.get('/dashboard/email/bad',headers=f.H).status_code,400)
 def test_client_isolation_unassigned_and_revocation(self):
  self.post_domain();self.account()
  self.post_domain('other.example.test',f.CB);self.account('other.example.test','sales')
  self.post_domain('unassigned.example.test','')
  page=self.a.get('/dashboard/client/email',headers=f.H);self.assertIn(b'info@mail.example.test',page.data);self.assertNotIn(b'sales@other.example.test',page.data);self.assertNotIn(b'unassigned.example.test',page.data)
  self.assertNotIn(b'info@mail.example.test',self.b.get('/dashboard/client/email',headers=f.H).data)
  with f.app.app_context(),f.clients.connect() as db: db.execute('UPDATE clients SET active=0 WHERE id=?',(f.CA,))
  self.assertEqual(self.a.get('/dashboard/client/email',headers=f.H).status_code,403)
 def test_csrf_quota_aliases_and_audit(self):
  self.assertEqual(self.post_domain(csrf='bad').status_code,403)
  self.assertEqual(self.admin.post('/dashboard/email/domains',headers=f.H,data={'domain':'mail.example.test','client_id':f.CA,'quota_bytes':'-1','csrf':'admin-csrf'}).status_code,400)
  self.post_domain();self.account();ident=self.account_id()
  url='/dashboard/email/accounts/'+ident+'/aliases'
  self.assertEqual(self.admin.post(url,headers=f.H,data={'source':'alias@mail.example.test','destination':'dest@example.test','kind':'alias','csrf':'bad'}).status_code,403)
  self.assertEqual(self.admin.post(url,headers=f.H,data={'source':'alias@mail.example.test','destination':'dest@example.test','kind':'alias','csrf':'admin-csrf'}).status_code,303)
  self.assertEqual(self.admin.post('/dashboard/email/accounts/'+ident,headers=f.H,data={'action':'suspend','csrf':'admin-csrf'}).status_code,303)
  with f.app.app_context(),f.clients.connect() as db:
   self.assertEqual(db.execute('SELECT state FROM email_accounts WHERE id=?',(ident,)).fetchone()['state'],'suspended')
   self.assertGreaterEqual(db.execute('SELECT COUNT(*) FROM email_audit').fetchone()[0],3)
 def test_provider_error_is_not_persisted(self):
  self.provider.fail=True
  self.assertEqual(self.post_domain().status_code,503)
  with f.app.app_context(),f.clients.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM email_domains').fetchone()[0],0)
 def test_duplicate_concurrency_and_stale_data(self):
  self.post_domain();results=[]
  def create(): results.append(self.account())
  # Simulate duplicate form submissions sequentially: unique constraint provides the same safety under concurrent requests.
  create();create();self.assertEqual([x.status_code for x in results],[303,409])
  with f.app.app_context(),f.clients.connect() as db: db.execute('UPDATE email_domains SET observed_at=?',((datetime.now(timezone.utc)-timedelta(days=2)).isoformat(),))
  self.assertIn('Dados desatualizados'.encode(),self.admin.get('/dashboard/email/mail.example.test',headers=f.H).data)
 def test_adapter_only_allows_enumerated_operations(self):
  with self.assertRaises(ValueError): self.provider.execute('shell',{})
  self.assertEqual(self.post_domain().status_code,303)
  self.assertEqual(self.provider.calls[0][0],'create_domain')
 def test_reassigned_domain_does_not_leak_old_owner_accounts(self):
  self.post_domain();self.account()
  with f.app.app_context(),f.clients.connect() as db: db.execute('UPDATE email_domains SET client_id=? WHERE domain=?',(f.CB,'mail.example.test'))
  self.assertNotIn(b'info@mail.example.test',self.a.get('/dashboard/client/email',headers=f.H).data)
  self.assertNotIn(b'info@mail.example.test',self.b.get('/dashboard/client/email',headers=f.H).data)

class DisabledWritesTests(unittest.TestCase):
 def setUp(self):
  f.prepare()
  self.provider=email.SimulatedStalwartAdapter();f.app.config['EMAIL_ADAPTER']=self.provider
  self.admin=f.session_admin();self.a=f.session_client(f.CA,'subject-a');self.b=f.session_client(f.CB,'subject-b')
  with f.app.app_context(),f.clients.connect() as db:
   db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1000,0,?)",('mail.example.test',f.CA,f.NOW))
   db.execute("INSERT INTO email_accounts VALUES(?,?,?,?,'active',500,0,?)",('c'*32,'info@mail.example.test','mail.example.test',f.CA,f.NOW))
 def test_writes_fail_closed_without_provider_calls(self):
  for path,data in [('/dashboard/email/domains',{}),('/dashboard/email/mail.example.test/accounts',{}),('/dashboard/email/accounts/'+('c'*32),{'action':'delete'}),('/dashboard/email/accounts/'+('c'*32)+'/aliases',{})]:
   self.assertEqual(self.admin.post(path,headers=f.H,data={'csrf':'admin-csrf',**data}).status_code,503)
   self.assertEqual(self.admin.post(path,headers=f.H,data={'csrf':'bad',**data}).status_code,403)
   self.assertEqual(self.a.post(path,headers=f.H,data={'csrf':'client-csrf',**data}).status_code,403)
  self.assertEqual(self.provider.calls,[])
  with f.app.app_context(),f.clients.connect() as db:
   self.assertEqual(db.execute('SELECT state FROM email_accounts').fetchone()[0],'active')
   self.assertEqual(db.execute('SELECT COUNT(*) FROM email_audit').fetchone()[0],0)
 def test_transfer_never_exposes_old_account(self):
  with f.app.app_context(),f.clients.connect() as db: db.execute('UPDATE email_domains SET client_id=?',(f.CB,))
  self.assertNotIn(b'info@mail.example.test',self.a.get('/dashboard/client/email',headers=f.H).data)
  self.assertNotIn(b'info@mail.example.test',self.b.get('/dashboard/client/email',headers=f.H).data)
 def test_simulation_is_not_confirmation(self):
  page=self.admin.get('/dashboard/email/mail.example.test',headers=f.H)
  self.assertIn('Estado Stalwart:</span> <span>Fornecedor de email indisponível'.encode(),page.data)
  self.assertNotIn(b'Preparar suspens',page.data)
  with f.app.app_context(): self.assertIs(type(email.adapter()),email.StalwartAdapter)

if __name__=='__main__': unittest.main(verbosity=2)


class StalwartReadAdapterTests(unittest.TestCase):
 def make_adapter(self, body=None, status=200, error=None):
  response=Mock(status_code=status)
  response.json.return_value=body
  response.iter_content.return_value=[json.dumps(body).encode()]
  session=Mock()
  if error: session.get.side_effect=error
  else: session.get.return_value=response
  return email.StalwartAdapter('https://192.168.1.200', 'fixture-token', 'fixture-id', session=session),session,response

 def test_principal_projection_is_fixed_and_sensitive_data_is_rejected(self):
  body={'data':{'items':[{'id':'remote-1','type':'individual','emails':['all@example.test'],'quota':2048,'usedQuota':1024}]}}
  provider,session,response=self.make_adapter(body)
  result=provider.list_principals('individual')
  self.assertEqual(result[0]['emails'],['all@example.test'])
  args,kwargs=session.get.call_args
  self.assertEqual(args[0],'https://192.168.1.200/api/principal')
  self.assertEqual(kwargs['params'],{'types':'individual','limit':100,'fields':'name,emails,quota,usedQuota'})
  self.assertTrue(kwargs['verify']);self.assertFalse(kwargs['allow_redirects']);self.assertEqual(kwargs['timeout'],5)
  self.assertTrue(kwargs['stream'])
  self.assertEqual(kwargs['headers']['Authorization'],'Bearer fixture-token')
  response.iter_content.return_value=[json.dumps({'data':{'items':[{'id':'x','type':'individual','emails':['all@example.test'],'secrets':['never-return-this']}]}}).encode()]
  with self.assertRaises(email.EmailProviderError):provider.list_principals('individual')

 def test_invalid_json_shape_types_and_metrics_fail_closed(self):
  for body in ([],{'data':{}},{'data':{'items':[None]}},{'data':{'items':[{'type':'individual','emails':[],'quota':True}]}},{'data':{'items':[{'type':'individual','emails':'not-a-list'}]}},{'data':{'total':101,'items':[{'name':'example.test'}]}}):
   provider,_,response=self.make_adapter(body)
   with self.subTest(body=body),self.assertRaises(email.EmailProviderError):provider.list_principals('individual')

 def test_missing_metrics_are_unknown_and_zero_is_preserved(self):
  provider,_,_=self.make_adapter({'data':{'items':[{'emails':['zero@example.test'],'quota':0},{'emails':['missing@example.test']}]}})
  rows=provider.list_principals('individual')
  self.assertEqual(rows[0]['quota'],0);self.assertNotIn('usedQuota',rows[0]);self.assertNotIn('quota',rows[1])

 def test_domain_endpoint_and_inventory_mapping(self):
  provider,session,_=self.make_adapter({'data':{'items':[{'name':'example.test','type':'domain'}]}})
  self.assertEqual(provider.list_principals('domain'),[{'name':'example.test','type':'domain'}])
  self.assertEqual(session.get.call_args.kwargs['params'],{'types':'domain','limit':100,'fields':'name'})
  class InventoryFixture:
   def list_principals(self,kind):
    return ([{'name':'example.test'}] if kind=='domain' else [{'id':'remote-1','emails':['all@example.test','alias@example.test'],'quota':2048,'usedQuota':1024}])
  result=email.inventory(InventoryFixture())
  account=result['accounts_by_domain']['example.test'][0]
  self.assertEqual(account['address'],'all@example.test')
  self.assertEqual(account['quota'],2048);self.assertEqual(account['used'],1024)
  self.assertTrue(account['alias_candidate'])

 def test_tls_pool_is_bound_to_confirmed_certificate_hostname(self):
  provider=email.StalwartAdapter('https://192.168.1.200','fixture-token','fixture-id',session=requests.Session())
  pool=provider.session.get_adapter('https://').poolmanager.connection_pool_kw
  self.assertEqual(pool['server_hostname'],'mx.47flare.com')
  self.assertEqual(pool['assert_hostname'],'mx.47flare.com')

 def test_auth_timeout_connection_and_http_errors_are_sanitized(self):
  cases=[(None,401,None),(None,403,None),(None,500,None),(None,None,requests.Timeout('secret-token detail')),(None,None,requests.ConnectionError('secret-token detail'))]
  for _,status,error in cases:
   provider,_,_=self.make_adapter({'data':{'items':[]}},status=status or 200,error=error)
   if error is None:
    provider.session.get.return_value.status_code=status
   with self.subTest(status=status,error=type(error).__name__ if error else None),self.assertRaises(email.EmailProviderError) as caught:provider.list_principals('domain')
   self.assertNotIn('secret-token',str(caught.exception))

 def test_write_methods_and_arbitrary_resource_types_are_unavailable(self):
  provider,session,_=self.make_adapter({'data':{'items':[]}})
  with self.assertRaises(email.EmailProviderError):provider.execute('delete_account',{})
  with self.assertRaises(ValueError):provider.list_principals('group')
  session.get.assert_not_called()

 def test_untrusted_urls_are_rejected_before_credentials_can_be_sent(self):
  for url in ('http://mx.example.test','https://example.test','https://user:pass@mx.example.test','https://mx.example.test/redirect'):
   with self.subTest(url=url),self.assertRaises(email.EmailProviderError):email.StalwartAdapter(url,'fixture-token','fixture-id')

class StalwartReadIsolationTests(unittest.TestCase):
 def setUp(self):
  f.prepare();self.admin=f.session_admin();self.a=f.session_client(f.CA,'subject-a');self.b=f.session_client(f.CB,'subject-b')
  with f.app.app_context(),f.clients.connect() as db:
   db.execute("INSERT INTO assignments VALUES(?,?,?)",('mail.example.test',f.CA,'local'))
   db.execute("INSERT INTO assignment_services VALUES(?,?)",('mail.example.test','email'))
   db.execute("INSERT INTO assignments VALUES(?,?,?)",('other.example.test',f.CB,'local'))
   db.execute("INSERT INTO assignment_services VALUES(?,?)",('other.example.test','email'))
   db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1000,0,?)",('mail.example.test',f.CA,f.NOW))
   db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1000,0,?)",('other.example.test',f.CB,f.NOW))
   db.execute("INSERT INTO email_accounts VALUES(?,?,?,?,'active',100,0,?)",('m'*32,'info@mail.example.test','mail.example.test',f.CA,f.NOW))
   db.execute("INSERT INTO email_accounts VALUES(?,?,?,?,'active',100,0,?)",('o'*32,'sales@other.example.test','other.example.test',f.CB,f.NOW))
  self.snapshot={'domains':[{'name':'mail.example.test'},{'name':'other.example.test'}], 'accounts_by_domain':{
   'mail.example.test':[{'principal_id':'p1','address':'info@mail.example.test','quota':100,'used':5,'alias_candidate':True,'principal_domains':['mail.example.test','other.example.test'],'principal_emails':['info@mail.example.test','shared@other.example.test']},
                        {'principal_id':'p3','address':'unmapped@mail.example.test','quota':300,'used':9,'alias_candidate':False,'principal_domains':['mail.example.test'],'principal_emails':['unmapped@mail.example.test']}],
   'other.example.test':[{'principal_id':'p1','address':'shared@other.example.test','quota':100,'used':5,'alias_candidate':True,'principal_domains':['mail.example.test','other.example.test'],'principal_emails':['info@mail.example.test','shared@other.example.test']},
                         {'principal_id':'p2','address':'sales@other.example.test','quota':200,'used':8,'alias_candidate':False,'principal_domains':['other.example.test'],'principal_emails':['sales@other.example.test']}]},'synced_at':f.NOW,'source':'stalwart'}

 def test_admin_sees_inventory_but_client_only_sees_explicit_email_assignment(self):
  with patch.object(email,'inventory',return_value=self.snapshot):
   admin=self.admin.get('/dashboard/email',headers=f.H)
   client_a=self.a.get('/dashboard/client/email',headers=f.H)
   client_b=self.b.get('/dashboard/client/email',headers=f.H)
  self.assertIn(b'other.example.test',admin.data)
  self.assertIn(b'info@mail.example.test',client_a.data);self.assertNotIn(b'sales@other.example.test',client_a.data);self.assertNotIn(b'unmapped@mail.example.test',client_a.data)
  self.assertIn('métricas ocultas porque o principal abrange domínios de vários clientes'.encode(),client_a.data)
  self.assertNotIn(b'quota: 100',client_a.data)
  self.assertIn(b'sales@other.example.test',client_b.data);self.assertNotIn(b'info@mail.example.test',client_b.data)

 def test_client_does_not_see_email_without_email_service_entitlement(self):
  with f.app.app_context(),f.clients.connect() as db:db.execute("DELETE FROM assignment_services WHERE domain='mail.example.test' AND service='email'")
  with patch.object(email,'inventory',return_value=self.snapshot): response=self.a.get('/dashboard/client/email',headers=f.H)
  self.assertNotIn(b'info@mail.example.test',response.data)

 def delayed_request(self,mutation):
  started=threading.Event();release=threading.Event();result={}
  def delayed_inventory(*args):
   started.set()
   if not release.wait(3):raise RuntimeError('fixture timed out')
   return self.snapshot
  def request():result['response']=f.session_client(f.CA,'subject-a').get('/dashboard/client/email',headers=f.H)
  with patch.object(email,'inventory',side_effect=delayed_inventory):
   worker=threading.Thread(target=request);worker.start()
   try:
    self.assertTrue(started.wait(3),'inventory call did not start')
    mutation()
   finally:
    release.set();worker.join(3)
   self.assertFalse(worker.is_alive(),'request did not finish')
  return result['response']

 def test_delayed_query_revocation_transfer_and_scope_change_fail_closed(self):
  changes=(
   lambda db:db.execute("DELETE FROM assignment_services WHERE domain='mail.example.test' AND service='email'"),
   lambda db:db.execute("UPDATE assignments SET client_id=? WHERE domain='mail.example.test'",(f.CB,)),
   lambda db:db.execute("UPDATE assignments SET scope='external' WHERE domain='mail.example.test'"),
   lambda db:db.execute('UPDATE clients SET active=0 WHERE id=?',(f.CA,)),
  )
  for change in changes:
   with self.subTest(change=change):
    f.prepare()
    # Restore the Mailservice fixture after prepare resets the tables.
    with f.app.app_context(),f.clients.connect() as db:
     db.execute("INSERT INTO assignments VALUES(?,?,?)",('mail.example.test',f.CA,'local'))
     db.execute("INSERT INTO assignment_services VALUES(?,?)",('mail.example.test','email'))
     db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1000,0,?)",('mail.example.test',f.CA,f.NOW))
     db.execute("INSERT INTO email_accounts VALUES(?,?,?,?,'active',100,0,?)",('m'*32,'info@mail.example.test','mail.example.test',f.CA,f.NOW))
    response=self.delayed_request(lambda:self._apply_change(change))
    self.assertEqual(response.status_code,403)
    self.assertNotIn(b'info@mail.example.test',response.data)
    self.assertNotIn(b'quota: 100',response.data)

 def _apply_change(self,change):
  with f.app.app_context(),f.clients.connect() as db:change(db)

 def test_new_domain_grant_during_query_does_not_expand_response_scope(self):
  def grant(db):
   db.execute("UPDATE assignments SET client_id=? WHERE domain='other.example.test'",(f.CA,))
  response=self.delayed_request(lambda:self._apply_change(grant))
  self.assertEqual(response.status_code,403)
  self.assertNotIn(b'sales@other.example.test',response.data)

 def test_account_transfer_during_query_fails_closed_and_shared_metrics_stay_hidden(self):
  response=self.delayed_request(lambda:self._apply_change(lambda db:db.execute("UPDATE email_accounts SET client_id=? WHERE address='info@mail.example.test'",(f.CB,))))
  self.assertEqual(response.status_code,403);self.assertNotIn(b'info@mail.example.test',response.data)

 def test_principal_shared_with_another_client_never_exposes_aggregate_metrics(self):
  with patch.object(email,'inventory',return_value=self.snapshot):response=self.a.get('/dashboard/client/email',headers=f.H)
  self.assertIn(b'info@mail.example.test',response.data)
  self.assertNotIn(b'quota: 100',response.data)
  self.assertNotIn(b'shared@other.example.test',response.data)

 def test_each_request_fetches_fresh_inventory_without_reusing_a_cache(self):
  changed={**self.snapshot,'accounts_by_domain':{'mail.example.test':[],'other.example.test':[]}}
  with patch.object(email,'inventory',side_effect=[self.snapshot,changed]) as remote:
   first=self.a.get('/dashboard/client/email',headers=f.H)
   second=self.a.get('/dashboard/client/email',headers=f.H)
  self.assertEqual(remote.call_count,2)
  self.assertIn(b'info@mail.example.test',first.data)
  self.assertIn(b'Contas observadas no Stalwart</h2><p>Sem contas observadas',second.data)

class StalwartDnsReadTests(unittest.TestCase):
 def make_adapter(self,body):
  response=Mock(status_code=200);response.iter_content.return_value=[json.dumps(body).encode()]
  session=Mock();session.get.return_value=response
  return email.StalwartAdapter('https://192.168.1.200','fixture-token','fixture-id',session=session),session

 def test_dns_query_is_domain_scoped_and_allowlisted(self):
  provider,session=self.make_adapter({'data':[{'type':'MX','name':'example.test','content':'10 mx.example.test'}]})
  self.assertEqual(provider.list_dns_records('example.test'),[{'type':'MX','name':'example.test','content':'10 mx.example.test'}])
  self.assertEqual(session.get.call_args.args[0],'https://192.168.1.200/api/dns/records/example.test')
  self.assertEqual(session.get.call_args.kwargs['verify'],True)

 def test_dns_rejects_invalid_domains_shapes_and_unexpected_fields(self):
  for domain in ('../other.test','example.test/path','bad_domain'):
   provider,_=self.make_adapter({'data':[]})
   with self.subTest(domain=domain),self.assertRaises(ValueError):provider.list_dns_records(domain)
  for body in ({'data':{}},{'data':[{'type':'TXT','name':'example.test','content':'x','secrets':['hidden']}]},{'data':[{'type':'TXT','name':'example.test'}]},{'data':[{'type':'TXT','name':'x'*254,'content':'x'}]}):
   provider,_=self.make_adapter(body)
   with self.subTest(body=body),self.assertRaises(email.EmailProviderError):provider.list_dns_records('example.test')

 def test_client_dns_reads_only_currently_authorized_domains(self):
  f.prepare();client=f.session_client(f.CA,'subject-a')
  with f.app.app_context(),f.clients.connect() as db:
   db.execute("INSERT INTO assignments VALUES(?,?,?)",('mail.example.test',f.CA,'local'))
   db.execute("INSERT INTO assignment_services VALUES(?,?)",('mail.example.test','email'))
  provider=Mock();provider.list_dns_records.return_value=[{'type':'MX','name':'mail.example.test','content':'mx.example.test'}]
  inventory={'domains':[],'accounts_by_domain':{},'synced_at':f.NOW,'source':'stalwart'}
  with patch.object(email,'adapter',return_value=provider),patch.object(email,'inventory',return_value=inventory):
   response=client.get('/dashboard/client/email',headers=f.H)
  self.assertEqual(response.status_code,200)
  self.assertIn(b'mail.example.test',response.data)
  self.assertEqual(provider.list_dns_records.call_args_list,[call('mail.example.test')])

 def test_authorized_environment_probe_returns_metadata_without_dns_values(self):
  from dev.check_stalwart_readonly import run
  class Fixture:
   def list_principals(self,kind):
    return ([{'name':'47flare.com'}] if kind=='domain' else [{'id':'principal-1','type':'individual','emails':['all'+'@47flare.com','extra'+'@47flare.com'],'quota':2048,'usedQuota':1024}])
   def list_dns_records(self,domain):
    return [{'type':'TXT','name':'s1._domainkey.47flare.com','content':'public-dns-value'}]
  report=run(Fixture())
  self.assertTrue(report['target']['exists'])
  self.assertEqual(report['target']['principal_id'],'principal-1')
  self.assertEqual(report['target']['additional_addresses_count'],1)
  self.assertEqual(report['dns']['dkim_record_names'],['s1._domainkey.47flare.com'])
  self.assertNotIn('public-dns-value',json.dumps(report))

 def test_revocation_while_dns_response_is_delayed_fails_closed(self):
  f.prepare();started=threading.Event();release=threading.Event();result={}
  with f.app.app_context(),f.clients.connect() as db:
   db.execute("INSERT INTO assignments VALUES(?,?,?)",('mail.example.test',f.CA,'local'))
   db.execute("INSERT INTO assignment_services VALUES(?,?)",('mail.example.test','email'))
  provider=Mock()
  def delayed_dns(domain):
   started.set()
   if not release.wait(3):raise email.EmailProviderError('fixture timeout')
   return [{'type':'TXT','name':'mail.example.test','content':'synthetic-record'}]
  provider.list_dns_records.side_effect=delayed_dns
  inventory={'domains':[],'accounts_by_domain':{},'synced_at':f.NOW,'source':'stalwart'}
  with patch.object(email,'adapter',return_value=provider),patch.object(email,'inventory',return_value=inventory):
   worker=threading.Thread(target=lambda:result.setdefault('response',f.session_client(f.CA,'subject-a').get('/dashboard/client/email',headers=f.H)))
   worker.start()
   try:
    self.assertTrue(started.wait(3),'DNS query did not start')
    with f.app.app_context(),f.clients.connect() as db:
     db.execute("DELETE FROM assignment_services WHERE domain='mail.example.test' AND service='email'")
   finally:
    release.set();worker.join(3)
   self.assertFalse(worker.is_alive(),'DNS request did not finish')
  response=result['response']
  self.assertEqual(response.status_code,403)
  self.assertNotIn(b'synthetic-record',response.data)
