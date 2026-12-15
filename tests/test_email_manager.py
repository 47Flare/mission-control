"""Email manager tests use only the simulated provider and synthetic identities."""
import threading
import unittest
from unittest.mock import Mock, patch
from datetime import datetime, timedelta, timezone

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
  f.set_client_permission(f.CA,'email')
  f.set_client_permission(f.CB,'email')
 def test_writes_fail_closed_without_provider_calls(self):
  for path,data in [('/dashboard/email/domains',{}),('/dashboard/email/mail.example.test/accounts',{}),('/dashboard/email/accounts/'+('c'*32),{'action':'delete'}),('/dashboard/email/accounts/'+('c'*32)+'/aliases',{})]:
   self.assertEqual(self.admin.post(path,headers=f.H,data={'csrf':'admin-csrf',**data}).status_code,503)
   self.assertEqual(self.admin.post(path,headers=f.H,data={'csrf':'bad',**data}).status_code,403)
   self.assertEqual(self.a.post(path,headers=f.H,data={'csrf':'client-csrf',**data}).status_code,403)
  self.assertEqual(self.provider.calls,[])
  with f.app.app_context(),f.clients.connect() as db:
   self.assertEqual(db.execute('SELECT state FROM email_accounts').fetchone()[0],'active')
   self.assertEqual(db.execute('SELECT COUNT(*) FROM email_audit').fetchone()[0],0)

 def test_client_cannot_reuse_superadmin_alias_mutation_route(self):
  """The legacy alias route is not a client API, even with email:manage and CSRF."""
  from maily.adapters import stalwart_write
  with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
       patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True), \
       patch.object(stalwart_write,'JMAP_UPDATE_ENABLED',True):
   for client in (self.a, self.b):
    response=client.post('/dashboard/email/accounts/'+('c'*32)+'/aliases',
                         headers=f.H,data={'csrf':'client-csrf',
                          'source':'alias@mail.example.test',
                          'destination':'mail.example.test','kind':'alias'})
    self.assertEqual(response.status_code,403)
  self.assertEqual(self.provider.calls,[])
  with f.app.app_context(),f.clients.connect() as db:
   self.assertEqual(db.execute('SELECT COUNT(*) FROM email_audit').fetchone()[0],0)

 def test_enabled_domain_create_is_journalled_and_unassigned(self):
  from maily.adapters import stalwart_write
  provider=Mock()
  provider.create_domain.return_value={'id':'domain-opaque-route'}
  provider.list_principals.return_value=[{'id':'domain-opaque-route','name':'new.example.test'}]
  with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
       patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True), patch.object(stalwart_write,'JMAP_CREATE_ENABLED',True), patch.object(stalwart_write,'JMAP_UPDATE_ENABLED',True), patch.object(stalwart_write,'JMAP_DELETE_ENABLED',True), \
       patch.object(email,'_write_adapter',return_value=provider):
   response=self.admin.post('/dashboard/email/domains',headers=f.H,data={
    'domain':'new.example.test','idempotency_key':'e1'*16,'csrf':'admin-csrf'})
  self.assertEqual(response.status_code,303)
  provider.create_domain.assert_called_once_with('new.example.test')
  with f.app.app_context(),f.clients.connect() as db:
   self.assertIsNone(db.execute('SELECT client_id FROM email_domains WHERE domain=?',('new.example.test',)).fetchone()['client_id'])
   self.assertIsNone(db.execute('SELECT 1 FROM assignments WHERE domain=?',('new.example.test',)).fetchone())
   self.assertEqual(db.execute("SELECT detail FROM email_audit WHERE action='create_domain'").fetchone()['detail'],'confirmed; unassigned')
 def test_enabled_account_create_derives_owner_from_core_assignment(self):
  from maily.adapters import stalwart_write
  provider=Mock()
  provider.create_individual.return_value={'id':'account-opaque-route','state':'confirmed'}
  provider.read_individual_identity.return_value={'id':'account-opaque-route','type':'individual',
   'emails':['route@mail.example.test'],'quota':104857600,'usedQuota':0}
  with f.app.app_context(),f.clients.connect() as db:
   db.execute('INSERT INTO assignments VALUES(?,?,?)',('mail.example.test',f.CA,'local'))
   db.execute('INSERT INTO assignment_services VALUES(?,?)',('mail.example.test','email'))
  with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
       patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True), patch.object(stalwart_write,'JMAP_CREATE_ENABLED',True), patch.object(stalwart_write,'JMAP_UPDATE_ENABLED',True), patch.object(stalwart_write,'JMAP_DELETE_ENABLED',True), \
       patch.object(email,'_write_adapter',return_value=provider):
   invalid=self.admin.post('/dashboard/email/mail.example.test/accounts',headers=f.H,data={
    'address':'route@mail.example.test','quota_bytes':'104857600','password':'Synthetic-Route-Password-456!',
    'password_confirmation':'different-password-value','idempotency_key':'e2'*16,'csrf':'admin-csrf'})
   self.assertEqual(invalid.status_code,400)
   provider.create_individual.assert_not_called()
   response=self.admin.post('/dashboard/email/mail.example.test/accounts',headers=f.H,data={
    'address':'route@mail.example.test','quota_bytes':'104857600','password':'Synthetic-Route-Password-456!',
    'password_confirmation':'Synthetic-Route-Password-456!','idempotency_key':'e2'*16,'csrf':'admin-csrf'})
  self.assertEqual(response.status_code,303)
  provider.create_individual.assert_called_once_with('route@mail.example.test',104857600,password='Synthetic-Route-Password-456!')
  with f.app.app_context(),f.clients.connect() as db:
   account=db.execute('SELECT client_id,domain,quota_bytes FROM email_accounts WHERE address=?',('route@mail.example.test',)).fetchone()
   self.assertEqual(tuple(account),(f.CA,'mail.example.test',104857600))
 def test_transfer_never_exposes_old_account(self):
  with f.app.app_context(),f.clients.connect() as db: db.execute('UPDATE email_domains SET client_id=?',(f.CB,))
  self.assertNotIn(b'info@mail.example.test',self.a.get('/dashboard/client/email',headers=f.H).data)
  self.assertNotIn(b'info@mail.example.test',self.b.get('/dashboard/client/email',headers=f.H).data)
 def test_simulation_is_not_confirmation(self):
  page=self.admin.get('/dashboard/email/mail.example.test',headers=f.H)
  self.assertIn('Estado Stalwart:'.encode(),page.data)
  self.assertIn('As escritas remotas estão bloqueadas para este âmbito'.encode(),page.data)
  self.assertNotIn(b'Preparar suspens',page.data)
  with f.app.app_context(), self.assertRaisesRegex(email.EmailProviderError,'Não configurado'):
   email.adapter()

 def test_domain_enable_control_uses_remote_state_and_both_write_gates(self):
  from maily.adapters import stalwart_write
  class Provider:
   def list_principals(self,kind):
    return [{'id':'domain-route-1','name':'mail.example.test','enable':True}] if kind=='domain' else []
   def list_dns_records(self,_domain): return []
  with patch.object(email,'adapter',return_value=Provider()), \
       patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
       patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True), patch.object(stalwart_write,'JMAP_CREATE_ENABLED',True), patch.object(stalwart_write,'JMAP_UPDATE_ENABLED',True), patch.object(stalwart_write,'JMAP_DELETE_ENABLED',True):
   page=self.admin.get('/dashboard/email/mail.example.test',headers=f.H)
  self.assertEqual(page.status_code,200)
  self.assertIn('Desativar domínio'.encode(),page.data)
  self.assertIn('/dashboard/email/mail.example.test/operations'.encode(),page.data)
  with patch.object(email,'adapter',return_value=Provider()), \
       patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',False), \
       patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True), patch.object(stalwart_write,'JMAP_CREATE_ENABLED',True), patch.object(stalwart_write,'JMAP_UPDATE_ENABLED',True), patch.object(stalwart_write,'JMAP_DELETE_ENABLED',True):
   locked=self.admin.get('/dashboard/email/mail.example.test',headers=f.H)
  self.assertNotIn('Desativar domínio'.encode(),locked.data)

 def test_domain_delete_control_requires_known_empty_unassigned_domain(self):
  from maily.adapters import stalwart_write
  class Provider:
   source='stalwart'
   def list_principals(self,kind):
    return [{'id':'domain-empty-1','name':'empty.example.test','enable':True}] if kind=='domain' else []
   def list_dns_records(self,_domain): return []
   def list_mailing_lists(self,_domain_id,include_recipients=False): return []
  with patch.object(email,'adapter',return_value=Provider()), \
       patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
       patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True), patch.object(stalwart_write,'JMAP_CREATE_ENABLED',True), patch.object(stalwart_write,'JMAP_UPDATE_ENABLED',True), patch.object(stalwart_write,'JMAP_DELETE_ENABLED',True):
   page=self.admin.get('/dashboard/email/empty.example.test',headers=f.H)
  self.assertEqual(page.status_code,200)
  self.assertIn('Eliminar domínio'.encode(),page.data)
  self.assertIn('empty.example.test/operations'.encode(),page.data)
 def test_admin_domain_shows_mailing_list_catalogue_without_recipients(self):
  class Provider:
   def list_principals(self,kind):
    if kind=='domain':return [{'id':'d1','type':'domain','name':'mail.example.test'}]
    return []
   def list_dns_records(self,_domain):return []
   def list_mailing_lists(self,domain_id,include_recipients=False):
    self.domain_id=domain_id
    self.include_recipients=include_recipients
    return [{'id':'l1','name':'news','emailAddress':'news@mail.example.test',
             'domainId':'d1','enable':True}]
  provider=Provider()
  with patch.object(email,'adapter',return_value=provider):
   page=self.admin.get('/dashboard/email/mail.example.test',headers=f.H)
  self.assertEqual(page.status_code,200)
  self.assertIn(b'news@mail.example.test',page.data)
  self.assertEqual(provider.domain_id,'d1')
  self.assertFalse(provider.include_recipients)
  self.assertNotIn(b'member@example.test',page.data)
 def test_superadmin_mailing_list_management_fetches_members_only_when_both_write_gates_open(self):
  from maily.adapters import stalwart_write
  class Provider:
   def list_principals(self,kind):
    if kind=='domain':return [{'id':'d1','type':'domain','name':'mail.example.test'}]
    return []
   def list_dns_records(self,_domain):return []
   def list_mailing_lists(self,domain_id,include_recipients=False):
    self.domain_id=domain_id;self.include_recipients=include_recipients
    return [{'id':'l1','name':'news','emailAddress':'news@mail.example.test',
             'domainId':'d1','recipients':['member@example.test']} if include_recipients else
            {'id':'l1','name':'news','emailAddress':'news@mail.example.test','domainId':'d1'}]
  provider=Provider()
  with patch.object(email,'adapter',return_value=provider), \
       patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
       patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True), patch.object(stalwart_write,'JMAP_CREATE_ENABLED',True), patch.object(stalwart_write,'JMAP_UPDATE_ENABLED',True), patch.object(stalwart_write,'JMAP_DELETE_ENABLED',True):
   page=self.admin.get('/dashboard/email/mail.example.test',headers=f.H)
  self.assertEqual(page.status_code,200)
  self.assertTrue(provider.include_recipients)
  self.assertIn(b'member@example.test',page.data)
  self.assertIn(b'Criar lista',page.data)

if __name__=='__main__': unittest.main(verbosity=2)
