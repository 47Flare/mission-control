import unittest
import test_panel as f

class PinTests(unittest.TestCase):
 def setUp(self):
  f.prepare()
  with f.app.app_context(),f.clients.connect() as db:
   db.execute('DELETE FROM dashboard_pins');db.execute('DELETE FROM dashboard_pin_preferences')
  self.admin=f.session_admin();self.client=f.session_client(f.CA,'subject-a')
 def test_pin_unpin_and_explicit_empty(self):
  p='/dashboard/quick-actions'
  self.assertEqual(self.admin.post(p,headers=f.H,data={'csrf':'wrong','tool':'/dashboard/hosting','action':'unpin'}).status_code,403)
  self.assertEqual(self.admin.post(p,headers=f.H,data={'csrf':'admin-csrf','tool':'/dashboard/unknown','action':'pin'}).status_code,403)
  for path in ['/dashboard/hosting','/dashboard/php','/dashboard/resources','/dashboard/domain-config']:
   self.assertEqual(self.admin.post(p,headers=f.H,data={'csrf':'admin-csrf','tool':path,'action':'unpin'}).status_code,303)
  page=self.admin.get('/dashboard/',headers=f.H);self.assertIn('Sem ações afixadas.'.encode(),page.data)
  self.assertEqual(self.admin.post(p,headers=f.H,data={'csrf':'admin-csrf','tool':'/dashboard/email','action':'pin'}).status_code,303)
 def test_client_cannot_pin_admin_tool(self):
  self.assertEqual(self.client.post('/dashboard/quick-actions',headers=f.H,data={'csrf':'client-csrf','tool':'/dashboard/clients','action':'pin'}).status_code,403)
 def test_revoke_hides_and_restore_preserves_pin(self):
  f.set_client_permission(f.CA,'hosting',True)
  p='/dashboard/quick-actions'; data={'csrf':'client-csrf','tool':'/dashboard/client/hosting','action':'pin'}
  self.assertEqual(self.client.post(p,headers=f.H,data=data).status_code,303)
  f.set_client_permission(f.CA,'hosting',False)
  self.assertEqual(self.client.post(p,headers=f.H,data=data).status_code,403)
  with f.app.app_context(),f.clients.connect() as db:
   self.assertEqual(db.execute("SELECT COUNT(*) FROM dashboard_pins WHERE tool_path='/dashboard/client/hosting'").fetchone()[0],1)
  page=self.client.get('/dashboard/client/',headers=f.H);self.assertNotIn(b'data-search="alojamentos',page.data)
  f.set_client_permission(f.CA,'hosting',True)
  page=self.client.get('/dashboard/client/',headers=f.H);self.assertIn(b'aria-pressed="true"',page.data)
 def test_accounts_and_users_do_not_share_preferences(self):
  p='/dashboard/quick-actions';a={'csrf':'client-csrf','tool':'/dashboard/client/hosting','action':'unpin'}
  self.assertEqual(self.client.post(p,headers=f.H,data=a).status_code,303)
  other=f.session_client(f.CB,'subject-b'); page=other.get('/dashboard/client/',headers=f.H)
  self.assertEqual(page.status_code,200)
  with f.app.app_context(),f.clients.connect() as db:
   self.assertEqual(db.execute('SELECT COUNT(DISTINCT principal) FROM dashboard_pin_preferences').fetchone()[0],1)
 def test_concurrent_duplicate_pin_is_idempotent(self):
  import threading
  barrier=threading.Barrier(2); results=[]
  def work():
   c=f.session_admin();barrier.wait();results.append(c.post('/dashboard/quick-actions',headers=f.H,data={'csrf':'admin-csrf','tool':'/dashboard/email','action':'pin'}).status_code)
  threads=[threading.Thread(target=work) for _ in range(2)]
  for t in threads:t.start()
  for t in threads:t.join()
  self.assertEqual(sorted(results),[303,303])
  with f.app.app_context(),f.clients.connect() as db:self.assertEqual(db.execute("SELECT COUNT(*) FROM dashboard_pins WHERE tool_path='/dashboard/email'").fetchone()[0],1)
 def test_delegated_context_revocation_and_restore(self):
  uid=f.user_for_client(f.CA)
  self.admin.post('/dashboard/clients/'+f.CA+'/memberships/'+uid+'/permissions',headers=f.H,data={'csrf':'admin-csrf','php_view':'1'})
  grant={'csrf':'admin-csrf','delegate_client_id':f.CA,'php_view':'1'}
  self.assertEqual(self.admin.post('/dashboard/clients/'+f.CB+'/delegations',headers=f.H,data=grant).status_code,303)
  self.assertEqual(self.client.post('/dashboard/select-account',headers=f.H,data={'csrf':'client-csrf','context_client_id':f.CB,'access_client_id':f.CA}).status_code,303)
  with self.client.session_transaction() as session: context_csrf=session['csrf']
  self.assertNotEqual(context_csrf,'client-csrf')
  self.assertEqual(self.client.post('/dashboard/quick-actions',headers=f.H,data={'csrf':context_csrf,'tool':'/dashboard/client/php','action':'pin'}).status_code,303)
  self.admin.post('/dashboard/clients/'+f.CB+'/delegations/'+f.CA,headers=f.H,data={'csrf':'admin-csrf'})
  self.assertNotEqual(self.client.post('/dashboard/quick-actions',headers=f.H,data={'csrf':context_csrf,'tool':'/dashboard/client/php','action':'pin'}).status_code,303)
  with f.app.app_context(),f.clients.connect() as db:self.assertEqual(db.execute("SELECT COUNT(*) FROM dashboard_pins WHERE context_id=? AND tool_path='/dashboard/client/php'",(f.CB,)).fetchone()[0],1)
