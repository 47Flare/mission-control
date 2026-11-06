import re, unittest
from unittest.mock import patch
import test_panel as f
import clients
import email_manager as email

class C71BrowserRoundTripRegression(unittest.TestCase):
 def setUp(self):
  f.prepare();self.admin=f.session_admin();self.client=f.session_client(f.CA,'subject-a')
  self.values={'domain':email.C7_ALLOWED_DOMAIN,'local_part':'c7-smoke','password':'Synthetic-Form-Password-2026!','password_confirmation':'Synthetic-Form-Password-2026!','quota_bytes':str(email.C7_ALLOWED_QUOTA),'confirm_operation':'yes'}
 def test_rendered_csrf_submission_reaches_locked_response(self):
  page=self.admin.get('/dashboard/email',headers=f.H)
  self.assertEqual(page.status_code,200)
  token=re.search(rb'name="csrf" value="([^"]+)"',page.data)
  self.assertIsNotNone(token)
  payload=dict(self.values,csrf=token.group(1).decode())
  with patch('email_manager.adapter',side_effect=AssertionError('must not contact Stalwart')):
   response=self.admin.post('/dashboard/email/create-account',headers=f.H,data=payload)
  self.assertEqual(response.status_code,503)
  self.assertIn('Criação de caixas ainda não ativada'.encode(),response.data)
  self.assertNotIn(payload['password'].encode(),response.data)
  with f.app.app_context(),f.clients.connect() as db:
   self.assertEqual(db.execute('SELECT COUNT(*) FROM lab_mail_operations').fetchone()[0],0)
   self.assertEqual(db.execute('SELECT COUNT(*) FROM email_audit').fetchone()[0],0)
 def test_missing_csrf_and_non_superadmin_still_403_with_safe_reason_logs(self):
  payload=dict(self.values,csrf='synthetic-csrf-value')
  with self.assertLogs(f.app.logger,level='WARNING') as captured:
   denied=self.admin.post('/dashboard/email/create-account',headers=f.H,data=payload)
  self.assertEqual(denied.status_code,403)
  csrf_logs='\n'.join(captured.output)
  self.assertIn('stage=csrf',csrf_logs);self.assertIn('method=POST',csrf_logs)
  self.assertIn('status=403',csrf_logs);self.assertRegex(csrf_logs,r'correlation_id=[0-9a-f]{24}')
  self.assertNotIn('synthetic-csrf-value',csrf_logs)
  self.assertNotIn(self.values['password'],csrf_logs)
  self.assertRegex(denied.headers.get('X-Flarebo-Correlation-ID',''),r'^[0-9a-f]{24}$')
  with self.assertLogs(f.app.logger,level='WARNING') as captured:
   denied=self.client.post('/dashboard/email/create-account',headers=f.H,data=payload)
  self.assertEqual(denied.status_code,403)
  self.assertIn('stage=superadmin_session','\n'.join(captured.output))
 def test_missing_internal_proxy_header_is_rejected_before_route(self):
  payload=dict(self.values,csrf='synthetic-csrf-value')
  with self.assertLogs(f.app.logger,level='WARNING') as captured:
   response=self.admin.post('/dashboard/email/create-account',data=payload)
  self.assertEqual(response.status_code,403)
  log='\n'.join(captured.output)
  self.assertIn('stage=proxy_header',log);self.assertRegex(log,r'correlation_id=[0-9a-f]{24}')
  self.assertNotIn('synthetic-csrf-value',log);self.assertNotIn(self.values['password'],log)

if __name__=='__main__':unittest.main(verbosity=2)