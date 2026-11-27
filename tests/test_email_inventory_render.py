import unittest
from unittest.mock import patch
import test_panel as f
import email_manager as email

DOMAIN='maily-test.47flare.com'
ENTRY={'address':'c4-smoke@maily-test.47flare.com','principal_id':37,'quota':268435456,
       'used':123456,'alias_candidate':False,'principal_domains':[DOMAIN],
       'principal_emails':['c4-smoke@maily-test.47flare.com']}
LIVE={'domains':[{'name':DOMAIN}],'accounts_by_domain':{DOMAIN:[ENTRY]},'synced_at':'2026-11-06T11:00:00+00:00'}

class EmailInventoryRenderTests(unittest.TestCase):
 def setUp(self):
  f.prepare()
  self.admin=f.session_admin()
  with f.app.app_context():
   self.secret=patch.object(email.core.configuration,'get_secret',return_value='synthetic-secret')
   self.secret.start()
  self.addCleanup(self.secret.stop)

 def test_superadmin_list_and_domain_render_remote_inventory(self):
  with patch('email_manager.inventory',return_value=LIVE), patch('email_manager.safe_dns_snapshot',return_value=([],'available')):
   listing=self.admin.get('/dashboard/email',headers=f.H)
   detail=self.admin.get('/dashboard/email/'+DOMAIN,headers=f.H)
  self.assertEqual(listing.status_code,200)
  self.assertIn(DOMAIN.encode(),listing.data)
  self.assertIn('Gerir domínio, caixas, DKIM e DNS'.encode(),listing.data)
  self.assertIn(b'c4-smoke@',listing.data)
  self.assertIn(b'256 MiB',listing.data)
  self.assertIn(b'123,456 B',listing.data)
  self.assertEqual(detail.status_code,200)
  self.assertIn(b'Contas observadas no Stalwart',detail.data)
  self.assertIn(b'c4-smoke@',detail.data)
  self.assertIn(b'256 MiB',detail.data)
  self.assertNotIn(b'secrets',detail.data)
  self.assertNotIn(b'password',detail.data.lower())

 def test_legitimate_empty_inventory_is_distinct(self):
  empty={'domains':[{'name':DOMAIN}],'accounts_by_domain':{DOMAIN:[]},'synced_at':'2026-11-06T11:00:00+00:00'}
  with patch('email_manager.inventory',return_value=empty), patch('email_manager.safe_dns_snapshot',return_value=([],'available')):
   response=self.admin.get('/dashboard/email/'+DOMAIN,headers=f.H)
  self.assertEqual(response.status_code,200)
  self.assertIn('Não há contas observadas neste domínio'.encode(),response.data)

 def test_provider_failure_is_not_rendered_as_empty(self):
  with patch('email_manager.inventory',side_effect=email.EmailProviderError('Stalwart indisponível')):
   response=self.admin.get('/dashboard/email/'+DOMAIN,headers=f.H)
  self.assertEqual(response.status_code,200)
  self.assertIn('Inventário Stalwart indisponível; não é possível confirmar se existem contas'.encode(),response.data)
  self.assertNotIn('Não há contas observadas neste domínio'.encode(),response.data)

if __name__=='__main__': unittest.main()
