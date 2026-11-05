import unittest
import test_panel as f
import resources

class ResourceStateTests(unittest.TestCase):
 def test_unknown_is_not_reported_as_available_or_failed(self):
  f.prepare()
  with f.app.app_context():
   base={'id':f.ONE,'size_bytes':1}
   for fields in ({},{'nginx_active':True},{'nginx_active':True,'php_configured':True}):
    self.assertEqual(resources.view(base|fields)['state'],'Desconhecido')
   self.assertEqual(resources.view(base|{'nginx_active':True,'php_configured':False})['state'],'Disponível')
   self.assertEqual(resources.view(base|{'nginx_active':True,'php_configured':True,'php_active':False})['state'],'Verificar')
 def test_labels_distinguish_observed_and_desired(self):
  f.prepare();response=f.session_client(f.CA,'subject-a').get('/dashboard/client/resources',headers=f.H)
  self.assertEqual(response.status_code,200)
  self.assertIn('Estado observado:'.encode(),response.data)
  self.assertIn('Quota pretendida no painel:'.encode(),response.data)
