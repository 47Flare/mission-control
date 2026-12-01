import unittest
from unittest.mock import patch
from datetime import datetime, timezone
import test_panel as f

class OperationalDashboardTests(unittest.TestCase):
 def setUp(self):
  f.prepare(); self.admin=f.session_admin(); self.client=f.session_client(f.CA,'subject-a')
 def test_admin_monitor_states(self):
  import json
  for checks, expected in [([], 'Monitorização indisponível'),([{'domain':'example.test','status':'ok'}], 'Domínios verificados sem falhas'),([{'domain':'example.test','status':'error'}], 'Falhas confirmadas nos domínios'),([{'domain':'example.test','status':'pending'}], 'Domínios a verificar')]:
   fresh_checked_at=datetime.now(timezone.utc).isoformat()
   with self.subTest(expected=expected), patch('auth.monitor_command',return_value=json.dumps({'checked_at':fresh_checked_at,'checks':checks})), patch('auth.socket.create_connection',side_effect=OSError()):
    response=self.admin.get('/dashboard/',headers=f.H); self.assertEqual(response.status_code,200); self.assertIn(expected.encode(),response.data); self.assertIn('Estado do serviço desconhecido'.encode(),response.data)
 def test_client_missing_monitor_is_unknown(self):
  with patch('clients.monitor',return_value=None):
   response=self.client.get('/dashboard/client/',headers=f.H)
  self.assertEqual(response.status_code,200); self.assertIn('Estado desconhecido'.encode(),response.data); self.assertNotIn('Domínios monitorizados sem falhas'.encode(),response.data)
 def test_client_does_not_expose_other_domains(self):
  with patch('clients.monitor',return_value={'loja.example':{'status':'ok'},'private.example':{'status':'error'}}):
   response=self.client.get('/dashboard/client/',headers=f.H)
  self.assertEqual(response.status_code,200); self.assertNotIn(b'private.example',response.data)
