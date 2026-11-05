import os,runpy,socket,subprocess,unittest
import test_panel as f
class Safety(unittest.TestCase):
 def test_connections_and_process_creation_blocked(self):
  with self.assertRaises(OSError):socket.create_connection(('127.0.0.1',9))
  sock=socket.socket()
  try:
   with self.assertRaises(OSError):sock.connect(('127.0.0.1',9))
  finally:sock.close()
  with self.assertRaises(OSError):subprocess.Popen(['ignored'])
 def test_legacy_probe_refuses_lab(self):
  with self.assertRaises(RuntimeError):runpy.run_path(os.path.join(os.path.dirname(__file__),'..','app.py'))
 def test_sync_cannot_start_ssh(self):
  f.prepare(); c=f.session_admin()
  self.assertEqual(c.post('/dashboard/servers/'+f.servers.SHARED+'/sync',headers=f.H,data={'csrf':'admin-csrf'}).status_code,503)
if __name__=='__main__':unittest.main(verbosity=2)
