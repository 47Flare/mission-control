import os, sqlite3, tempfile, unittest
from pathlib import Path
import test_panel as f

class MigrationTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.path=os.path.join(self.tmp.name,'old.sqlite'); self.previous=f.app.config['CLIENTS_DB']; f.app.config['CLIENTS_DB']=self.path
  source=Path('clients.py').read_text(encoding='utf8'); schema=source.split("db.executescript('''",1)[1].split("''')",1)[0].replace("'hosting','files','php'", "'hosting','php'")
  db=sqlite3.connect(self.path); db.executescript(schema); db.executescript("""
 INSERT INTO clients VALUES('a','A','a@example.test',1,'a',1,'now');
 INSERT INTO clients VALUES('b','B','b@example.test',1,'b',1,'now');
 INSERT INTO users VALUES('u',1,'now');
 INSERT INTO user_client_memberships VALUES('u','b',1,'now','admin',NULL);
 INSERT INTO client_module_permissions VALUES('a','hosting',1,1,'now','admin');
 INSERT INTO user_client_module_permissions VALUES('u','b','hosting',1,0,'now','admin');
 INSERT INTO client_delegations VALUES('a','b','hosting',1,0,'now','admin','now','admin');
 CREATE TABLE hosting_assignments(hosting_id TEXT PRIMARY KEY,client_id TEXT REFERENCES clients(id),assigned_at TEXT);
 INSERT INTO hosting_assignments VALUES('site','a','now');
 CREATE TABLE marker(v TEXT);
 CREATE TRIGGER grant_marker AFTER INSERT ON client_module_permissions BEGIN INSERT INTO marker VALUES(NEW.module); END;
 CREATE INDEX custom_grant_index ON user_client_module_permissions(module);
 """); db.commit(); db.close()
 def tearDown(self):
  f.app.config['CLIENTS_DB']=self.previous; self.tmp.cleanup()
 def snapshot(self):
  db=sqlite3.connect(self.path); result=list(db.iterdump()); db.close(); return result
 def test_upgrade_preserves_data_and_schema(self):
  with f.app.app_context(): f.clients.migrate_files_schema()
  db=sqlite3.connect(self.path); db.execute('PRAGMA foreign_keys=ON')
  self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok'); self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[])
  for table in ('client_module_permissions','user_client_module_permissions','client_delegations'):
   self.assertEqual(db.execute('SELECT module FROM '+table).fetchall(),[('hosting',)])
   self.assertIn("'files'",db.execute("SELECT sql FROM sqlite_master WHERE name=?",(table,)).fetchone()[0])
  self.assertEqual(db.execute('SELECT * FROM hosting_assignments').fetchall(), [('site','a','now')])
  self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE name IN ('grant_marker','custom_grant_index','idx_delegations_recipient')").fetchone()[0],3)
  db.execute("INSERT INTO client_module_permissions VALUES('a','files',1,0,'now','admin')")
  db.execute("INSERT INTO user_client_module_permissions VALUES('u','b','files',1,0,'now','admin')")
  db.execute("INSERT INTO client_delegations VALUES('a','b','files',1,0,'now','admin','now','admin')")
  self.assertEqual(db.execute('SELECT * FROM marker').fetchall(), [('files',)])
  with self.assertRaises(sqlite3.IntegrityError): db.execute("INSERT INTO client_module_permissions VALUES('a','invalid',1,0,'now','admin')")
  db.commit(); db.close(); before=self.snapshot()
  with f.app.app_context(): f.clients.migrate_files_schema()
  self.assertEqual(self.snapshot(),before)
 def test_rollback(self):
  db=sqlite3.connect(self.path); db.execute('CREATE TABLE user_client_module_permissions_files_upgrade(x)'); db.commit(); db.close(); before=self.snapshot()
  with f.app.app_context(), self.assertRaises(sqlite3.OperationalError): f.clients.migrate_files_schema()
  self.assertEqual(self.snapshot(),before)
 def test_new_install(self):
  os.unlink(self.path)
  with f.app.app_context(): f.clients.initialise()
  db=sqlite3.connect(self.path)
  for table in ('client_module_permissions','user_client_module_permissions','client_delegations'):
   self.assertIn("'files'",db.execute("SELECT sql FROM sqlite_master WHERE name=?",(table,)).fetchone()[0])
  self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok'); db.close()
