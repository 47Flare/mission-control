import os, sqlite3, tempfile, unittest
from contextlib import closing
from unittest.mock import patch
import test_panel as f
import php_manager, resources, domain_manager

class ReviewMigration(unittest.TestCase):
 def test_mission6_copy_is_preserved_and_initialisation_idempotent(self):
  f.prepare()
  with tempfile.TemporaryDirectory() as directory:
   path=os.path.join(directory,'copy.sqlite')
   with f.app.app_context(), f.clients.connect() as source, closing(sqlite3.connect(path)) as target: source.backup(target)
   with closing(sqlite3.connect(path)) as db, db:
    for name in ('panel_settings_owners','php_profile_audit','php_profiles','hosting_resource_audit','hosting_resource_limits','hosting_domain_audit','hosting_domain_settings'):
     db.execute('DROP TABLE IF EXISTS '+name)
    before={r[0]:db.execute('SELECT * FROM "'+r[0]+'"').fetchall() for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()}
   with f.app.app_context(),patch.dict(f.app.config,{'CLIENTS_DB':path}):
    for _ in range(2): php_manager.initialise();resources.initialise();domain_manager.initialise()
   with closing(sqlite3.connect(path)) as db:
    for name,rows in before.items(): self.assertEqual(rows,db.execute('SELECT * FROM "'+name+'"').fetchall(),name)
    self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')

 def test_audit_failure_rolls_back_resource_write(self):
  f.prepare()
  with f.app.app_context(),f.clients.connect() as db:
   db.execute('DELETE FROM hosting_resource_limits WHERE hosting_id=?',(f.ONE,))
   db.execute("CREATE TRIGGER fail_resource_audit BEFORE INSERT ON hosting_resource_audit BEGIN SELECT RAISE(ABORT,'fixture'); END")
  try:
   with self.assertRaises(sqlite3.IntegrityError):
    f.session_admin().post('/dashboard/resources/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','disk_quota_gib':'12','inode_quota':'123456'})
   with f.app.app_context(),f.clients.connect() as db:self.assertIsNone(db.execute('SELECT 1 FROM hosting_resource_limits WHERE hosting_id=?',(f.ONE,)).fetchone())
  finally:
   with f.app.app_context(),f.clients.connect() as db:db.execute('DROP TRIGGER fail_resource_audit')
