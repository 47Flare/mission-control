import os, sqlite3, tempfile, unittest
from contextlib import closing
from unittest.mock import patch
import test_panel as f
import databases, email_manager, php_manager, resources, domain_manager

class IntegrationMigration(unittest.TestCase):
 def test_mission6_data_survives_all_initializers_twice(self):
  f.prepare()
  with tempfile.TemporaryDirectory() as directory:
   path=os.path.join(directory,'fixture.sqlite')
   with f.app.app_context(), f.clients.connect() as source, closing(sqlite3.connect(path)) as target: source.backup(target)
   new_tables=('database_privileges','database_users','database_operations','email_aliases','email_accounts','email_domains','email_audit','panel_settings_owners','php_profile_audit','php_profiles','hosting_resource_audit','hosting_resource_limits','hosting_domain_audit','hosting_domain_settings')
   with closing(sqlite3.connect(path)) as db, db:
    for name in new_tables: db.execute('DROP TABLE IF EXISTS '+name)
    before={r[0]:db.execute('SELECT * FROM "'+r[0]+'"').fetchall() for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()}
   with f.app.app_context(),patch.dict(f.app.config,{'CLIENTS_DB':path}):
    for _ in range(2):
     databases.initialise();email_manager.initialise();php_manager.initialise();resources.initialise();domain_manager.initialise()
   with closing(sqlite3.connect(path)) as db:
    for name,rows in before.items(): self.assertEqual(rows,db.execute('SELECT * FROM "'+name+'"').fetchall(),name)
    self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')
    self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[])
