import unittest
import test_panel as f
import databases
import email_manager

class Migration(unittest.TestCase):
 def test_additive_and_idempotent(self):
  f.prepare()
  with f.app.app_context(),f.clients.connect() as db:
   for name in ('email_audit','email_aliases','email_accounts','email_domains','database_audit','database_hostings','database_catalog','database_sources'):db.execute('DROP TABLE IF EXISTS '+name)
   before_schema={r[0]:r[1] for r in db.execute("SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
   before={name:[tuple(r) for r in db.execute('SELECT * FROM "'+name+'"')] for name in before_schema}
  with f.app.app_context():databases.initialise();databases.initialise();email_manager.initialise();email_manager.initialise()
  with f.app.app_context(),f.clients.connect() as db:
   after_schema={r[0]:r[1] for r in db.execute("SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
   self.assertEqual(set(after_schema)-set(before_schema),{'database_sources','database_catalog','database_hostings','database_audit','email_domains','email_accounts','email_aliases','email_audit'})
   for name in before_schema:
    self.assertEqual(after_schema[name],before_schema[name]);self.assertEqual([tuple(r) for r in db.execute('SELECT * FROM "'+name+'"')],before[name])
   self.assertEqual(db.execute('PRAGMA quick_check').fetchone()[0],'ok')
