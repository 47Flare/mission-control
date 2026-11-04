import sqlite3,unittest
from unittest.mock import patch
import test_panel as f
import clients

class ConnectionLifecycle(unittest.TestCase):
 def setUp(self):f.prepare()
 def test_commit_and_close(self):
  with f.app.app_context():
   with clients.connect() as db:db.execute("UPDATE clients SET name='Committed' WHERE id=?",(f.CA,))
   with self.assertRaises(sqlite3.ProgrammingError):db.execute('SELECT 1')
   with clients.connect() as check:self.assertEqual(check.execute('SELECT name FROM clients WHERE id=?',(f.CA,)).fetchone()[0],'Committed')
 def test_rollback_and_close(self):
  with f.app.app_context():
   with self.assertRaises(RuntimeError):
    with clients.connect() as db:
     db.execute('BEGIN IMMEDIATE');db.execute("UPDATE clients SET name='Not committed' WHERE id=?",(f.CA,));raise RuntimeError('test')
   with self.assertRaises(sqlite3.ProgrammingError):db.execute('SELECT 1')
   with clients.connect() as check:self.assertNotEqual(check.execute('SELECT name FROM clients WHERE id=?',(f.CA,)).fetchone()[0],'Not committed')
 def test_fk_and_failure_during_setup_closes(self):
  with f.app.app_context():
   with clients.connect() as db:
    self.assertEqual(db.execute('PRAGMA foreign_keys').fetchone()[0],1)
    with self.assertRaises(sqlite3.IntegrityError):db.execute("INSERT INTO hosting_assignments VALUES('fixture','missing','now')")
   class Broken:
    closed=False
    row_factory=None
    def execute(self,*a):raise sqlite3.OperationalError('fixture')
    def close(self):self.closed=True
   broken=Broken()
   with patch('clients.sqlite3.connect',return_value=broken):
    with self.assertRaises(sqlite3.OperationalError):
     with clients.connect():pass
   self.assertTrue(broken.closed)
 def test_sequential_writes_release_lock(self):
  with f.app.app_context():
   with clients.connect() as db:db.execute('BEGIN IMMEDIATE');db.execute("UPDATE clients SET name='One' WHERE id=?",(f.CA,))
   with clients.connect() as db2:db2.execute('BEGIN IMMEDIATE');db2.execute("UPDATE clients SET name='Two' WHERE id=?",(f.CA,))
   with clients.connect() as db3:self.assertEqual(db3.execute('SELECT name FROM clients WHERE id=?',(f.CA,)).fetchone()[0],'Two')
if __name__=='__main__':unittest.main(verbosity=2)
