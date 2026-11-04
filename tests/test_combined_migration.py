import sqlite3, tempfile, unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
import test_panel as f
import clients, hosting, servers, databases, email_manager, php_manager, resources, domain_manager

class CombinedMigration(unittest.TestCase):
 def test_reference_schema_migration_and_snapshot_restore(self):
  with tempfile.TemporaryDirectory() as directory:
   path=Path(directory)/'fixture.sqlite'; saved=Path(directory)/'before.sqlite'
   with closing(sqlite3.connect(path)) as db:
    db.execute('PRAGMA foreign_keys=ON')
    db.executescript((Path(__file__).parent/'fixtures'/'mission6.sql').read_text(encoding='utf-8'))
    db.execute('INSERT INTO clients VALUES(?,?,?,?,?,?,?)',(f.CA,'Synthetic','sample@example.test',1,'subject-a',1,f.NOW))
    db.execute('INSERT INTO assignments VALUES(?,?,?)',('loja.example',f.CA,'local'))
    db.execute('INSERT INTO assignment_services VALUES(?,?)',('loja.example','hosting'))
    db.execute('INSERT INTO hosting_assignments VALUES(?,?,?)',(f.ONE,f.CA,f.NOW))
    db.execute('INSERT INTO servers VALUES(?,?,?,?,?,?)',(f.servers.SHARED,'Synthetic','local','sharedhost','Web',f.NOW))
    db.execute('INSERT INTO server_hostings VALUES(?,?)',(f.ONE,f.servers.SHARED))
    db.execute("INSERT INTO database_sources VALUES(?,'available',?,?)",(f.servers.SHARED,f.NOW,f.NOW))
    db.execute("INSERT INTO database_catalog(id,server_id,name,engine,version,observed_at) VALUES(?,?,?,'MariaDB','10',?)",('d'*32,f.servers.SHARED,'example_db',f.NOW))
    db.execute('INSERT INTO database_hostings VALUES(?,?,1)',('d'*32,f.ONE))
    db.commit()
   with closing(sqlite3.connect(path)) as db, closing(sqlite3.connect(saved)) as copy:
    db.backup(copy)
    before_schema=dict(db.execute("SELECT name,sql FROM sqlite_master WHERE type IN ('table','index','trigger') AND sql IS NOT NULL"))
    before={name:db.execute('SELECT * FROM "'+name+'"').fetchall() for name in before_schema if db.execute("SELECT type FROM sqlite_master WHERE name=?",(name,)).fetchone()[0]=='table'}
   with f.app.app_context(),patch.dict(f.app.config,{'CLIENTS_DB':str(path)}):
    def initialise_all():
     clients.initialise();hosting.initialise();servers.initialise();databases.initialise();email_manager.initialise();php_manager.initialise();resources.initialise();domain_manager.initialise()
    initialise_all()
    with closing(sqlite3.connect(path)) as db:
     first=list(db.execute("SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type,name"))
    initialise_all()
    with closing(sqlite3.connect(path)) as db:
     self.assertEqual(first,list(db.execute("SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type,name")))
   with closing(sqlite3.connect(path)) as db:
    after_schema=dict(db.execute("SELECT name,sql FROM sqlite_master WHERE type IN ('table','index','trigger') AND sql IS NOT NULL"))
    for name,sql in before_schema.items(): self.assertEqual(sql,after_schema[name],name)
    for name,rows in before.items(): self.assertEqual(rows,db.execute('SELECT * FROM "'+name+'"').fetchall(),name)
    self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')
    self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[])
   with closing(sqlite3.connect(saved)) as source, closing(sqlite3.connect(path)) as target: source.backup(target)
   with closing(sqlite3.connect(path)) as db:
    self.assertEqual(before_schema,dict(db.execute("SELECT name,sql FROM sqlite_master WHERE type IN ('table','index','trigger') AND sql IS NOT NULL")))
    for name,rows in before.items(): self.assertEqual(rows,db.execute('SELECT * FROM "'+name+'"').fetchall(),name)
    self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')
    self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[])
