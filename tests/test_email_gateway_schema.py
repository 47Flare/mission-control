"""Migration checks against synthetic SQLite data; no network or real accounts."""
import ast
import sqlite3
import unittest
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path


SQL_ROOT = Path(__file__).resolve().parent / 'fixtures' / 'ticker_gateway'


class GatewaySchemaTests(unittest.TestCase):
    def test_old_schema_data_and_versions_survive_repeat(self):
        db = sqlite3.connect(':memory:')
        db.executescript("CREATE TABLE clients(id TEXT PRIMARY KEY); CREATE TABLE tickets(id TEXT PRIMARY KEY, created_at TEXT, subject TEXT); CREATE TABLE ticket_messages(id INTEGER PRIMARY KEY, body TEXT); INSERT INTO clients VALUES('c'); INSERT INTO tickets VALUES('old','2020','original'); INSERT INTO ticket_messages VALUES(1,'original body');")
        root = SQL_ROOT
        first = (root / 'support_email_gateway.sql').read_text()
        second = (root / 'support_email_gateway_v2.sql').read_text()
        third = (root / 'support_email_gateway_v3.sql').read_text()
        fourth = (root / 'support_email_gateway_v4.sql').read_text()
        fifth = (root / 'support_email_gateway_v5.sql').read_text()
        sixth = (root / 'support_email_gateway_v6.sql').read_text()
        seventh = (root / 'support_email_gateway_v7.sql').read_text()
        eighth = (root / 'support_email_gateway_v8.sql').read_text()
        ninth = (root / 'support_email_gateway_v9.sql').read_text()
        for _ in range(2):
            db.executescript(first)
            db.executescript(second)
            db.executescript(third)
            db.executescript(fourth)
            db.executescript(fifth)
            db.executescript(sixth)
            db.executescript(seventh)
            db.executescript(eighth)
            db.executescript(ninth)
        self.assertEqual(db.execute('SELECT subject FROM tickets').fetchone()[0], 'original')
        self.assertEqual(db.execute('SELECT body FROM ticket_messages').fetchone()[0], 'original body')
        self.assertEqual(db.execute('SELECT version FROM support_schema_versions ORDER BY version').fetchall(), [(1,), (2,), (3,), (4,), (5,), (6,), (7,), (8,), (9,)])
        self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_public_numbers').fetchone()[0], 1)
    def test_additive_repeatable_and_unique(self):
        db = sqlite3.connect(':memory:')
        db.executescript("CREATE TABLE tickets(id TEXT PRIMARY KEY, created_at TEXT);"
                         "CREATE TABLE ticket_messages(id INTEGER PRIMARY KEY);"
                         "INSERT INTO tickets VALUES('old','2020');")
        sql = (SQL_ROOT / 'support_email_gateway.sql').read_text()
        db.executescript(sql)
        db.executescript(sql)
        db.execute("INSERT INTO tickets VALUES('new','2021')")
        self.assertEqual(db.execute('SELECT number,ticket_id FROM ticket_public_numbers ORDER BY number').fetchall(), [(1, 'old'), (2, 'new')])
        db.execute("INSERT INTO ticket_email_processed VALUES('key','<id@example.test>','2020')")
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT INTO ticket_email_processed VALUES('other','<id@example.test>','2020')")
        self.assertEqual(db.execute('SELECT COUNT(*) FROM tickets').fetchone()[0], 2)

    def test_concurrent_ticket_numbers_are_unique(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'fixture.sqlite')
            db = sqlite3.connect(path)
            db.executescript('CREATE TABLE tickets(id TEXT PRIMARY KEY, created_at TEXT); CREATE TABLE ticket_messages(id INTEGER PRIMARY KEY);')
            sql = (SQL_ROOT / 'support_email_gateway.sql').read_text()
            db.executescript(sql)
            db.close()
            def create(number):
                with closing(sqlite3.connect(path, timeout=10)) as conn:
                    with conn:
                        conn.execute('INSERT INTO tickets VALUES(?,?)', (str(number), '2020'))
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(create, range(40)))
            with closing(sqlite3.connect(path)) as conn:
                numbers = [row[0] for row in conn.execute('SELECT number FROM ticket_public_numbers ORDER BY number')]
                self.assertEqual(numbers, list(range(1, 41)))


    @staticmethod
    def current_support_fixture(db):
        """Use the current Support Center DDL without importing the app."""
        source = (Path(__file__).resolve().parents[1] / 'support.py').read_text(encoding='utf-8')
        initialise = next(node for node in ast.parse(source).body
                          if isinstance(node, ast.FunctionDef) and node.name == 'initialise')
        scripts = [node.args[0] for node in ast.walk(initialise)
                   if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                   and node.func.attr == 'executescript']
        ddl, = scripts
        db.executescript("""
            PRAGMA foreign_keys = ON;
            CREATE TABLE clients(id TEXT PRIMARY KEY);
            CREATE TABLE users(id TEXT PRIMARY KEY);
            CREATE TABLE user_client_memberships(
                user_id TEXT, client_id TEXT, PRIMARY KEY(user_id, client_id)
            );
            INSERT INTO clients VALUES('synthetic-client');
        """)
        db.executescript(ast.literal_eval(ddl))
        db.executescript("""
            INSERT INTO tickets(id, owner_client_id, subject, priority, status, created_at, updated_at)
            VALUES('ticket-1', 'synthetic-client', 'Fixture', 'normal', 'open', '2026-01-01', '2026-01-01');
            INSERT INTO ticket_messages(ticket_id, author_kind, body, created_at)
            VALUES('ticket-1', 'client', 'Synthetic message', '2026-01-01');
        """)

    @staticmethod
    def migration(version):
        suffix = f'_v{version}' if version > 1 else ''
        return (SQL_ROOT / f'support_email_gateway{suffix}.sql').read_text(encoding='utf-8')

    def test_current_support_ddl_survives_all_migrations_and_direct_replay(self):
        with closing(sqlite3.connect(':memory:')) as db:
            self.current_support_fixture(db)
            tickets = db.execute('SELECT * FROM tickets').fetchall()
            messages = db.execute('SELECT * FROM ticket_messages').fetchall()
            core_schema = db.execute(
                "SELECT name, sql FROM sqlite_master WHERE name IN ('tickets', 'ticket_messages') ORDER BY name"
            ).fetchall()
            previous_schema = None
            for _ in range(2):
                for version in range(1, 10):
                    db.executescript(self.migration(version))
                schema = db.execute('SELECT type, name, sql FROM sqlite_master ORDER BY name').fetchall()
                if previous_schema is not None:
                    self.assertEqual(schema, previous_schema)
                previous_schema = schema
                self.assertEqual(db.execute('SELECT * FROM tickets').fetchall(), tickets)
                self.assertEqual(db.execute('SELECT * FROM ticket_messages').fetchall(), messages)
                self.assertEqual(db.execute(
                    "SELECT name, sql FROM sqlite_master WHERE name IN ('tickets', 'ticket_messages') ORDER BY name"
                ).fetchall(), core_schema)
                self.assertEqual(db.execute('SELECT version FROM support_schema_versions ORDER BY version').fetchall(),
                                 [(version,) for version in range(1, 10)])
                self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])
                self.assertEqual(db.execute('PRAGMA integrity_check').fetchone(), ('ok',))
                self.assertEqual(db.execute('SELECT ticket_id FROM ticket_public_numbers').fetchall(), [('ticket-1',)])

    def test_partial_migration_failure_rolls_back_then_resumes(self):
        with closing(sqlite3.connect(':memory:')) as db:
            self.current_support_fixture(db)
            for version in range(1, 7):
                db.executescript(self.migration(version))
            before = list(db.iterdump())
            script = self.migration(7)
            head, commit, tail = script.rpartition('COMMIT;')
            self.assertTrue(commit)
            with self.assertRaises(sqlite3.OperationalError):
                db.executescript(head + 'INSERT INTO missing_failure_fixture VALUES (1);' + commit + tail)
            self.assertTrue(db.in_transaction)
            db.rollback()
            self.assertEqual(list(db.iterdump()), before)
            for version in range(7, 10):
                db.executescript(self.migration(version))
            self.assertEqual(db.execute('SELECT version FROM support_schema_versions ORDER BY version').fetchall(),
                             [(version,) for version in range(1, 10)])
            self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])


if __name__ == '__main__':
    unittest.main()
