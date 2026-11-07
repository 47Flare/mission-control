"""Migration checks against synthetic SQLite data; no network or real accounts."""
import ast
import sqlite3
import threading
import unittest
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
import ticker_gateway_lab_migrations as lab_migrations
from ticker_gateway_lab_migrations import (
    apply_synthetic_migrations,
    create_synthetic_database,
    TEST_ROOT,
)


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
        with tempfile.TemporaryDirectory(dir=TEST_ROOT) as directory:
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
        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            tickets = db.execute('SELECT * FROM tickets').fetchall()
            messages = db.execute('SELECT * FROM ticket_messages').fetchall()
            core_schema = db.execute(
                "SELECT name, sql FROM sqlite_master WHERE name IN ('tickets', 'ticket_messages') ORDER BY name"
            ).fetchall()
            previous_schema = None
            for _ in range(2):
                apply_synthetic_migrations(lab)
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
                                 [(version,) for version in range(1, 11)])
                self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])
                self.assertEqual(db.execute('PRAGMA integrity_check').fetchone(), ('ok',))
                self.assertEqual(db.execute('SELECT ticket_id FROM ticket_public_numbers').fetchall(), [('ticket-1',)])

    def test_partial_migration_failure_rolls_back_then_resumes(self):
        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            apply_synthetic_migrations(lab, through=9)
            before = list(db.iterdump())
            with self.assertRaises(sqlite3.OperationalError):
                apply_synthetic_migrations(lab, fail_before_commit=True)
            self.assertEqual(list(db.iterdump()), before)
            apply_synthetic_migrations(lab)
            self.assertEqual(db.execute('SELECT version FROM support_schema_versions ORDER BY version').fetchall(),
                             [(version,) for version in range(1, 11)])
            self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])

    def test_runner_requires_controlled_database_and_rolls_back_partial_version(self):
        with closing(sqlite3.connect(':memory:')) as external_connection:
            with self.assertRaisesRegex(TypeError, 'SyntheticDatabase'):
                apply_synthetic_migrations(external_connection)
        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            before_tickets = db.execute('SELECT * FROM tickets').fetchall()
            before_messages = db.execute('SELECT * FROM ticket_messages').fetchall()
            with self.assertRaises(sqlite3.OperationalError):
                apply_synthetic_migrations(lab, through=10, fail_before_commit=True)
            # The failure hook is specific to v10; v1-v9 are already committed.
            self.assertEqual(db.execute('SELECT version FROM support_schema_versions ORDER BY version').fetchall(),
                             [(version,) for version in range(1, 10)])
            apply_synthetic_migrations(lab)
            apply_synthetic_migrations(lab)
            self.assertEqual(db.execute('SELECT * FROM tickets').fetchall(), before_tickets)
            self.assertEqual(db.execute('SELECT * FROM ticket_messages').fetchall(), before_messages)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM support_schema_versions').fetchone()[0], 10)
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone(), ('ok',))

    def test_cross_account_triage_and_outbox_links_are_rejected(self):
        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            apply_synthetic_migrations(lab)
            db.execute("INSERT INTO clients VALUES('other-client')")
            db.execute("""INSERT INTO tickets(id, owner_client_id, subject, priority, status, created_at, updated_at)
                          VALUES('ticket-2','other-client','Other','normal','open','2026-01-02','2026-01-02')""")
            db.execute("""INSERT INTO ticket_messages(ticket_id, author_kind, body, created_at)
                          VALUES('ticket-2','client','Other body','2026-01-02')""")
            db.execute("INSERT INTO ticket_email_triage(source_key,reason,created_at) VALUES('src','untrusted','2026-01-03')")
            triage_id = db.execute('SELECT id FROM ticket_email_triage WHERE source_key=\'src\'').fetchone()[0]
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'triage ticket owner mismatch'):
                db.execute("""INSERT INTO ticket_triage_decisions(triage_id,action,ticket_id,owner_client_id,actor,created_at)
                              VALUES(?, 'associate','ticket-2','synthetic-client','superadmin','2026-01-03')""", (triage_id,))
            db.execute("INSERT INTO ticket_email_triage(source_key,reason,created_at) VALUES('src-good','verified','2026-01-03')")
            good_triage = db.execute("SELECT id FROM ticket_email_triage WHERE source_key='src-good'").fetchone()[0]
            db.execute("""INSERT INTO ticket_triage_decisions(triage_id,action,ticket_id,owner_client_id,actor,created_at)
                          VALUES(?,'associate','ticket-2','other-client','superadmin','2026-01-03')""", (good_triage,))
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'triage ticket owner mismatch'):
                db.execute("UPDATE ticket_triage_decisions SET owner_client_id='synthetic-client' WHERE triage_id=?",
                           (good_triage,))
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'ticket owner conflicts with gateway-associated ticket'):
                db.execute("UPDATE tickets SET owner_client_id='synthetic-client' WHERE id='ticket-2'")
            message_id = db.execute("SELECT id FROM ticket_messages WHERE ticket_id='ticket-1'").fetchone()[0]
            public_number = db.execute("SELECT number FROM ticket_public_numbers WHERE ticket_id='ticket-1'").fetchone()[0]
            db.execute("""INSERT INTO ticket_email_outbox(ticket_message_id,ticket_id,request_key,public_number,created_at,updated_at)
                          VALUES(?,'ticket-1','valid-link',?,'now','now')""", (message_id, public_number))
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'ticket message move conflicts with email association'):
                db.execute("UPDATE ticket_messages SET ticket_id='ticket-2' WHERE id=?", (message_id,))
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'public number update conflicts with outbox'):
                db.execute("UPDATE ticket_public_numbers SET number=number+100 WHERE ticket_id='ticket-1'")
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'public number delete conflicts with outbox'):
                db.execute("DELETE FROM ticket_public_numbers WHERE ticket_id='ticket-1'")
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'outbox ticket/message/public number mismatch'):
                db.execute("UPDATE ticket_email_outbox SET public_number=public_number+100 WHERE request_key='valid-link'")
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'outbox ticket/message/public number mismatch'):
                db.execute("UPDATE ticket_email_outbox SET ticket_id='ticket-2' WHERE request_key='valid-link'")
            other_message = db.execute("SELECT id FROM ticket_messages WHERE ticket_id='ticket-2'").fetchone()[0]
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'outbox ticket/message/public number mismatch'):
                db.execute("""INSERT INTO ticket_email_outbox(ticket_message_id,ticket_id,request_key,public_number,created_at,updated_at)
                              VALUES(?,'ticket-1','bad-link',?,'now','now')""", (other_message, public_number))
            db.execute("INSERT INTO ticket_messages(ticket_id,author_kind,body,created_at) VALUES('ticket-1','client','Second','2026-01-03')")
            second_message = db.execute('SELECT MAX(id) FROM ticket_messages').fetchone()[0]
            wrong_number = db.execute("SELECT number FROM ticket_public_numbers WHERE ticket_id='ticket-2'").fetchone()[0]
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'outbox ticket/message/public number mismatch'):
                db.execute("""INSERT INTO ticket_email_outbox(ticket_message_id,ticket_id,request_key,public_number,created_at,updated_at)
                              VALUES(?,'ticket-1','bad-number',?,'now','now')""", (second_message, wrong_number))
            db.execute("""INSERT INTO ticket_email_messages(ticket_message_id,message_id,direction,delivery_status,created_at)
                          VALUES(?,'<inbound@test>','inbound','received','now')""", (second_message,))
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'ticket message move conflicts with email association'):
                db.execute("UPDATE ticket_messages SET ticket_id='ticket-2' WHERE id=?", (second_message,))

    def test_owner_transfer_blocked_for_gateway_links_but_not_unlinked_tickets(self):
        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            apply_synthetic_migrations(lab)
            db.execute("INSERT INTO clients VALUES('other-client')")

            def add_ticket(ticket_id):
                db.execute("""INSERT INTO tickets(id,owner_client_id,subject,priority,status,created_at,updated_at)
                              VALUES(?, 'synthetic-client', 'Fixture', 'normal', 'open', '2026-02-01','2026-02-01')""",
                           (ticket_id,))
                db.execute("""INSERT INTO ticket_messages(ticket_id,author_kind,body,created_at)
                              VALUES(?, 'client', 'Synthetic message', '2026-02-01')""", (ticket_id,))
                return db.execute('SELECT last_insert_rowid()').fetchone()[0]

            def add_outbox(ticket_id, message_id, key):
                number = db.execute('SELECT number FROM ticket_public_numbers WHERE ticket_id=?', (ticket_id,)).fetchone()[0]
                db.execute("""INSERT INTO ticket_email_outbox
                    (ticket_message_id,ticket_id,request_key,public_number,created_at,updated_at)
                    VALUES(?,?,?,?, 'now','now')""", (message_id, ticket_id, key, number))

            def add_decision(ticket_id, key):
                db.execute("INSERT INTO ticket_email_triage(source_key,reason,created_at) VALUES(?,?, 'now')", (key, 'lab'))
                triage = db.execute('SELECT last_insert_rowid()').fetchone()[0]
                db.execute("""INSERT INTO ticket_triage_decisions
                    (triage_id,action,ticket_id,owner_client_id,actor,created_at)
                    VALUES(?,'associate',?,'synthetic-client','superadmin','now')""", (triage, ticket_id))

            cases = {}
            message_outbox = add_ticket('outbox-only')
            add_outbox('outbox-only', message_outbox, 'outbox-only-request')
            cases['outbox_without_triage'] = 'outbox-only'

            add_ticket('triage-only')
            add_decision('triage-only', 'triage-only-source')
            cases['triage_without_outbox'] = 'triage-only'

            message_both = add_ticket('both-links')
            add_outbox('both-links', message_both, 'both-links-request')
            add_decision('both-links', 'both-links-source')
            cases['triage_and_outbox'] = 'both-links'

            message_metadata = add_ticket('email-metadata-only')
            db.execute("""INSERT INTO ticket_email_messages
                (ticket_message_id,message_id,direction,delivery_status,created_at)
                VALUES(?,'<metadata@test>','inbound','received','now')""", (message_metadata,))
            cases['email_metadata'] = 'email-metadata-only'

            add_ticket('audit-only')
            db.execute("""INSERT INTO ticket_email_gateway_audit(source_key,action,ticket_id,detail,created_at)
                          VALUES('audit-source','triage_review','audit-only','synthetic','now')""")
            cases['gateway_audit'] = 'audit-only'

            add_ticket('unlinked')
            cases['no_gateway_links'] = 'unlinked'

            for label, ticket_id in cases.items():
                with self.subTest(label=label):
                    if label == 'no_gateway_links':
                        db.execute("UPDATE tickets SET owner_client_id='other-client' WHERE id=?", (ticket_id,))
                        self.assertEqual(db.execute('SELECT owner_client_id FROM tickets WHERE id=?', (ticket_id,)).fetchone()[0],
                                         'other-client')
                        continue
                    db.execute('BEGIN IMMEDIATE')
                    with self.assertRaisesRegex(sqlite3.IntegrityError, 'ticket owner conflicts with gateway-associated ticket'):
                        db.execute("UPDATE tickets SET owner_client_id='other-client' WHERE id=?", (ticket_id,))
                    self.assertEqual(db.execute('SELECT owner_client_id FROM tickets WHERE id=?', (ticket_id,)).fetchone()[0],
                                     'synthetic-client')
                    self.assertTrue(db.in_transaction)
                    db.rollback()

            # Updating normal ticket fields and adding a web-style reply remain valid.
            db.execute("UPDATE tickets SET subject='Updated via web', updated_at='later' WHERE id='outbox-only'")
            db.execute("""INSERT INTO ticket_messages(ticket_id,author_kind,body,created_at)
                          VALUES('outbox-only','superadmin','Synthetic web reply','later')""")
            reply_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
            reply_number = db.execute("SELECT number FROM ticket_public_numbers WHERE ticket_id='outbox-only'").fetchone()[0]
            db.execute("""INSERT INTO ticket_email_outbox
                (ticket_message_id,ticket_id,request_key,public_number,created_at,updated_at)
                VALUES(?,'outbox-only','web-reply',?,'later','later')""", (reply_id, reply_number))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM ticket_messages WHERE ticket_id='outbox-only'").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT public_number FROM ticket_email_outbox WHERE request_key='web-reply'").fetchone()[0],
                             reply_number)

    def test_ingest_dedup_uses_mailbox_uid_generation_not_message_id(self):
        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            apply_synthetic_migrations(lab)
            db.execute("""INSERT INTO ticket_email_ingest_sources(mailbox,uidvalidity,uid,source_key,message_id,first_seen_at)
                          VALUES('support','100','1','support:100:1','<spoofable@test>','now')""")
            db.execute("""INSERT INTO ticket_email_ingest_sources(mailbox,uidvalidity,uid,source_key,message_id,first_seen_at)
                          VALUES('support','100','2','support:100:2','<spoofable@test>','now')""")
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("""INSERT INTO ticket_email_ingest_sources(mailbox,uidvalidity,uid,source_key,message_id,first_seen_at)
                              VALUES('support','100','1','different-key','<another@test>','now')""")
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'ingest source identity is immutable'):
                db.execute("UPDATE ticket_email_ingest_sources SET uid=3 WHERE source_key='support:100:2'")
            db.execute("INSERT INTO ticket_email_triage(source_key,reason,created_at) VALUES('support:100:1','untrusted','now')")
            triage_id = db.execute("SELECT id FROM ticket_email_triage WHERE source_key='support:100:1'").fetchone()[0]
            db.execute("UPDATE ticket_email_ingest_sources SET triage_id=? WHERE source_key='support:100:1'", (triage_id,))
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'triage source update conflicts with ingest source'):
                db.execute("UPDATE ticket_email_triage SET source_key='renamed' WHERE id=?", (triage_id,))
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'ingest source identity is immutable'):
                db.execute("UPDATE ticket_email_ingest_sources SET source_key='renamed' WHERE triage_id=?", (triage_id,))
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_ingest_sources').fetchone()[0], 2)

    def test_concurrent_ingest_reservation_is_unique(self):
        with create_synthetic_database(storage='temporary') as lab:
            with lab.connect() as db:
                self.current_support_fixture(db)
            apply_synthetic_migrations(lab)
            def reserve(_):
                with lab.connect() as db:
                    cur = db.execute("""INSERT OR IGNORE INTO ticket_email_ingest_sources
                        (mailbox,uidvalidity,uid,source_key,message_id,first_seen_at)
                        VALUES('support','generation-1',42,'support:generation-1:42','<same@test>','now')""")
                    db.commit()
                    return cur.rowcount
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(reserve, range(24)))
            with lab.connect() as db:
                self.assertEqual(sum(results), 1)
                self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_ingest_sources').fetchone()[0], 1)

    def test_v10_preserves_legacy_rows_and_allows_reused_message_id(self):
        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            apply_synthetic_migrations(lab, through=9)
            db.execute("""INSERT INTO ticket_email_messages(ticket_message_id,message_id,direction,delivery_status,created_at)
                          VALUES(1,'<same@test>','inbound','received','2026-01-02')""")
            db.execute("INSERT INTO ticket_email_processed VALUES('legacy-source','<same@test>','2026-01-02')")
            db.execute("INSERT INTO ticket_messages(ticket_id,author_kind,body,created_at) VALUES('ticket-1','client','Second','2026-01-03')")
            apply_synthetic_migrations(lab, through=10)
            db.execute("""INSERT INTO ticket_email_messages(ticket_message_id,message_id,direction,delivery_status,created_at)
                          VALUES(2,'<same@test>','inbound','received','2026-01-03')""")
            db.execute("INSERT INTO ticket_email_processed VALUES('new-source','<same@test>','2026-01-03')")
            self.assertEqual(db.execute("SELECT id,ticket_message_id,message_id FROM ticket_email_messages ORDER BY id").fetchall(),
                             [(1, 1, '<same@test>'), (2, 2, '<same@test>')])
            self.assertEqual(db.execute("SELECT source_key,message_id FROM ticket_email_processed ORDER BY source_key").fetchall(),
                             [('legacy-source', '<same@test>'), ('new-source', '<same@test>')])

    def test_v10_rejects_inconsistent_existing_outbox_atomically(self):
        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            apply_synthetic_migrations(lab, through=9)
            db.execute("INSERT INTO clients VALUES('other-client')")
            db.execute("""INSERT INTO tickets(id,owner_client_id,subject,priority,status,created_at,updated_at)
                          VALUES('ticket-2','other-client','Other','normal','open','2026-01-02','2026-01-02')""")
            db.execute("INSERT INTO ticket_messages(ticket_id,author_kind,body,created_at) VALUES('ticket-2','superadmin','Body','2026-01-02')")
            msg = db.execute("SELECT id FROM ticket_messages WHERE ticket_id='ticket-2'").fetchone()[0]
            number = db.execute("SELECT number FROM ticket_public_numbers WHERE ticket_id='ticket-1'").fetchone()[0]
            db.execute("""INSERT INTO ticket_email_outbox(ticket_message_id,ticket_id,request_key,public_number,created_at,updated_at)
                          VALUES(?,'ticket-1','bad-existing',?,'now','now')""", (msg, number))
            before = list(db.iterdump())
            with self.assertRaises(sqlite3.IntegrityError):
                apply_synthetic_migrations(lab, through=10)
            self.assertFalse(db.in_transaction)
            self.assertEqual(list(db.iterdump()), before)

    def test_factory_only_creates_memory_or_tests_local_temporary_database(self):
        with self.assertRaisesRegex(ValueError, 'storage must be'):
            create_synthetic_database(storage='C:/not-a-lab/database.sqlite')
        with create_synthetic_database(storage='temporary') as lab:
            self.assertEqual(lab.path.parent.parent, TEST_ROOT)
            with self.assertRaisesRegex(AttributeError, 'immutable'):
                lab._target = 'C:/must-not-open.sqlite'
            with lab.connect() as db:
                self.assertEqual(db.execute('PRAGMA foreign_keys').fetchone(), (1,))
        self.assertFalse(lab.path.exists())

    def test_lab_runner_is_not_connected_to_operational_support_runtime(self):
        root = Path(__file__).resolve().parents[1]
        self.assertFalse((root / 'support_gateway.py').exists())
        support_source = (root / 'support.py').read_text(encoding='utf-8')
        imported = set()
        for node in ast.walk(ast.parse(support_source)):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertNotIn('imaplib', imported)
        self.assertNotIn('smtplib', imported)
        self.assertNotIn('ticker_gateway_lab_migrations', support_source)
        self.assertNotIn('support_email_gateway_v10', support_source)

    def test_ledger_detects_missing_unknown_and_schema_less_v10(self):
        with create_synthetic_database() as lab:
            with lab.connect() as db:
                self.current_support_fixture(db)
            apply_synthetic_migrations(lab)
            with lab.connect() as db:
                db.execute('DELETE FROM _ticker_lab_migration_ledger WHERE version=5')
            with self.assertRaisesRegex(RuntimeError, 'gap or unknown'):
                apply_synthetic_migrations(lab)

        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            apply_synthetic_migrations(lab, through=9)
            db.execute("INSERT INTO support_schema_versions(version,applied_at) VALUES(10,'synthetic')")
            db.execute("""INSERT INTO _ticker_lab_migration_ledger
                (version,migration_sha256,schema_sha256,applied_at) VALUES(10,?,?, 'synthetic')""",
                       (lab_migrations._sha256(lab_migrations._read_migration_bytes(10)), '0' * 64))
            with self.assertRaisesRegex(RuntimeError, 'schema objects missing'):
                apply_synthetic_migrations(lab)

        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            apply_synthetic_migrations(lab)
            db.execute("INSERT INTO _ticker_lab_migration_ledger VALUES(11,'x','x','synthetic')")
            with self.assertRaisesRegex(RuntimeError, 'unknown version 11'):
                apply_synthetic_migrations(lab)

    def test_ledger_detects_changed_migration_and_changed_schema_objects(self):
        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            apply_synthetic_migrations(lab)
            original = lab_migrations._read_migration_bytes
            with patch.object(lab_migrations, '_read_migration_bytes',
                              side_effect=lambda version: original(version) + (b'\n-- altered' if version == 10 else b'')):
                with self.assertRaisesRegex(RuntimeError, 'file hash changed'):
                    apply_synthetic_migrations(lab)
            db.execute('DROP TRIGGER ticket_message_move_respects_email_association')
            with self.assertRaisesRegex(RuntimeError, 'schema objects missing'):
                apply_synthetic_migrations(lab)

    def test_runner_stops_on_preexisting_foreign_key_violation(self):
        with create_synthetic_database() as lab, lab.connect() as db:
            self.current_support_fixture(db)
            apply_synthetic_migrations(lab)
            db.execute('PRAGMA foreign_keys=OFF')
            db.execute("""INSERT INTO support_email_contact_tokens
                (id,contact_id,token_hash,expires_at,created_at,created_by)
                VALUES('invalid','missing-contact','hash','later','now','fixture')""")
            db.execute('PRAGMA foreign_keys=ON')
            with self.assertRaisesRegex(RuntimeError, 'foreign key violations'):
                apply_synthetic_migrations(lab)

    def test_two_concurrent_runner_calls_apply_each_version_once(self):
        with create_synthetic_database(storage='temporary') as lab:
            with lab.connect() as db:
                self.current_support_fixture(db)
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _index: apply_synthetic_migrations(lab), range(2)))
            self.assertEqual(results, [None, None])
            with lab.connect() as db:
                versions = db.execute('SELECT version FROM _ticker_lab_migration_ledger ORDER BY version').fetchall()
                self.assertEqual(versions, [(version,) for version in range(1, 11)])
                self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])

    def test_ledger_validation_uses_one_snapshot_during_concurrent_commit(self):
        with create_synthetic_database(storage='temporary') as lab:
            with lab.connect() as db:
                self.assertEqual(db.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower(), 'wal')
                self.current_support_fixture(db)
            apply_synthetic_migrations(lab, through=6)

            snapshot_started = threading.Event()
            migrations_committed = threading.Event()
            observed = {}
            original_check = lab_migrations._foreign_key_check

            def pause_after_snapshot_read(connection):
                original_check(connection)
                if not threading.current_thread().name.startswith('ledger-snapshot-reader'):
                    return
                observed['transaction_open'] = connection.in_transaction
                snapshot_started.set()
                if not migrations_committed.wait(10):
                    raise TimeoutError('concurrent synthetic migration did not finish')
                observed['ledger'] = [row[0] for row in connection.execute(
                    'SELECT version FROM _ticker_lab_migration_ledger ORDER BY version')]
                observed['support'] = [row[0] for row in connection.execute(
                    'SELECT version FROM support_schema_versions ORDER BY version')]

            def validate_in_thread():
                with lab.connect() as db:
                    lab_migrations._validate_ledger(db)
                    return db.in_transaction

            with patch.object(lab_migrations, '_foreign_key_check', side_effect=pause_after_snapshot_read):
                with ThreadPoolExecutor(max_workers=1, thread_name_prefix='ledger-snapshot-reader') as pool:
                    validation = pool.submit(validate_in_thread)
                    self.assertTrue(snapshot_started.wait(10), 'validation did not establish its read snapshot')
                    apply_synthetic_migrations(lab, through=9)
                    migrations_committed.set()
                    self.assertFalse(validation.result(timeout=10), 'validation left its owned transaction open')

            self.assertTrue(observed['transaction_open'])
            self.assertEqual(observed['ledger'], list(range(1, 7)))
            self.assertEqual(observed['support'], list(range(1, 7)))
            with lab.connect() as db:
                self.assertEqual([row[0] for row in db.execute(
                    'SELECT version FROM _ticker_lab_migration_ledger ORDER BY version')], list(range(1, 10)))
                self.assertEqual([row[0] for row in db.execute(
                    'SELECT version FROM support_schema_versions ORDER BY version')], list(range(1, 10)))
                self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])

    def test_ledger_validation_ends_owned_transaction_on_success_and_real_divergence(self):
        with create_synthetic_database() as lab:
            with lab.connect() as db:
                self.current_support_fixture(db)
            apply_synthetic_migrations(lab)
            with lab.connect() as db:
                lab_migrations._validate_ledger(db)
                self.assertFalse(db.in_transaction)
                db.execute('DELETE FROM support_schema_versions WHERE version=9')
                with self.assertRaisesRegex(RuntimeError, 'Support Center version ledger diverges'):
                    lab_migrations._validate_ledger(db)
                self.assertFalse(db.in_transaction)


if __name__ == '__main__':
    unittest.main()
