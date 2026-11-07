"""Migration harness that creates and owns synthetic SQLite databases only."""
from contextlib import contextmanager
import hashlib
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from uuid import uuid4


FIXTURE_ROOT = Path(__file__).resolve().parent / 'fixtures' / 'ticker_gateway'
TEST_ROOT = (Path(tempfile.gettempdir()).resolve() if os.environ.get('FLAREBO_LAB') == '1'
             else Path(__file__).resolve().parent.resolve())
SYNTHETIC_MARKER = 'ticker-gateway-synthetic-v1'
_AUTHORITY = object()

MIGRATIONS = {
    1: 'support_email_gateway.sql',
    **{version: f'support_email_gateway_v{version}.sql' for version in range(2, 11)},
}

EXPECTED_OBJECTS = {
    # v10 intentionally rebuilds both historical Message-ID tables; v1's
    # immutable schema signature therefore covers only objects it still owns.
    1: ('ticket_public_numbers', 'ticket_public_number_insert', 'ticket_internal_notes',
        'ticket_email_messages', 'ticket_email_triage', 'ticket_email_processed'),
    2: ('support_schema_versions', 'ticket_triage_decisions', 'ticket_triage_headers'),
    3: ('ticket_email_outbox', 'ticket_email_outbox_events'),
    4: ('ticket_email_outbox_recipients', 'ticket_email_gateway_audit', 'ticket_email_gateway_state'),
    5: ('ticket_email_delivery_attempts', 'ticket_email_one_open_attempt'),
    6: ('ticket_email_reconciliation',),
    7: ('ticket_email_imap_state', 'ticket_email_imap_items'),
    8: ('support_email_contacts', 'idx_support_email_contacts_email',
        'support_email_contact_tokens', 'support_email_contact_audit'),
    9: ('support_email_verification_outbox', 'idx_support_email_verification_outbox_state',
        'support_email_verification_events', 'support_email_confirmation_rate'),
    10: ('ticket_email_messages', 'ticket_email_messages_message_id',
         'ticket_email_processed', 'ticket_email_processed_message_id',
         'ticket_email_ingest_sources', 'ticket_email_ingest_message_id',
         'ticket_email_ingest_triage_source_insert', 'ticket_email_ingest_triage_source_update',
         'ticket_email_ingest_identity_immutable',
         'ticket_triage_decision_owner_insert', 'ticket_triage_decision_owner_update',
         'ticket_owner_change_respects_triage_decisions', 'ticket_email_outbox_coherence_insert',
         'ticket_email_outbox_coherence_update', 'ticket_message_move_respects_email_association',
         'ticket_public_number_update_respects_outbox', 'ticket_public_number_delete_respects_outbox',
         'ticket_triage_source_update_respects_ingest'),
}
SCHEMA_SIGNATURE_OBJECTS = {
    **EXPECTED_OBJECTS,
    1: ('ticket_public_numbers', 'ticket_public_number_insert', 'ticket_internal_notes',
        'ticket_email_triage'),
}
EXPECTED_TRIGGERS = {
    'ticket_public_number_insert',
    'ticket_email_ingest_triage_source_insert', 'ticket_email_ingest_triage_source_update',
    'ticket_email_ingest_identity_immutable',
    'ticket_triage_decision_owner_insert', 'ticket_triage_decision_owner_update',
    'ticket_owner_change_respects_triage_decisions',
    'ticket_email_outbox_coherence_insert', 'ticket_email_outbox_coherence_update',
    'ticket_message_move_respects_email_association',
    'ticket_public_number_update_respects_outbox', 'ticket_public_number_delete_respects_outbox',
    'ticket_triage_source_update_respects_ingest',
}
EXPECTED_INDEXES = {
    'ticket_email_one_open_attempt', 'idx_support_email_contacts_email',
    'idx_support_email_verification_outbox_state', 'ticket_email_messages_message_id',
    'ticket_email_processed_message_id', 'ticket_email_ingest_message_id',
}


class SyntheticDatabase:
    """Unforgeable-by-interface owner for a memory or tests-local temporary DB."""

    _IMMUTABLE = frozenset({'_storage', '_target', '_uri', '_keeper', '_temporary', '_capability'})

    def __setattr__(self, name, value):
        if name in self._IMMUTABLE and hasattr(self, name):
            raise AttributeError('synthetic database location and capability are immutable')
        object.__setattr__(self, name, value)

    def __init__(self, authority, storage, target, uri, keeper=None, temporary=None):
        if authority is not _AUTHORITY:
            raise TypeError('use create_synthetic_database()')
        self._storage = storage
        self._target = target
        self._uri = uri
        self._keeper = keeper
        self._temporary = temporary
        self._closed = False
        self._capability = authority

    @property
    def storage(self):
        return self._storage

    @property
    def path(self):
        """Temporary file path for assertions; None for in-memory databases."""
        return None if self._storage == 'memory' else Path(self._target)

    @contextmanager
    def connect(self):
        self._assert_owned()
        connection = sqlite3.connect(self._target, uri=self._uri, timeout=20, isolation_level=None)
        try:
            connection.execute('PRAGMA foreign_keys=ON')
            if connection.execute('PRAGMA foreign_keys').fetchone() != (1,):
                raise RuntimeError('SQLite foreign key enforcement is unavailable')
            yield connection
        finally:
            connection.close()

    def _assert_owned(self):
        if self._closed or self._capability is not _AUTHORITY:
            raise RuntimeError('synthetic database is closed or not owned by this harness')
        if self._storage == 'memory':
            if (self._uri is not True or self._keeper is None
                    or not re.fullmatch(r'file:ticker_lab_[0-9a-f]{32}\?mode=memory&cache=shared', self._target)):
                raise RuntimeError('invalid harness-owned memory database')
            return
        if self._storage != 'temporary' or self._uri is not False or self._temporary is None:
            raise RuntimeError('database is not in an authorized laboratory mode')
        directory = Path(self._temporary.name).resolve()
        target = Path(self._target)
        if (directory.parent != TEST_ROOT or target.name != 'synthetic.sqlite3'
                or target.parent != directory or target.is_symlink()):
            raise RuntimeError('temporary database is outside the authorized laboratory directory')

    def close(self):
        if self._closed:
            return
        if self._keeper is not None:
            self._keeper.close()
        if self._temporary is not None:
            self._temporary.cleanup()
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


def create_synthetic_database(storage='memory'):
    """Create a DB controlled by this harness; caller cannot supply any path."""
    if storage == 'memory':
        target = f'file:ticker_lab_{uuid4().hex}?mode=memory&cache=shared'
        keeper = sqlite3.connect(target, uri=True, timeout=20, isolation_level=None)
        temporary = None
        uri = True
    elif storage == 'temporary':
        temporary = tempfile.TemporaryDirectory(prefix='.ticker-gateway-lab-', dir=TEST_ROOT)
        directory = Path(temporary.name).resolve()
        if directory.parent != TEST_ROOT or not directory.is_dir():
            temporary.cleanup()
            raise RuntimeError('temporary database escaped authorized test directory')
        target = str((directory / 'synthetic.sqlite3').resolve())
        if Path(target).parent != directory:
            temporary.cleanup()
            raise RuntimeError('invalid temporary database path')
        keeper = None
        uri = False
    else:
        raise ValueError("storage must be 'memory' or 'temporary'")

    database = SyntheticDatabase(_AUTHORITY, storage, target, uri, keeper, temporary)
    try:
        with database.connect() as connection:
            connection.execute('''CREATE TABLE _ticker_synthetic_fixture(
                marker TEXT NOT NULL CHECK(marker='ticker-gateway-synthetic-v1'))''')
            connection.execute('INSERT INTO _ticker_synthetic_fixture(marker) VALUES(?)', (SYNTHETIC_MARKER,))
            connection.execute('''CREATE TABLE _ticker_lab_migration_ledger(
                version INTEGER PRIMARY KEY,
                migration_sha256 TEXT NOT NULL,
                schema_sha256 TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )''')
    except Exception:
        database.close()
        raise
    return database


def _read_migration_bytes(version):
    try:
        filename = MIGRATIONS[version]
    except KeyError as exc:
        raise ValueError(f'unknown laboratory migration version: {version}') from exc
    return (FIXTURE_ROOT / filename).read_bytes()


def _sha256(value):
    return hashlib.sha256(value).hexdigest()


def _statements(script):
    """Split SQLite SQL with its parser, including multi-line trigger bodies."""
    buffer = ''
    for line in script.splitlines(keepends=True):
        buffer += line
        if sqlite3.complete_statement(buffer):
            statement = buffer.strip()
            buffer = ''
            if statement:
                yield statement
    if buffer.strip():
        raise ValueError('incomplete SQL migration script')


def _expected_schema_hash(connection, version):
    expected_names = EXPECTED_OBJECTS[version]
    placeholders = ','.join('?' for _ in expected_names)
    rows = connection.execute(
        f"SELECT type,name,sql FROM sqlite_master WHERE name IN ({placeholders}) ORDER BY name",
        expected_names,
    ).fetchall()
    found = {row[1] for row in rows}
    missing = sorted(set(expected_names) - found)
    if missing:
        raise RuntimeError(f'migration v{version} schema objects missing: {", ".join(missing)}')
    wrong_types = [name for kind, name, _sql in rows
                   if kind != ('trigger' if name in EXPECTED_TRIGGERS
                               else 'index' if name in EXPECTED_INDEXES else 'table')]
    if wrong_types:
        raise RuntimeError(f'migration v{version} schema object types changed: {", ".join(sorted(wrong_types))}')
    signature_names = set(SCHEMA_SIGNATURE_OBJECTS[version])
    rows = [row for row in rows if row[1] in signature_names]
    return _sha256('\n'.join(f'{kind}\0{name}\0{sql}' for kind, name, sql in rows).encode('utf-8'))


def _foreign_key_check(connection):
    violations = connection.execute('PRAGMA foreign_key_check').fetchall()
    if violations:
        raise RuntimeError(f'foreign key violations in synthetic database: {violations[:5]}')


def _validate_ledger(connection):
    owns_transaction = not connection.in_transaction
    if owns_transaction:
        # Deferred BEGIN fixes a read snapshot on the first query without taking a writer lock.
        connection.execute('BEGIN')
    try:
        _foreign_key_check(connection)
        rows = connection.execute(
            'SELECT version,migration_sha256,schema_sha256 FROM _ticker_lab_migration_ledger ORDER BY version'
        ).fetchall()
        versions = [row[0] for row in rows]
        expected = list(range(1, (versions[-1] if versions else 0) + 1))
        if versions != expected:
            raise RuntimeError(f'migration ledger has a gap or unknown version: {versions}')
        if versions and versions[-1] not in MIGRATIONS:
            raise RuntimeError(f'migration ledger contains unknown version {versions[-1]}')

        support_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='support_schema_versions'"
        ).fetchone()
        if support_table:
            support_versions = [row[0] for row in connection.execute(
                'SELECT version FROM support_schema_versions ORDER BY version'
            )]
            expected_support = list(range(1, max(1, len(versions)) + 1))
            if support_versions != expected_support:
                raise RuntimeError(f'Support Center version ledger diverges: {support_versions}; expected {expected_support}')
        elif versions and versions[-1] >= 2:
            raise RuntimeError('Support Center schema version table is missing')

        for version, migration_hash, schema_hash in rows:
            current_migration_hash = _sha256(_read_migration_bytes(version))
            if migration_hash != current_migration_hash:
                raise RuntimeError(f'migration v{version} file hash changed after application')
            current_schema_hash = _expected_schema_hash(connection, version)
            if schema_hash != current_schema_hash:
                raise RuntimeError(f'migration v{version} schema objects changed after application')
        if owns_transaction:
            connection.commit()
    except Exception:
        if owns_transaction and connection.in_transaction:
            connection.rollback()
        raise


def _apply_one(connection, version, migration_hash, script, fail_before_commit=False):
    connection.execute('BEGIN IMMEDIATE')
    try:
        existing = connection.execute(
            'SELECT migration_sha256,schema_sha256 FROM _ticker_lab_migration_ledger WHERE version=?',
            (version,),
        ).fetchone()
        if existing:
            current_schema_hash = _expected_schema_hash(connection, version)
            expected = (migration_hash, current_schema_hash)
            if existing != expected:
                raise RuntimeError(f'migration v{version} changed during concurrent application')
            connection.rollback()
            return
        statement_count = 0
        for statement in _statements(script):
            normalized = '\n'.join(
                line for line in statement.splitlines()
                if not line.lstrip().startswith('--')
            ).rstrip(';').strip().upper()
            if normalized in ('BEGIN IMMEDIATE', 'BEGIN'):
                continue
            if normalized == 'COMMIT':
                continue
            connection.execute(statement)
            statement_count += 1
            # Deterministic test fault after actual v10 DDL, before its ledger row.
            if fail_before_commit and version == 10 and statement_count == 5:
                raise sqlite3.OperationalError('synthetic injected failure during v10')

        schema_hash = _expected_schema_hash(connection, version)
        _foreign_key_check(connection)
        connection.execute(
            '''INSERT INTO _ticker_lab_migration_ledger
               (version,migration_sha256,schema_sha256,applied_at)
               VALUES(?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))''',
            (version, migration_hash, schema_hash),
        )
        connection.commit()
    except Exception:
        if connection.in_transaction:
            connection.rollback()
        raise
    row = connection.execute(
        'SELECT migration_sha256,schema_sha256 FROM _ticker_lab_migration_ledger WHERE version=?',
        (version,),
    ).fetchone()
    if row != (migration_hash, schema_hash):
        raise RuntimeError(f'migration v{version} ledger was not durable after commit')


def apply_synthetic_migrations(database, through=10, fail_before_commit=False):
    """Version, hash, validate, and apply migrations on a harness-owned DB only."""
    if type(database) is not SyntheticDatabase or database._closed:
        raise TypeError('expected an open SyntheticDatabase from create_synthetic_database()')
    database._assert_owned()
    if not 1 <= through <= max(MIGRATIONS):
        raise ValueError(f'supported laboratory migration range is 1..{max(MIGRATIONS)}')

    with database.connect() as connection:
        marker = connection.execute('SELECT marker FROM _ticker_synthetic_fixture').fetchone()
        if marker != (SYNTHETIC_MARKER,):
            raise RuntimeError('refusing migrations: invalid synthetic fixture marker')
        _validate_ledger(connection)
        applied = {row[0] for row in connection.execute(
            'SELECT version FROM _ticker_lab_migration_ledger'
        )}
        for version in range(1, through + 1):
            raw = _read_migration_bytes(version)
            digest = _sha256(raw)
            if version in applied:
                continue
            # Sequential application is mandatory; never bridge an omitted version.
            expected_next = max(applied, default=0) + 1
            if version != expected_next:
                raise RuntimeError(f'migration sequence gap: expected v{expected_next}, got v{version}')
            _apply_one(connection, version, digest, raw.decode('utf-8'), fail_before_commit)
            applied.add(version)
            _validate_ledger(connection)

