"""Versioned migration runner for explicitly marked synthetic SQLite fixtures only."""
from pathlib import Path


FIXTURE_ROOT = Path(__file__).resolve().parent / 'fixtures' / 'ticker_gateway'
SYNTHETIC_MARKER = 'ticker-gateway-synthetic-v1'


def apply_synthetic_migrations(connection, through=10, fail_after_sql=None):
    """Apply fixture SQL to a marked in-memory/test DB; never opens a DB path.

    ``fail_after_sql`` is a test hook that injects invalid SQL into one version to
    verify transaction rollback. This module is intentionally under tests/.
    """
    if connection.in_transaction:
        raise RuntimeError('fixture connection must not already be in a transaction')
    marker = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='_ticker_synthetic_fixture'"
    ).fetchone()
    if marker is None:
        raise RuntimeError('refusing migrations: database is not marked synthetic')
    row = connection.execute('SELECT marker FROM _ticker_synthetic_fixture').fetchone()
    if row != (SYNTHETIC_MARKER,):
        raise RuntimeError('refusing migrations: invalid synthetic fixture marker')
    if not 1 <= through <= 10:
        raise ValueError('supported laboratory migration range is 1..10')

    for version in range(1, through + 1):
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='support_schema_versions'"
        ).fetchone()
        if exists and connection.execute(
            'SELECT 1 FROM support_schema_versions WHERE version=?', (version,)
        ).fetchone():
            continue
        suffix = f'_v{version}' if version > 1 else ''
        path = FIXTURE_ROOT / f'support_email_gateway{suffix}.sql'
        script = path.read_text(encoding='utf-8')
        if fail_after_sql == version:
            script = script.replace('COMMIT;', "INSERT INTO _missing_lab_failure VALUES (1);\nCOMMIT;")
        try:
            connection.executescript(script)
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        if connection.in_transaction:
            connection.rollback()
            raise RuntimeError(f'migration v{version} did not close its transaction')
        version_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='support_schema_versions'"
        ).fetchone()
        if version_table and not connection.execute(
            'SELECT 1 FROM support_schema_versions WHERE version=?', (version,)
        ).fetchone():
            raise RuntimeError(f'migration v{version} did not record its version')

