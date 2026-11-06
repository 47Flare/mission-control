"""Durable replay protection for authenticated file-agent requests."""
import hashlib
import os
import sqlite3
import stat
import time
from contextlib import contextmanager
from pathlib import Path


class NonceGuardError(RuntimeError):
    """Replay state could not be trusted or updated; callers must fail closed."""


class SQLiteNonceGuard:
    def __init__(self, database, busy_timeout_ms=5000, clock=None):
        self.database = os.path.abspath(os.fspath(database))
        self.busy_timeout_ms = int(busy_timeout_ms)
        self.clock = clock or time.time
        if not 100 <= self.busy_timeout_ms <= 30000:
            raise NonceGuardError('invalid nonce store timeout')
        self._prepare_state_file()
        try:
            with self._connect() as db:
                db.execute('PRAGMA journal_mode=WAL')
                db.execute('PRAGMA synchronous=FULL')
                db.execute('BEGIN IMMEDIATE')
                db.execute('''CREATE TABLE IF NOT EXISTS consumed_nonces (
                    identity TEXT NOT NULL,
                    nonce_sha256 TEXT NOT NULL,
                    issued_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    PRIMARY KEY(identity, nonce_sha256)
                )''')
                db.execute('CREATE INDEX IF NOT EXISTS idx_consumed_nonces_expiry ON consumed_nonces(expires_at)')
                db.commit()
        except (sqlite3.Error, OSError) as exc:
            raise NonceGuardError('nonce store unavailable') from exc
        self._check_state_file()

    def _prepare_state_file(self):
        parent = Path(self.database).parent
        try:
            parent_stat = os.stat(parent, follow_symlinks=False)
            if not stat.S_ISDIR(parent_stat.st_mode):
                raise NonceGuardError('nonce state directory is not a directory')
            if os.name == 'posix' and (parent_stat.st_uid != os.geteuid() or stat.S_IMODE(parent_stat.st_mode) & 0o077):
                raise NonceGuardError('nonce state directory must be private to the agent identity')
            nofollow = getattr(os, 'O_NOFOLLOW', 0)
            try:
                current_stat = os.lstat(self.database)
                if not stat.S_ISREG(current_stat.st_mode):
                    raise NonceGuardError('nonce state file is not regular')
            except FileNotFoundError:
                pass
            try:
                fd = os.open(self.database, os.O_CREAT | os.O_EXCL | os.O_RDWR | nofollow, 0o600)
            except FileExistsError:
                fd = os.open(self.database, os.O_RDWR | nofollow)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise NonceGuardError('nonce state file is not regular')
                if os.name == 'posix' and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
                    raise NonceGuardError('nonce state file must be private to the agent identity')
            finally:
                os.close(fd)
        except NonceGuardError:
            raise
        except (OSError, TypeError, ValueError) as exc:
            raise NonceGuardError('nonce store unavailable') from exc

    def _check_state_file(self):
        try:
            info = os.stat(self.database, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise NonceGuardError('nonce state file is not regular')
            if os.name == 'posix' and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
                raise NonceGuardError('nonce state file must be private to the agent identity')
        except NonceGuardError:
            raise
        except OSError as exc:
            raise NonceGuardError('nonce store unavailable') from exc

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.database, timeout=self.busy_timeout_ms / 1000,
                             isolation_level=None)
        try:
            db.execute('PRAGMA busy_timeout=' + str(self.busy_timeout_ms))
            db.execute('PRAGMA synchronous=FULL')
            yield db
        finally:
            db.close()

    def claim(self, identity, nonce, issued_at, window=30, now=None):
        if (not isinstance(identity, str) or not identity or len(identity) > 128 or
                not isinstance(nonce, str) or not nonce or len(nonce) > 128 or
                not isinstance(issued_at, int) or isinstance(issued_at, bool) or
                not isinstance(window, int) or isinstance(window, bool) or not 1 <= window <= 300):
            raise NonceGuardError('invalid nonce claim')
        current = int(self.clock() if now is None else now)
        if abs(current - issued_at) > window:
            return False
        digest = hashlib.sha256(nonce.encode('utf-8')).hexdigest()
        try:
            self._check_state_file()
            with self._connect() as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('DELETE FROM consumed_nonces WHERE expires_at < ?', (current,))
                cursor = db.execute('''INSERT OR IGNORE INTO consumed_nonces
                    (identity,nonce_sha256,issued_at,expires_at) VALUES(?,?,?,?)''',
                    (identity, digest, issued_at, issued_at + window))
                accepted = cursor.rowcount == 1
                db.commit()
                return accepted
        except NonceGuardError:
            raise
        except sqlite3.Error as exc:
            raise NonceGuardError('nonce store unavailable') from exc
