"""Durable host scheduler primitives for plugin-owned periodic work.

The scheduler is intended to run in a dedicated worker process, never in a
Flask request process. It stores only execution state; task data remains in
the plugin's isolated storage. A single worker lease and a per-task running
state prevent duplicate/overlapping executions across restarts.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextlib import contextmanager
import re
import sqlite3
import time
import multiprocessing
from pathlib import Path
from typing import Callable, Mapping


_PLUGIN = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_TASK = re.compile(r"[a-z][a-z0-9_.-]{0,79}\Z")


@dataclass(frozen=True)
class PeriodicTask:
    plugin_id: str
    task_id: str
    interval_seconds: int
    timeout_seconds: int

    def __post_init__(self):
        if not isinstance(self.plugin_id, str) or not _PLUGIN.fullmatch(self.plugin_id):
            raise ValueError("scheduler_plugin_id_invalid")
        if not isinstance(self.task_id, str) or not _TASK.fullmatch(self.task_id):
            raise ValueError("scheduler_task_id_invalid")
        if type(self.interval_seconds) is not int or not 10 <= self.interval_seconds <= 86400:
            raise ValueError("scheduler_interval_invalid")
        if type(self.timeout_seconds) is not int or not 1 <= self.timeout_seconds <= min(3600, self.interval_seconds):
            raise ValueError("scheduler_timeout_invalid")

    @property
    def key(self):
        return f"{self.plugin_id}:{self.task_id}"


class SQLiteTaskState:
    """Host-private durable task state with atomic claims and recovery."""

    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser().absolute()
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise ValueError("scheduler_state_path_invalid")
        self.initialize()

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA journal_mode=WAL")
        return db

    @contextmanager
    def _connection(self):
        db = self._connect()
        try:
            yield db
        finally:
            db.close()

    def initialize(self):
        with self._connection() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS scheduled_tasks(
                    task_key TEXT PRIMARY KEY, plugin_id TEXT NOT NULL,
                    task_id TEXT NOT NULL, interval_seconds INTEGER NOT NULL,
                    timeout_seconds INTEGER NOT NULL, enabled INTEGER NOT NULL,
                    status TEXT NOT NULL, next_run REAL NOT NULL,
                    last_started REAL, last_finished REAL, failures INTEGER NOT NULL DEFAULT 0,
                    error_code TEXT);
                CREATE TABLE IF NOT EXISTS scheduler_leader(
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    owner TEXT NOT NULL, expires_at REAL NOT NULL);
            """)
        if self.path.exists() and self.path.stat().st_mode & 0o077:
            self.path.chmod(0o600)

    def reconcile(self, declarations, *, now=None):
        now = time.time() if now is None else float(now)
        declarations = tuple(declarations)
        if any(not isinstance(item, PeriodicTask) for item in declarations):
            raise ValueError("scheduler_declaration_invalid")
        if len({item.key for item in declarations}) != len(declarations):
            raise ValueError("scheduler_duplicate_task")
        wanted = {item.key: item for item in declarations}
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if wanted:
                    marks = ",".join("?" for _ in wanted)
                    db.execute(f"UPDATE scheduled_tasks SET enabled=0,status='disabled' WHERE enabled=1 AND task_key NOT IN ({marks})", tuple(wanted))
                else:
                    db.execute("UPDATE scheduled_tasks SET enabled=0,status='disabled' WHERE enabled=1")
                for key, item in wanted.items():
                    row = db.execute("SELECT interval_seconds,timeout_seconds,status FROM scheduled_tasks WHERE task_key=?", (key,)).fetchone()
                    if row is None:
                        db.execute("INSERT INTO scheduled_tasks(task_key,plugin_id,task_id,interval_seconds,timeout_seconds,enabled,status,next_run) VALUES(?,?,?,?,?,1,'scheduled',?)",
                                   (key,item.plugin_id,item.task_id,item.interval_seconds,item.timeout_seconds,now))
                    else:
                        changed = row["interval_seconds"] != item.interval_seconds or row["timeout_seconds"] != item.timeout_seconds
                        status = "scheduled" if changed or row["status"] == "disabled" else row["status"]
                        db.execute("UPDATE scheduled_tasks SET interval_seconds=?,timeout_seconds=?,enabled=1,status=?,next_run=CASE WHEN ? THEN ? ELSE next_run END,error_code=NULL WHERE task_key=?",
                                   (item.interval_seconds,item.timeout_seconds,status,int(changed or row["status"] in {"disabled","running"}),now,key))
                db.commit()
            except Exception:
                db.rollback()
                raise

    def acquire_leader(self, owner: str, *, now=None, lease_seconds=30, force=False):
        if not isinstance(owner, str) or not owner or len(owner) > 128:
            return False
        now = time.time() if now is None else float(now)
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT owner,expires_at FROM scheduler_leader WHERE singleton=1").fetchone()
            if (not force and row and row["expires_at"] > now
                    and row["owner"] != owner):
                db.rollback()
                return False
            db.execute("INSERT INTO scheduler_leader(singleton,owner,expires_at) VALUES(1,?,?) ON CONFLICT(singleton) DO UPDATE SET owner=excluded.owner,expires_at=excluded.expires_at", (owner,now+lease_seconds))
            db.commit()
            return True

    def recover_interrupted(self):
        """Return tasks left running by a dead worker to the due queue."""
        with self._connection() as db:
            db.execute("UPDATE scheduled_tasks SET status='scheduled',next_run=MIN(next_run,?),error_code='worker_interrupted' WHERE enabled=1 AND status='running'", (time.time(),))

    def due(self, *, now=None):
        now = time.time() if now is None else float(now)
        with self._connection() as db:
            return tuple(dict(row) for row in db.execute("SELECT * FROM scheduled_tasks WHERE enabled=1 AND status!='running' AND next_run<=? ORDER BY next_run,task_key", (now,)))

    def claim(self, task_key: str, *, now=None):
        now = time.time() if now is None else float(now)
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute("UPDATE scheduled_tasks SET status='running',last_started=?,error_code=NULL WHERE task_key=? AND enabled=1 AND status!='running' AND next_run<=?", (now,task_key,now))
            db.commit()
            return cur.rowcount == 1

    def finish(self, task_key: str, *, success: bool, error_code=None, now=None):
        now = time.time() if now is None else float(now)
        if error_code is not None and (not isinstance(error_code, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", error_code)):
            error_code = "task_failed"
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT interval_seconds,failures FROM scheduled_tasks WHERE task_key=?", (task_key,)).fetchone()
            if row is None:
                db.rollback()
                return
            failures = 0 if success else int(row["failures"]) + 1
            # Backoff is capped at one interval; no overlap/catch-up storm after
            # a slow task. Long-running jobs skip missed ticks by design.
            delay = int(row["interval_seconds"]) if success else min(int(row["interval_seconds"]), 30 * (2 ** min(failures - 1, 6)))
            db.execute("UPDATE scheduled_tasks SET status=?,last_finished=?,failures=?,error_code=?,next_run=? WHERE task_key=?", ("scheduled" if success else "failed",now,failures,None if success else (error_code or "task_failed"),now+delay,task_key))
            db.commit()


class PeriodicTaskRunner:
    """Sequential worker loop. Provide a hard-timeout executor in production."""

    def __init__(self, state: SQLiteTaskState, handlers: Mapping[str, Callable[[], object]], *, executor=None):
        self.state = state
        self.handlers = dict(handlers)
        self.executor = executor or self._execute

    @staticmethod
    def _execute(handler, timeout):
        # Linux standalone uses fork so a registered bound callback can be
        # executed in a disposable child. The worker (not Gunicorn) waits and
        # kills the child on timeout. Platforms without fork fail closed.
        if "fork" not in multiprocessing.get_all_start_methods():
            raise RuntimeError("hard_timeout_executor_unavailable")
        context = multiprocessing.get_context("fork")
        receiver, sender = context.Pipe(duplex=False)

        def invoke(callback, connection):
            try:
                callback()
                connection.send((True, None))
            except BaseException as exc:
                connection.send((False, type(exc).__name__))
            finally:
                connection.close()

        process = context.Process(target=invoke, args=(handler, sender), daemon=True)
        process.start()
        sender.close()
        process.join(timeout)
        if process.is_alive():
            process.terminate()
            process.join(5)
            if process.is_alive() and hasattr(process, "kill"):
                process.kill()
                process.join(5)
            receiver.close()
            raise TimeoutError("scheduled_task_timeout")
        result = receiver.recv() if receiver.poll() else (False, "worker_exit")
        receiver.close()
        if not result[0]:
            raise RuntimeError("scheduled_task_failed")

    def run_once(self, *, now=None):
        completed = []
        for row in self.state.due(now=now):
            key = row["task_key"]
            if not self.state.claim(key, now=now):
                continue
            handler = self.handlers.get(key)
            if handler is None:
                self.state.finish(key, success=False, error_code="handler_missing", now=now)
                completed.append((key, "handler_missing"))
                continue
            try:
                self.executor(handler, int(row["timeout_seconds"]))
            except TimeoutError:
                self.state.finish(key, success=False, error_code="task_timeout", now=now)
                completed.append((key, "task_timeout"))
            except Exception as exc:
                self.state.finish(key, success=False, error_code="task_failed", now=now)
                completed.append((key, "task_failed"))
            else:
                self.state.finish(key, success=True, now=now)
                completed.append((key, "success"))
        return tuple(completed)
