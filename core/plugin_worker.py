"""Dedicated standalone worker entry point for approved plugin tasks.

Run separately from Gunicorn: ``python -m core.plugin_worker --instance-root ...``
The worker composes the same allowlisted plugin catalog, then executes only
manifest-declared callbacks through the durable supervisor.
"""
from __future__ import annotations

import argparse
import logging
import signal
import time
import uuid
from pathlib import Path

from .plugin_scheduler import PeriodicTask, PeriodicTaskRunner, SQLiteTaskState
from .standalone import create_standalone_app


log = logging.getLogger("47flare.plugin_worker")


def _periodic_tasks(manager):
    tasks = []
    for plugin_id, source in manager.sources.items():
        if manager.states.get(plugin_id) != "enabled":
            continue
        for declaration in source.manifest.periodic_tasks:
            tasks.append(PeriodicTask(plugin_id, declaration["id"],
                                      declaration["interval_seconds"],
                                      declaration["timeout_seconds"]))
    return tuple(tasks)


def _approved_task_declarations(instance_root):
    """Inspect only trusted manifest metadata before composing any plugin code."""
    from .standalone import _load_plugin_catalog
    from .plugin_sources import core_plugin_sources
    specs = _load_plugin_catalog(Path(instance_root).expanduser().absolute())
    return tuple(source for source in core_plugin_sources(additional_plugin_specs=specs)
                 if source.manifest.periodic_tasks)


def run(instance_root: str | Path, *, stop_event=None, poll_seconds=2):
    root = Path(instance_root).expanduser().absolute()
    task_sources = _approved_task_declarations(root)
    manager = None
    if task_sources:
        # No plugin code is composed in this worker when the approved catalog
        # declares no scheduled work. This avoids a second full Dashboard
        # composition alongside Gunicorn for the common idle state.
        # The Gunicorn Dashboard owns applied-state acknowledgements. This
        # worker composes an isolated manager solely to execute approved tasks.
        app = create_standalone_app(root, acknowledge_plugin_state=False)
        manager = app.extensions["47flare.plugin_manager"]
        handlers = dict(manager.periodic_tasks)
        declarations = _periodic_tasks(manager)
    else:
        handlers = {}
        declarations = ()
    state = SQLiteTaskState(root / "plugin-scheduler.sqlite3")
    owner = uuid.uuid4().hex
    import fcntl
    lock_path = root / "plugin-scheduler.lock"
    lock_handle = lock_path.open("a+b")
    lock_path.chmod(0o600)
    try:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        lock_handle.close()
        raise RuntimeError("scheduler_worker_already_running") from exc
    state.reconcile(declarations)
    # The exclusive OS flock proves this process owns the worker slot, so a
    # previous process's still-valid database lease is safe to replace.
    state.acquire_leader(owner, lease_seconds=3605, force=True)
    state.recover_interrupted()
    runner = PeriodicTaskRunner(state, handlers)
    stop_event = stop_event or _StopFlag()
    try:
        while not stop_event.is_set():
            if not state.acquire_leader(owner, lease_seconds=30):
                raise RuntimeError("scheduler_worker_lease_lost")
            for key, result in runner.run_once():
                log.info("plugin_task_finished", extra={"task": key, "result": result})
            stop_event.wait(poll_seconds)
    finally:
        if manager is not None:
            manager.shutdown()
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
        lock_handle.close()


class _StopFlag:
    def __init__(self):
        import threading
        self._event = threading.Event()

    def set(self):
        self._event.set()

    def is_set(self):
        return self._event.is_set()

    def wait(self, timeout):
        self._event.wait(timeout)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--instance-root", required=True)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stop = _StopFlag()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    run(args.instance_root, stop_event=stop)


if __name__ == "__main__":
    main()
