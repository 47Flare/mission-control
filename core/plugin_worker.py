"""Dedicated standalone worker entry point for approved plugin tasks.

Run separately from Gunicorn: ``python -m core.plugin_worker --instance-root ...``
The worker composes the same allowlisted plugin catalog, then executes only
manifest-declared callbacks through the durable supervisor.
"""
from __future__ import annotations

import argparse
import json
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
                 if source.manifest.periodic_tasks or source.manifest.notification_events)


def _assert_applied_composition(store, catalog_ids, manager_states):
    """Fail closed unless this worker matches the web-served composition.

    The worker is allowed to execute only handlers from the exact desired
    snapshot that the serving Core acknowledged.  A shared composition ID
    prevents mixing rows from interrupted or stale web compositions.
    """
    snapshot = store.snapshot(tuple(catalog_ids))
    composition_ids = set()
    for plugin_id in catalog_ids:
        desired = snapshot.desired.get(plugin_id)
        applied = store.applied(plugin_id)
        actual = manager_states.get(plugin_id, "missing")
        # The serving Core records every non-enabled composition result
        # (including untrusted/incompatible/failed) as disabled. Mirror that
        # exact normalization here: inactive failed plugins must not prevent
        # unrelated approved worker tasks from starting, while a desired
        # enabled plugin still fails closed unless its code is enabled.
        actual_enabled = actual == "enabled"
        if (applied is None or desired is None
                or applied["revision"] != store.get(plugin_id).revision
                or applied["enabled"] != desired
                or applied["enabled"] != actual_enabled):
            raise RuntimeError("worker_composition_not_applied")
        composition_ids.add(applied["composition_id"])
    if store.snapshot(tuple(catalog_ids)).revision != snapshot.revision:
        raise RuntimeError("worker_plugin_state_changed")
    if not composition_ids or len(composition_ids) != 1 or not next(iter(composition_ids)):
        raise RuntimeError("worker_composition_inconsistent")
    return next(iter(composition_ids))


def _guard_task_handlers(handlers, store, catalog_ids, manager_states):
    guarded = {}
    for task_key, handler in handlers.items():
        def execute(handler=handler):
            _assert_applied_composition(store, catalog_ids, manager_states)
            return handler()
        guarded[task_key] = execute
    return guarded


def _compose_worker_app(root, stop_event, *, retry_seconds=2, app_factory=None):
    """Retry transient plugin-lock contention instead of failing systemd."""
    from .plugin_operation_lock import PluginOperationBusy
    from .deployment_lock import DeploymentLockError

    factory = app_factory or create_standalone_app
    started = time.monotonic()
    last_notice = 0.0
    while not stop_event.is_set():
        try:
            production_root = Path("/opt/47flare-core-standalone/instance").resolve()
            kwargs = {"acknowledge_plugin_state": False,
                      "synchronize_resource_registry_lifecycle": False,
                      "worker_mode": True, "policy_snapshot_role": "worker"}
            if Path(root).resolve() == production_root:
                kwargs["coordinate_deployments"] = True
            return factory(root, **kwargs)
        except (PluginOperationBusy, DeploymentLockError) as exc:
            if isinstance(exc, DeploymentLockError) and exc.code != "deployment_lock_busy":
                raise
            elapsed = time.monotonic() - started
            if last_notice == 0.0 or elapsed - last_notice >= 30:
                log.warning("%s", json.dumps({
                    "event": "plugin_worker_startup_waiting_for_operation_lock",
                    "owner": "plugin_worker_composition",
                    "result": "busy",
                    "waited_ms": round(elapsed * 1000),
                    "retry_seconds": retry_seconds,
                }, sort_keys=True, separators=(",", ":")))
                last_notice = elapsed
            stop_event.wait(retry_seconds)
    return None


def run(instance_root: str | Path, *, stop_event=None, poll_seconds=2):
    root = Path(instance_root).expanduser().absolute()
    stop_event = stop_event or _StopFlag()
    task_sources = _approved_task_declarations(root)
    manager = None
    if task_sources:
        # No plugin code is composed in this worker when the approved catalog
        # declares no scheduled work. This avoids a second full Dashboard
        # composition alongside Gunicorn for the common idle state.
        # The Gunicorn Dashboard owns applied-state acknowledgements. This
        # worker composes an isolated manager solely to execute approved tasks.
        app = _compose_worker_app(root, stop_event)
        if app is None:
            return
        manager = app.extensions["47flare.plugin_manager"]
        state_store = app.extensions["47flare.plugin_state.store"]
        catalog_ids = tuple(app.extensions["47flare.standalone.plugin_catalog"])
        handlers = dict(manager.periodic_tasks)
        declarations = _periodic_tasks(manager)
        # Recheck persisted authorization immediately before each callback.
        # A stale worker may stay alive briefly during a web composition
        # restart; it must never run a task with revoked or pending state.
        try:
            _assert_applied_composition(state_store, catalog_ids, manager.states)
        except Exception:
            manager.shutdown()
            raise
        handlers = _guard_task_handlers(handlers, state_store, catalog_ids,
                                        manager.states)
        dispatcher = app.extensions.get("47flare.notification_dispatcher")
        event_store = app.extensions.get("47flare.plugin_event_outbox")
        if event_store is not None:
            event_store.recover_interrupted()
            event_store.recover_notification_deliveries()
    else:
        handlers = {}
        declarations = ()
        dispatcher = None
        event_store = None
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
    audit_center = app.extensions.get("47flare.audit_center")
    next_audit_retention = 0.0
    try:
        while not stop_event.is_set():
            if not state.acquire_leader(owner, lease_seconds=30):
                raise RuntimeError("scheduler_worker_lease_lost")
            from .plugin_operation_lock import PluginOperationBusy, PluginOperationLock
            from .deployment_lock import DeploymentLockError
            try:
                # Callbacks share the read lock with app composition. State
                # changes and artifact promotion still require the exclusive
                # lock and therefore cannot race a callback batch.
                from contextlib import nullcontext
                from .deployment_lock import deployment_lock
                production_root = Path("/opt/47flare-core-standalone/instance").resolve()
                global_guard = (deployment_lock("shared", timeout=0)
                                if root.resolve() == production_root else nullcontext())
                with global_guard:
                    with PluginOperationLock(
                            root, timeout=0, owner="plugin_worker_callbacks").shared():
                        if audit_center is not None and time.monotonic() >= next_audit_retention:
                            try:
                                removed = audit_center.prune_expired(batch_size=1000)
                                if removed:
                                    log.info("audit_retention_pruned", extra={"removed": removed})
                                next_audit_retention = time.monotonic() + 86400
                            except Exception as exc:
                                log.warning("audit_retention_pass_failed", extra={
                                    "error_type": type(exc).__name__})
                                next_audit_retention = time.monotonic() + 3600
                        for key, result in runner.run_once():
                            log.info("plugin_task_finished", extra={"task": key, "result": result})
                        if dispatcher is not None:
                            try:
                                _assert_applied_composition(state_store, catalog_ids, manager.states)
                                result = dispatcher.run_once()
                                dispatcher.store.record_worker_heartbeat("ok")
                                if result.events_processed or result.deliveries_attempted:
                                    log.info("notification_dispatch_batch", extra={
                                        "events_processed": result.events_processed,
                                        "deliveries_attempted": result.deliveries_attempted,
                                        "state": result.state})
                            except Exception as exc:
                                log.error("notification_dispatch_batch_failed", extra={
                                    "error_type": type(exc).__name__, "error_code": "dispatcher_unavailable"})
                                try:
                                    dispatcher.store.record_worker_heartbeat("error")
                                except Exception:
                                    pass
            except PluginOperationBusy:
                # An install or composition owns the lock. Skip this poll; the
                # task remains due and will be retried on the next cycle.
                log.info("plugin_worker_operation_lock_busy")
            except DeploymentLockError as exc:
                if exc.code != "deployment_lock_busy":
                    raise
                log.info("plugin_worker_operation_lock_busy")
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
