"""Supervised standalone worker entrypoint; no permanent host service is installed."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib
import json
import logging
import os
import signal
import threading
import time
import uuid
from threading import Thread

from .sqlite_store import SQLiteDomainWatcherStore


class DomainWatcherWorker:
    def __init__(self, engine, store, *, interval_seconds=60, lease_seconds=180,
                 owner_id=None, clock=None):
        if not 30 <= int(interval_seconds) <= 86400:
            raise ValueError("interval_seconds must be between 30 and 86400")
        if int(lease_seconds) < int(interval_seconds) * 2:
            raise ValueError("lease_seconds must be at least twice the interval")
        if not callable(getattr(engine, "run_once", None)):
            raise TypeError("engine must provide run_once")
        if not all(callable(getattr(store, name, None)) for name in
                   ("acquire_worker_lease", "renew_worker_lease", "release_worker_lease")):
            raise TypeError("store must provide worker lease methods")
        self.engine, self.store = engine, store
        self.interval_seconds, self.lease_seconds = int(interval_seconds), int(lease_seconds)
        self.owner_id = owner_id or uuid.uuid4().hex
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._stop = threading.Event()
        self._active = threading.Lock()
        self._lease_lost = threading.Event()
        self._health_lock = threading.Lock()
        self._health = {"status": "starting", "last_started_at": None,
                        "last_completed_at": None, "last_error": None}

    def health_check(self):
        with self._health_lock:
            return dict(self._health)

    def stop(self):
        self._stop.set()

    def run_cycle(self):
        if not self._active.acquire(blocking=False):
            return False
        now = self.clock()
        try:
            if not self.store.acquire_worker_lease("domain-watcher.probe", self.owner_id,
                                                   now, self.lease_seconds):
                with self._health_lock:
                    self._health.update(status="standby", last_error=None)
                return False
            self._lease_lost.clear()
            renewer = Thread(target=self._renew_lease, name="domain-watcher-lease", daemon=True)
            renewer.start()
            with self._health_lock:
                self._health.update(status="running", last_started_at=now.isoformat(), last_error=None)
            self.engine.run_once()
            if self._lease_lost.is_set():
                raise RuntimeError("worker lease lost during monitoring cycle")
            with self._health_lock:
                self._health.update(status="healthy", last_completed_at=self.clock().isoformat())
            return True
        except Exception as exc:
            with self._health_lock:
                self._health.update(status="degraded", last_error=type(exc).__name__)
            raise
        finally:
            if "renewer" in locals():
                self._lease_lost.set()
                renewer.join(timeout=2)
            try:
                self.store.release_worker_lease("domain-watcher.probe", self.owner_id)
            finally:
                self._active.release()

    def _renew_lease(self):
        while not self._lease_lost.wait(max(5, self.lease_seconds // 3)):
            try:
                if not self.store.renew_worker_lease("domain-watcher.probe", self.owner_id,
                                                     self.clock(), self.lease_seconds):
                    self._lease_lost.set()
                    return
            except Exception:
                self._lease_lost.set()
                return

    def serve_forever(self, *, logger=None):
        logger = logger or logging.getLogger("domain_watcher.worker")
        next_cycle = time.monotonic()
        logger.info(json.dumps({"event": "worker_started", "interval_seconds": self.interval_seconds,
                                "owner_id": self.owner_id}))
        try:
            while not self._stop.is_set():
                delay = max(0.0, next_cycle - time.monotonic())
                if self._stop.wait(delay):
                    break
                started = time.monotonic()
                try:
                    ran = self.run_cycle()
                    logger.info(json.dumps({"event": "cycle_finished", "ran": ran,
                                            "health": self.health_check()}))
                except Exception as exc:
                    logger.error(json.dumps({"event": "cycle_failed", "error": type(exc).__name__}))
                next_cycle = max(next_cycle + self.interval_seconds,
                                 started + min(self.interval_seconds, max(1.0, time.monotonic()-started)))
        finally:
            with self._health_lock:
                self._health.update(status="stopped")
            logger.info(json.dumps({"event": "worker_stopped", "owner_id": self.owner_id}))


def _load_factory(spec):
    module_name, separator, attribute = spec.partition(":")
    if not separator or not module_name or not attribute:
        raise ValueError("factory must use module:function notation")
    factory = getattr(importlib.import_module(module_name), attribute)
    if not callable(factory):
        raise ValueError("configured worker factory is not callable")
    return factory


def main(argv=None):
    parser = argparse.ArgumentParser(description="47Flare Domain Watcher supervised worker")
    parser.add_argument("--interval", type=int, default=int(os.environ.get("DOMAIN_WATCHER_INTERVAL", "60")))
    parser.add_argument("--lease", type=int, default=int(os.environ.get("DOMAIN_WATCHER_LEASE", "180")))
    args = parser.parse_args(argv)
    factory_spec = os.environ.get("DOMAIN_WATCHER_WORKER_FACTORY")
    database_path = os.environ.get("DOMAIN_WATCHER_SQLITE_PATH")
    if not factory_spec or not database_path:
        parser.error("set DOMAIN_WATCHER_WORKER_FACTORY and DOMAIN_WATCHER_SQLITE_PATH")
    store = SQLiteDomainWatcherStore(database_path)
    engine = _load_factory(factory_spec)(store)
    worker = DomainWatcherWorker(engine, store, interval_seconds=args.interval,
                                 lease_seconds=args.lease)
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _signum, _frame: worker.stop())
    worker.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
