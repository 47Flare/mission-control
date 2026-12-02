from __future__ import annotations

import unittest

from core.plugin_operation_lock import PluginOperationBusy
from core.plugin_worker import _compose_worker_app


class _StopAfterWait:
    def __init__(self, stop_after):
        self.stop_after = stop_after
        self.waits = 0

    def is_set(self):
        return self.waits >= self.stop_after

    def wait(self, _seconds):
        self.waits += 1


class PluginWorkerLockRetryTests(unittest.TestCase):
    def test_startup_retries_busy_composition_and_recovers(self):
        stop = _StopAfterWait(stop_after=3)
        attempts = []
        app = object()

        def compose(root, **kwargs):
            attempts.append((root, kwargs))
            if len(attempts) == 1:
                raise PluginOperationBusy("plugin_operation_busy")
            return app

        with self.assertLogs("47flare.plugin_worker", level="WARNING") as logs:
            result = _compose_worker_app(
                "/synthetic", stop, retry_seconds=0.25, app_factory=compose)

        self.assertIs(result, app)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(attempts[0][1], {
            "acknowledge_plugin_state": False,
            "synchronize_resource_registry_lifecycle": False,
            "worker_mode": True,
            "policy_snapshot_role": "worker",
        })
        self.assertIn("plugin_worker_startup_waiting_for_operation_lock", logs.output[0])

    def test_startup_stops_cleanly_if_service_is_stopping(self):
        stop = _StopAfterWait(stop_after=1)

        def busy(_root, **_kwargs):
            raise PluginOperationBusy("plugin_operation_busy")

        result = _compose_worker_app(
            "/synthetic", stop, retry_seconds=0.25, app_factory=busy)
        self.assertIsNone(result)
        self.assertEqual(stop.waits, 1)


if __name__ == "__main__":
    unittest.main()
