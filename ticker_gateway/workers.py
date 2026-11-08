"""Worker lifecycle placeholder with an explicit non-running state."""
from dataclasses import dataclass


@dataclass(frozen=True)
class WorkerStatus:
    implemented: bool = False
    running: bool = False


class WorkerRuntime:
    """No background worker exists; callers cannot accidentally start one."""
    status = WorkerStatus()

    def start(self):
        raise RuntimeError('Ticker workers are not implemented')

    def stop(self):
        return None
