"""Validated monitor configuration and explicit maintenance windows."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import uuid

from .contracts import Monitor
from .security import validate_url


class MonitorService:
    def __init__(self, repository): self.repo = repository

    @staticmethod
    def _validated(domain, url, interval_seconds, timeout_seconds,
                   accepted_status_min, accepted_status_max):
        if not domain or domain.archived: raise ValueError("active domain required")
        validate_url(url)
        if not 30 <= int(interval_seconds) <= 86400: raise ValueError("interval out of range")
        if not 1 <= int(timeout_seconds) <= 30: raise ValueError("timeout out of range")
        if not 100 <= int(accepted_status_min) <= int(accepted_status_max) <= 599:
            raise ValueError("invalid accepted status range")
        return (int(interval_seconds), int(timeout_seconds),
                int(accepted_status_min), int(accepted_status_max))

    def create(self, domain_id, url, *, interval_seconds=60, timeout_seconds=10,
               accepted_status_min=200, accepted_status_max=399):
        configuration = self._validated(self.repo.get_domain(domain_id), url, interval_seconds,
                                         timeout_seconds, accepted_status_min, accepted_status_max)
        monitor = Monitor(uuid.uuid4().hex, domain_id, url, *configuration)
        with self.repo.transaction(): self.repo.save_monitor(monitor)
        return monitor

    def update(self, monitor_id, url, *, interval_seconds, timeout_seconds,
               accepted_status_min, accepted_status_max, enabled):
        current = self.repo.get_monitor(monitor_id)
        if current is None: raise ValueError("monitor not found")
        if type(enabled) is not bool: raise ValueError("enabled must be boolean")
        configuration = self._validated(self.repo.get_domain(current.domain_id), url,
            interval_seconds, timeout_seconds, accepted_status_min, accepted_status_max)
        updated = Monitor(current.id, current.domain_id, url, *configuration, enabled)
        with self.repo.transaction(): self.repo.save_monitor(updated)
        return updated


@dataclass(frozen=True)
class MaintenanceWindow:
    id: str
    scope: str
    starts_at: datetime
    ends_at: datetime
    suppress_incident_events: bool = True


class MaintenanceService:
    def __init__(self, repository): self.repo = repository

    def create(self, scope, starts_at, ends_at, *, suppress_incident_events=True):
        if not scope or starts_at.tzinfo is None or ends_at.tzinfo is None or starts_at >= ends_at:
            raise ValueError("maintenance requires a scope and valid timezone-aware interval")
        rows = list((self.repo.get_state("maintenance") or {}).get("windows", []))
        window = MaintenanceWindow(uuid.uuid4().hex, scope, starts_at, ends_at,
                                   bool(suppress_incident_events))
        rows.append({"id": window.id, "scope": scope, "starts_at": starts_at.isoformat(),
                     "ends_at": ends_at.isoformat(), "suppress_incident_events": window.suppress_incident_events})
        with self.repo.transaction(): self.repo.set_state("maintenance", {"windows": rows})
        return window

    def suppresses(self, monitor_id, domain_id, now):
        for row in (self.repo.get_state("maintenance") or {}).get("windows", []):
            if row.get("scope") not in {monitor_id, domain_id, "*"}: continue
            start, end = datetime.fromisoformat(row["starts_at"]), datetime.fromisoformat(row["ends_at"])
            if start <= now < end and row.get("suppress_incident_events", True): return True
        return False
