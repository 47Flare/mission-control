"""Sanitised audit and technical events through the official Core sink."""
from __future__ import annotations

import hashlib


_FAILURE_STATES = {
    "timeout", "dns_timeout", "dns_error", "tls_error", "connection_error",
    "response_too_large", "redirect_limit", "unsafe_target", "transport_error",
}


class DomainAudit:
    """Maps Domain Watcher activity to the MC-LOGS-02 allowlisted fields."""

    def __init__(self, sink):
        if not callable(getattr(sink, "emit", None)) or not callable(
                getattr(sink, "emit_log", None)):
            raise TypeError("Core audit sink must implement emit and emit_log")
        self.sink = sink

    @staticmethod
    def _hash(value):
        if not isinstance(value, str) or not value:
            return None
        return "sha256/" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]

    @staticmethod
    def _fields(*, category="operations", result="recorded", severity="info",
                reason_code=None, metadata=None):
        fields = {"category": category, "result": result, "severity": severity,
                  "metadata": metadata or {}}
        if reason_code:
            fields["reason_code"] = reason_code
        return fields

    def _technical(self, event, fields):
        try:
            return bool(self.sink.emit_log(event, fields))
        except Exception:
            return False

    def _durable(self, event, fields):
        try:
            self.sink.emit(event, fields)
            return True
        except Exception:
            # The technical stream is best-effort by contract. Never make a
            # persisted probe/incident transition fail because the audit sink
            # is temporarily unavailable, and never log exception text.
            self._technical("event.delivery_failed", self._fields(
                result="unavailable", severity="error",
                metadata={"service": "core.audit", "operation": "emit",
                          "feature": "domain_watcher"}))
            return False

    def configuration_changed(self, operation, resource_type, resource_id=None):
        metadata = {"operation": operation, "resource_type": resource_type}
        ref = self._hash(resource_id)
        if ref:
            metadata["resource_hash"] = ref
        return self._durable("configuration.changed", self._fields(
            category="administration", result="updated", metadata=metadata))

    def operation_denied(self, operation, resource_type="domain"):
        return self._durable("operation.denied", self._fields(
            category="authorization", result="denied", severity="warning",
            reason_code="admin_authorization_denied",
            metadata={"operation": operation, "resource_type": resource_type}))

    def operation_failed(self, operation, resource_type, resource_id=None):
        metadata = {"operation": operation, "resource_type": resource_type}
        ref = self._hash(resource_id)
        if ref:
            metadata["resource_hash"] = ref
        return self._technical("operation.failed", self._fields(
            result="failed", severity="error", metadata=metadata))

    def state_changed(self, domain_id, state):
        metadata = {"resource_type": "domain", "state": str(state).lower()}
        ref = self._hash(domain_id)
        if ref:
            metadata["resource_hash"] = ref
        self._technical("domain.state_changed", self._fields(
            result="updated", severity="warning" if state in {"OFFLINE", "UNKNOWN"} else "info",
            metadata=metadata))

    def probe_failed(self, monitor_id, result):
        error = result.error if result.error in _FAILURE_STATES else None
        metadata = {"resource_type": "monitor", "operation": "probe"}
        ref = self._hash(monitor_id)
        if ref:
            metadata["resource_hash"] = ref
        if result.status_code is not None:
            metadata["status_code"] = result.status_code
        if result.latency_ms is not None:
            metadata["duration_ms"] = result.latency_ms
        if error:
            metadata["state"] = error
        return self._technical("probe.failed", self._fields(
            result="failed", severity="warning", metadata=metadata))

    def incident_transition(self, *, opened, monitor_id, incident_id, status_code=None,
                            duration_seconds=None):
        metadata = {"resource_type": "incident",
                    "operation": "open" if opened else "resolve",
                    "state": "offline" if opened else "online"}
        ref = self._hash(incident_id or monitor_id)
        if ref:
            metadata["resource_hash"] = ref
        if status_code is not None:
            metadata["status_code"] = status_code
        if duration_seconds is not None:
            metadata["duration_ms"] = min(86_400_000, max(0, int(duration_seconds * 1000)))
        return self._durable("incident.opened" if opened else "incident.resolved",
            self._fields(result="created" if opened else "success",
                         severity="critical" if opened else "info", metadata=metadata))

    def event_delivery_failed(self, event_type):
        # event_type is reduced to a stable class; payloads, IDs and exceptions
        # are deliberately excluded from the central log.
        feature = "notification_event" if event_type.startswith("domain_watcher.") else "core_event"
        return self._technical("event.delivery_failed", self._fields(
            result="unavailable", severity="error",
            metadata={"service": "core.events", "operation": "publish", "feature": feature}))
