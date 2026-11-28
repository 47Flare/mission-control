import unittest

from domain_watcher.audit import DomainAudit
from domain_watcher.contracts import Domain, Monitor
from domain_watcher.monitoring import MonitorEngine
from domain_watcher_fakes import Clock, Controls, DNS, Events, Repository, Transport


class AuditSink:
    allowed = {"category", "result", "severity", "reason_code", "metadata"}
    metadata_fields = {"resource_type", "resource_hash", "operation", "permission",
                       "target", "service", "state", "feature", "status_code",
                       "duration_ms", "count", "bytes"}

    def __init__(self, *, fail_durable=False):
        self.rows = []
        self.fail_durable = fail_durable

    def emit(self, event, fields, **kwargs):
        if self.fail_durable:
            raise RuntimeError("synthetic audit outage")
        self._validate(event, fields)
        self.rows.append(("audit", event, dict(fields)))

    def emit_log(self, event, fields, **kwargs):
        self._validate(event, fields)
        self.rows.append(("log", event, dict(fields)))
        return True

    def _validate(self, event, fields):
        self.assert_clean(event, fields)

    @classmethod
    def assert_clean(cls, event, fields):
        if not isinstance(event, str) or not isinstance(fields, dict):
            raise AssertionError("event and fields must follow MC-LOGS-02 types")
        if set(fields) - cls.allowed:
            raise AssertionError("unapproved top-level audit field")
        metadata = fields.get("metadata", {})
        if set(metadata) - cls.metadata_fields:
            raise AssertionError("unapproved audit metadata")
        if any(isinstance(value, str) and ("@" in value or "https://" in value)
               for value in metadata.values()):
            raise AssertionError("raw account or endpoint data leaked into audit")


class DomainWatcherAuditTests(unittest.TestCase):
    def setUp(self):
        self.clock, self.repo, self.dns = Clock(), Repository(), DNS()
        now = self.clock.now()
        self.repo.save_domain(Domain("domain-secret-id", "synthetic.test", "acct-private",
                                     False, True, now, now))
        self.repo.save_monitor(Monitor("monitor-private-id", "domain-secret-id",
                                       "https://synthetic.test/"))
        self.sink = AuditSink()
        self.audit = DomainAudit(self.sink)
        self.events = Events()

    def engine(self, outcomes, controls=None):
        return MonitorEngine(self.repo, self.dns, Transport(outcomes), controls or Controls(),
                             self.events, self.clock, audit=self.audit)

    def test_incident_open_and_recovery_are_audited_once_and_notifications_remain(self):
        engine = self.engine([(500, {}, 13), (500, {}, 17), (200, {}, 10), (200, {}, 12)])
        for _ in range(4):
            engine.run_once()
        audit_events = [(stream, name) for stream, name, _ in self.sink.rows]
        self.assertEqual(audit_events.count(("audit", "incident.opened")), 1)
        self.assertEqual(audit_events.count(("audit", "incident.resolved")), 1)
        self.assertEqual(audit_events.count(("log", "probe.failed")), 2)
        self.assertEqual(audit_events.count(("log", "domain.state_changed")), 2)
        core_events = [row[0] for row in self.events.rows]
        self.assertEqual(core_events.count("domain_watcher.incident.opened"), 1)
        self.assertEqual(core_events.count("domain_watcher.incident.recovered"), 1)
        serialized = repr(self.sink.rows)
        self.assertNotIn("acct-private", serialized)
        self.assertNotIn("domain-secret-id", serialized)
        self.assertNotIn("monitor-private-id", serialized)

    def test_successful_checks_do_not_create_probe_failure_or_incident_logs(self):
        engine = self.engine([(200, {}, 9), (200, {}, 11), (200, {}, 8)])
        for _ in range(3):
            engine.run_once()
        self.assertFalse(any(name in {"probe.failed", "incident.opened", "incident.resolved"}
                             for _stream, name, _fields in self.sink.rows))

    def test_observability_loss_does_not_create_website_failure_or_incident(self):
        self.repo.set_state("incident:monitor-private-id", {"state": "ONLINE", "failures": 0,
            "successes": 2, "incident_id": None, "transitions": [], "pending_events": []})
        unhealthy = type("Unhealthy", (), {"check_controls": lambda _self: {"a": False,
            "b": False, "c": False}})()
        self.engine([(500, {}, 9)], controls=unhealthy).run_once()
        names = [name for _stream, name, _fields in self.sink.rows]
        self.assertEqual(names, ["domain.state_changed"])
        self.assertEqual(self.repo.results("monitor-private-id")[-1].state, "UNKNOWN")

    def test_configuration_denial_and_core_delivery_failure_use_supported_shapes(self):
        self.audit.configuration_changed("monitor.update", "monitor", "monitor-private-id")
        self.audit.operation_denied("domain.archive")
        failing_sink = DomainAudit(AuditSink(fail_durable=True))
        self.assertFalse(failing_sink.incident_transition(opened=True,
            monitor_id="monitor-private-id", incident_id="incident-private-id"))
        names = [name for _stream, name, _fields in self.sink.rows]
        self.assertEqual(names, ["configuration.changed", "operation.denied"])
        failed_names = [name for _stream, name, _fields in failing_sink.sink.rows]
        self.assertEqual(failed_names, ["event.delivery_failed"])

    def test_notification_delivery_failure_is_logged_and_outbox_retry_is_preserved(self):
        class FailOnceEvents(Events):
            def __init__(self):
                super().__init__()
                self.fail_next = True

            def emit(self, event_type, payload, idempotency_key):
                if self.fail_next:
                    self.fail_next = False
                    raise RuntimeError("synthetic Core Events outage")
                super().emit(event_type, payload, idempotency_key)

        self.events = FailOnceEvents()
        engine = MonitorEngine(self.repo, self.dns,
            Transport([(500, {}, 13), (500, {}, 17), (500, {}, 19)]), Controls(),
            self.events, self.clock, audit=self.audit)
        engine.run_once()
        engine.run_once()  # opens incident; the first Core Events delivery fails
        pending_key = "incident:monitor-private-id"
        self.assertEqual(len(self.repo.get_state(pending_key)["pending_events"]), 1)
        self.assertEqual([name for _stream, name, _fields in self.sink.rows].count(
            "event.delivery_failed"), 1)
        engine.run_once()  # the existing outbox retries without a duplicate notification
        self.assertEqual(self.repo.get_state(pending_key)["pending_events"], [])
        self.assertEqual(len([row for row in self.events.rows
                              if row[0] == "domain_watcher.incident.opened"]), 1)


if __name__ == "__main__":
    unittest.main()
