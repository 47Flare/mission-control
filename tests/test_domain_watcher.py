import unittest
from threading import Barrier
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from domain_watcher.contracts import Domain, Monitor, ProbeResult
from domain_watcher.domains import DomainConflict, DomainService, VerificationError
from domain_watcher.monitoring import (ControlTargetsObservability, MonitorEngine,
                                       SettingsControlTargetsObservability, in_maintenance)
from domain_watcher.monitor_admin import MaintenanceService, MonitorService
from domain_watcher.preferences import NotificationPreferences
from domain_watcher.security import UnsafeTarget, canonical_domain, public_addresses, validate_url
from domain_watcher_fakes import AccountDirectory, Clock, Controls, DNS, Events, Repository, Transport


class DomainWatcherTests(unittest.TestCase):
    def setUp(self):
        self.clock, self.repo, self.dns = Clock(), Repository(), DNS()
        self.service = DomainService(self.repo, self.dns, self.clock)

    def test_canonical_domain_idn(self):
        self.assertEqual(canonical_domain("BÜCHER.example."), "xn--bcher-kva.example")

    def test_admin_registration_without_dns(self):
        d = self.service.add_admin("demo.example", "acct1")
        self.assertEqual(d.account_id, "acct1"); self.assertFalse(d.verified)

    def test_txt_verification_and_single_use(self):
        challenge = self.service.begin_verification("site.example", "acct1")
        self.dns.txt[challenge["record_name"]] = [challenge["record_value"]]
        d = self.service.confirm_verification("site.example", "acct1")
        self.assertTrue(d.verified)
        with self.assertRaises(VerificationError): self.service.confirm_verification("site.example", "acct1")

    def test_invalid_txt_and_expired_challenge(self):
        c = self.service.begin_verification("site.example", "acct1")
        self.dns.txt[c["record_name"]] = ["garbage", "47flare-verification=short"]
        with self.assertRaises(VerificationError): self.service.confirm_verification("site.example", "acct1")
        self.clock.value += timedelta(hours=2)
        with self.assertRaises(VerificationError): self.service.confirm_verification("site.example", "acct1")

    def test_domain_conflict_and_account_isolation(self):
        self.service.add_admin("site.example", "acct1")
        with self.assertRaises(DomainConflict): self.service.begin_verification("site.example", "acct2")
        self.assertEqual(self.service.list_for("acct2"), ())
        self.assertEqual(len(self.service.list_for(superadmin=True)), 1)

    def test_admin_association_history_and_archive_scope(self):
        d = self.service.add_admin("site.example")
        self.service.associate(d.id, "acct1", superadmin=True)
        self.service.disassociate(d.id, superadmin=True)
        self.assertEqual(len(self.repo.get_state("associations:" + d.id)["history"]), 2)
        with self.assertRaises(PermissionError): self.service.archive(d.id, account_id="acct2")

    def test_admin_rename_resets_dns_proof_and_revokes_pending_challenge(self):
        domain = self.service.add_admin("old.example", "acct1")
        challenge = self.service.begin_verification("old.example", "acct1")
        renamed = self.service.rename(domain.id, "new.example", superadmin=True)
        self.assertEqual(renamed.name, "new.example")
        self.assertFalse(renamed.verified)
        self.assertTrue(self.repo.get_state("challenge:old.example")["used"])
        with self.assertRaises(VerificationError):
            self.service.confirm_verification("old.example", "acct1")
        with self.assertRaises(PermissionError):
            self.service.rename(domain.id, "other.example")

    def test_monitor_configuration_is_bounded(self):
        d = self.service.add_admin("site.example", "acct1")
        monitors = MonitorService(self.repo)
        self.assertEqual(monitors.create(d.id, "https://site.example/").interval_seconds, 60)
        with self.assertRaises(ValueError): monitors.create(d.id, "http://site.example:8080/")
        with self.assertRaises(ValueError): monitors.create(d.id, "https://site.example/", timeout_seconds=60)

    def test_monitor_edit_updates_interval_policy_and_enabled_state(self):
        domain = self.service.add_admin("site.example", "acct1")
        service = MonitorService(self.repo)
        monitor = service.create(domain.id, "https://site.example/")
        updated = service.update(monitor.id, "https://site.example/status",
            interval_seconds=120, timeout_seconds=5, accepted_status_min=200,
            accepted_status_max=204, enabled=False)
        self.assertEqual(updated.id, monitor.id)
        self.assertEqual(updated.interval_seconds, 120)
        self.assertEqual(updated.accepted_status_max, 204)
        self.assertFalse(updated.enabled)
        with self.assertRaises(ValueError):
            service.update(monitor.id, "http://site.example:8080/", interval_seconds=60,
                timeout_seconds=5, accepted_status_min=200, accepted_status_max=399, enabled=True)

    def engine(self, outcomes=(), controls=None):
        self.repo.save_monitor(Monitor("m1", "d1", "https://site.example/"))
        self.transport, self.events = Transport(outcomes), Events()
        return MonitorEngine(self.repo, self.dns, self.transport, controls or Controls(), self.events, self.clock)

    def test_http_200_404_500(self):
        for code, state in ((200, "ONLINE"), (404, "OFFLINE"), (500, "OFFLINE")):
            self.repo = Repository(); engine = self.engine([(code, {}, 2)])
            self.assertEqual(engine.run_once()[0].state, state)

    def test_timeout_and_dns_failure(self):
        engine = self.engine([TimeoutError()]); self.assertEqual(engine.run_once()[0].error, "timeout")
        self.repo = Repository(); self.dns.addresses["site.example"] = []
        engine = self.engine(); self.assertEqual(engine.run_once()[0].state, "UNKNOWN")

    def test_unexpected_transport_failure_is_persisted_as_diagnostic_probe_result(self):
        engine = self.engine([RuntimeError("synthetic transport adapter failure")])
        result = engine.run_once()[0]
        self.assertEqual((result.state, result.error), ("OFFLINE", "transport_error"))
        self.assertEqual(self.repo.results("m1")[-1], result)

    def test_observability_controls_resolve_concurrently(self):
        barrier = Barrier(3)

        class ConcurrentDNS:
            def resolve_with_timeout(self, _host, _port, _timeout):
                barrier.wait(timeout=1)
                return ("93.184.216.34",)
            def resolve(self, host, port): return self.resolve_with_timeout(host, port, 3)

        targets = {"a": "https://a.example/health", "b": "https://b.example/health",
                   "c": "https://c.example/health"}
        result = ControlTargetsObservability(ConcurrentDNS(), Transport(), targets).check_controls()
        self.assertEqual(result, {"a": True, "b": True, "c": True})

    def test_dns_tls_errors_and_redirect_ssrf(self):
        engine = self.engine([socket.gaierror("dns")])
        self.assertEqual(engine.run_once()[0].error, "dns_error")
        self.repo = Repository(); engine = self.engine([ssl.SSLError("tls")])
        self.assertEqual(engine.run_once()[0].error, "tls_error")
        self.repo = Repository(); self.dns.addresses["private.example"] = ["10.1.2.3"]
        engine = self.engine([(302, {"Location": "http://private.example/"}, 0)])
        self.assertEqual(engine.run_once()[0].state, "UNKNOWN")

    def test_two_failures_open_one_incident_two_successes_recover(self):
        engine = self.engine([(500, {}, 1), (500, {}, 1), (200, {}, 1), (200, {}, 1)])
        states = [engine.run_once()[0].state for _ in range(4)]
        self.assertEqual(states, ["OFFLINE", "OFFLINE", "ONLINE", "ONLINE"])
        self.assertEqual([e[0] for e in self.events.rows],
                         ["domain_watcher.incident.opened", "domain_watcher.incident.recovered"])

    def test_incident_events_include_tenant_resource_times_and_duration(self):
        now = self.clock.now()
        self.repo.save_domain(Domain("d1", "site.example", "acct1", False, True, now, now))
        self.repo.set_state("resource-domain:d1", {
            "resource_id": "res-domain-1", "service_id": "svc-domain-watcher-1"})
        engine = self.engine([(500, {}, 1), (500, {}, 1), (200, {}, 1), (200, {}, 1)])
        engine.run_once()
        self.assertIsNone(self.repo.get_state("incident:m1")["incident_id"])
        self.assertFalse(any(event[0] == "domain_watcher.incident.opened" for event in self.events.rows))
        engine.run_once()
        opened = self.events.rows[0]
        self.assertEqual(opened[0], "domain_watcher.incident.opened")
        self.assertEqual(opened[1]["severity"], "critical")
        self.assertEqual(opened[1]["account_id"], "acct1")
        self.assertEqual(opened[1]["service_id"], "svc-domain-watcher-1")
        self.assertEqual(opened[1]["domain_id"], "d1")
        self.assertEqual(opened[1]["resource_id"], "res-domain-1")
        self.assertEqual(opened[1]["status_code"], 500)
        self.assertEqual(opened[1]["occurred_at"], now.isoformat())
        self.clock.value += timedelta(seconds=90)
        engine.run_once(); engine.run_once()
        recovered = self.events.rows[1]
        self.assertEqual(recovered[0], "domain_watcher.incident.recovered")
        self.assertEqual(recovered[1]["incident_id"], opened[1]["incident_id"])
        self.assertEqual(recovered[1]["severity"], "info")
        self.assertEqual(recovered[1]["duration_seconds"], 90)
        self.assertEqual(recovered[1]["recovered_at"], recovered[1]["occurred_at"])
        self.assertEqual([row[2] for row in self.events.rows],
                         [opened[1]["incident_id"] + ":opened",
                          opened[1]["incident_id"] + ":recovered"])

    def test_concurrent_workers_open_one_incident(self):
        engine = self.engine([(500, {}, 1), (500, {}, 1)])
        with ThreadPoolExecutor(max_workers=2) as workers:
            list(workers.map(lambda _i: engine.run_once(), range(2)))
        opened = [e for e in self.events.rows if e[0] == "domain_watcher.incident.opened"]
        self.assertEqual(len(opened), 1)

    def test_observer_outage_marks_unknown_without_incident(self):
        engine = self.engine([(500, {}, 1)], Controls({"a": False, "b": False, "c": False}))
        self.assertEqual(engine.run_once()[0].state, "UNKNOWN")
        self.assertFalse(any(e[0] == "domain_watcher.incident.opened" for e in self.events.rows))
        self.assertEqual(self.transport.calls, 0)

    def test_unknown_event_has_idempotency_key_valid_for_core_publisher(self):
        self.repo.save_domain(Domain("d1", "site.example", "acct1", False, True,
                                     self.clock.now(), self.clock.now()))
        self.repo.save_monitor(Monitor("m1", "d1", "https://site.example/"))
        self.repo.set_state("incident:m1", {"state": "ONLINE", "failures": 0,
                                             "successes": 2, "incident_id": None})
        engine = self.engine([], Controls({"a": False, "b": False, "c": False}))
        engine.run_once()
        event = self.events.rows[0]
        self.assertEqual(event[0], "domain_watcher.monitor.unknown")
        self.assertNotIn("+", event[2])
        self.assertIn("account_id", event[1])

    def test_observability_majority_two_of_three_allows_probe(self):
        engine = self.engine([(200, {}, 1)], Controls({"a": True, "b": True, "c": False}))
        self.assertEqual(engine.run_once()[0].state, "ONLINE")
        self.assertEqual(self.transport.calls, 1)
        self.assertEqual(sum(engine.last_controls.values()), 2)

    def test_observability_below_majority_keeps_target_unknown(self):
        engine = self.engine([(500, {}, 1)], Controls({"a": True, "b": False, "c": False}))
        self.assertEqual(engine.run_once()[0].state, "UNKNOWN")
        self.assertEqual(self.transport.calls, 0)

    def test_unknown_recovery_has_no_fabricated_incident_duration(self):
        engine = self.engine([(200, {}, 1), (200, {}, 1)], Controls({"a": False, "b": False, "c": False}))
        self.assertEqual(engine.run_once()[0].state, "UNKNOWN")
        engine.observability = Controls()
        engine.run_once()
        self.assertEqual(self.repo.get_state("incident:m1")["state"], "UNKNOWN")
        engine.run_once()
        self.assertEqual(self.repo.get_state("incident:m1")["state"], "ONLINE")
        self.assertIsNone(self.repo.get_state("incident:m1").get("incident_id"))
        self.assertTrue(any(row[0] == "domain_watcher.monitor.restored" for row in self.events.rows))

    def test_unknown_after_incident_recovers_without_claiming_duration(self):
        engine = self.engine([(500, {}, 1), (500, {}, 1), (200, {}, 1), (200, {}, 1)])
        engine.run_once(); engine.run_once()
        engine.observability = Controls({"a": False, "b": False, "c": False})
        self.assertEqual(engine.run_once()[0].state, "UNKNOWN")
        engine.observability = Controls()
        engine.run_once()
        self.assertEqual(self.repo.get_state("incident:m1")["state"], "UNKNOWN")
        engine.run_once()
        self.assertEqual(self.repo.get_state("incident:m1")["state"], "ONLINE")
        state = self.repo.get_state("incident:m1")
        self.assertIsNone(state["incident_id"])
        recovery = next(row for row in self.events.rows if row[0] == "domain_watcher.incident.recovered")
        self.assertFalse(recovery[1]["duration_available"])

    def test_partial_control_outage_still_observes(self):
        engine = self.engine([(200, {}, 1)], Controls({"a": True, "b": False, "c": True}))
        self.assertEqual(engine.run_once()[0].state, "ONLINE")

    def test_configured_control_targets_require_distinct_hosts_and_report_partial_loss(self):
        targets = {"control-a": "https://a.example/health",
                   "control-b": "https://b.example/health",
                   "control-c": "https://c.example/health"}
        controls = ControlTargetsObservability(self.dns,
            Transport([(204, {}, 0), TimeoutError(), (503, {}, 0)]), targets)
        self.assertEqual(controls.check_controls(),
                         {"control-a": True, "control-b": False, "control-c": True})
        with self.assertRaises(ValueError):
            ControlTargetsObservability(self.dns, Transport(),
                {"one": "https://same.example/", "two": "https://same.example/x",
                 "three": "https://other.example/"})
        with self.assertRaises(ValueError):
            ControlTargetsObservability(self.dns, Transport(),
                {"one": "http://a.example/", "two": "https://b.example/",
                 "three": "https://c.example/"})
        with self.assertRaises(ValueError):
            ControlTargetsObservability(self.dns, Transport(),
                {"one": "https://a.example/", "two": "https://b.example/"})

    def test_control_targets_load_from_official_plugin_settings_and_fail_closed(self):
        values = {
            "domain-watcher.control_target_a": "https://control-a.example/",
            "domain-watcher.control_target_b": "https://control-b.example/",
            "domain-watcher.control_target_c": "https://control-c.example/",
            "domain-watcher.control_timeout_seconds": 2,
        }
        transport = Transport([(204, {}, 0), (200, {}, 0), (503, {}, 0)])
        observability = SettingsControlTargetsObservability(
            self.dns, transport,
            SimpleNamespace(get=values.get))
        self.assertEqual(observability.check_controls(),
                         {"control-a": True, "control-b": True, "control-c": True})
        self.assertEqual(transport.timeouts, [2, 2, 2])
        del values["domain-watcher.control_target_c"]
        self.assertEqual(observability.check_controls(), {})

    def test_disabled_monitor_is_paused(self):
        self.repo.save_monitor(Monitor("m1", "d1", "https://site.example/", enabled=False))
        engine = MonitorEngine(self.repo, self.dns, Transport(), Controls(), Events(), self.clock)
        self.assertEqual(engine.run_once()[0].state, "PAUSED")
        self.assertEqual(self.repo.get_state("incident:m1")["state"], "PAUSED")

    def test_ssrf_blocks_private_ipv4_ipv6_and_ports(self):
        for address in ("127.0.0.1", "10.0.0.1", "::1", "169.254.1.1"):
            with self.assertRaises(UnsafeTarget): public_addresses([address])
        with self.assertRaises(UnsafeTarget): validate_url("http://site.example:8080/")

    def test_preferences_admin_suppression_wins(self):
        prefs = NotificationPreferences(self.repo)
        prefs.set_admin_suppressed("m1", True); prefs.set_user_enabled("u1", "m1", True)
        self.assertFalse(prefs.should_notify("u1", "m1"))
        prefs.set_admin_suppressed("m1", False); self.assertTrue(prefs.should_notify("u1", "m1"))

    def test_maintenance_half_open_timezone_aware(self):
        start, end = self.clock.now(), self.clock.now() + timedelta(hours=1)
        self.assertTrue(in_maintenance(start, start, end)); self.assertFalse(in_maintenance(end, start, end))
        with self.assertRaises(ValueError): in_maintenance(start.replace(tzinfo=None), start, end)

    def test_maintenance_marks_incident_events_suppressed_but_records_incident(self):
        d = self.service.add_admin("site.example", "acct1")
        self.repo.save_monitor(Monitor("m1", d.id, "https://site.example/"))
        maintenance = MaintenanceService(self.repo)
        maintenance.create("m1", self.clock.now(), self.clock.now() + timedelta(hours=1))
        engine = MonitorEngine(self.repo, self.dns,
            Transport([(500, {}, 1), (500, {}, 1)]), Controls(), Events(), self.clock, maintenance)
        engine.run_once(); engine.run_once()
        incident = engine.events.rows[0]
        self.assertEqual(incident[0], "domain_watcher.incident.opened")
        self.assertTrue(incident[1]["notifications_suppressed"])
        self.assertEqual(self.repo.get_state("incident:m1")["state"], "OFFLINE")

    def test_admin_suppression_marks_events_without_stopping_monitoring(self):
        d = self.service.add_admin("site.example", "acct1")
        self.repo.save_monitor(Monitor("m1", d.id, "https://site.example/"))
        prefs = NotificationPreferences(self.repo)
        prefs.set_admin_suppressed("m1", True)
        engine = MonitorEngine(self.repo, self.dns,
            Transport([(500, {}, 1), (500, {}, 1)]), Controls(), Events(), self.clock,
            admin_notifications_suppressed=lambda monitor_id, domain_id: bool(
                (self.repo.get_state("notify-admin:" + monitor_id) or {}).get("suppressed")
                or (self.repo.get_state("notify-admin:" + domain_id) or {}).get("suppressed")))
        engine.run_once(); engine.run_once()
        event = next(row for row in engine.events.rows
                     if row[0] == "domain_watcher.incident.opened")
        self.assertTrue(event[1]["notifications_suppressed"])
        self.assertEqual(self.repo.get_state("incident:m1")["state"], "OFFLINE")

    def test_admin_preference_store_failure_suppresses_events_but_keeps_probe(self):
        d = self.service.add_admin("site.example", "acct1")
        self.repo.save_monitor(Monitor("m1", d.id, "https://site.example/"))
        engine = MonitorEngine(self.repo, self.dns,
            Transport([(500, {}, 1), (500, {}, 1)]), Controls(), Events(), self.clock,
            admin_notifications_suppressed=lambda *_args: (_ for _ in ()).throw(
                RuntimeError("synthetic preference store outage")))
        engine.run_once(); engine.run_once()
        self.assertEqual(self.repo.get_state("incident:m1")["state"], "OFFLINE")
        event = next(row for row in engine.events.rows
                     if row[0] == "domain_watcher.incident.opened")
        self.assertTrue(event[1]["notifications_suppressed"])

    def test_manifest_declares_only_supported_notification_policies(self):
        import json
        from pathlib import Path
        package = Path(__file__).parents[1] / "domain_watcher"
        manifest = json.loads((package / "manifest.json").read_text(encoding="utf-8"))
        project = (package / "pyproject.toml").read_text(encoding="utf-8")
        self.assertEqual(manifest["version"], "0.2.9")
        self.assertIn(f'version = "{manifest["version"]}"', project)
        navigation = {entry["key"]: entry for entry in manifest["navigation"]}
        self.assertEqual(navigation["domain-watcher.home"]["path"], "/domain-watcher/")
        self.assertEqual(navigation["domain-watcher.home"]["permission"], "domain-watcher:view")
        self.assertEqual(navigation["domain-watcher.home"].get("roles", []), [])
        policies = {item["event"]: item for item in manifest["notification_events"]}
        self.assertEqual(set(policies), set(manifest["events"]))
        self.assertEqual(set(policies), {
            "domain_watcher.incident.opened", "domain_watcher.incident.recovered",
            "domain_watcher.monitor.unknown", "domain_watcher.monitor.restored"})
        self.assertTrue(all(item["channels"] == ["in_app"] for item in policies.values()))
        self.assertTrue(all(item["permission"] == "domain-watcher:view"
                            and item["service_key"] == "domain-watcher.domains"
                            and item["suppression_field"] == "notifications_suppressed"
                            and item["resource_field"] == "resource_id"
                            for item in policies.values()))

    def test_event_sink_failure_does_not_lose_incident_and_retries(self):
        class FailOnce(Events):
            def __init__(self): super().__init__(); self.fail = True
            def emit(self, event_type, payload, idempotency_key):
                if self.fail: self.fail = False; raise RuntimeError("outbox unavailable")
                return super().emit(event_type, payload, idempotency_key)

        self.repo.save_monitor(Monitor("m1", "d1", "https://site.example/"))
        self.events = FailOnce()
        engine = MonitorEngine(self.repo, self.dns, Transport([(500, {}, 1), (500, {}, 1)]),
                               Controls(), self.events, self.clock)
        engine.run_once(); engine.run_once(); engine.run_once()
        self.assertEqual(self.repo.get_state("incident:m1")["state"], "OFFLINE")
        self.assertEqual(len(self.events.rows), 1)
        self.assertEqual(self.events.rows[0][0], "domain_watcher.incident.opened")
        self.assertEqual(self.repo.get_state("incident:m1")["pending_events"], [])

    def test_structured_incident_stays_pending_without_delivery_service(self):
        self.repo.save_monitor(Monitor("m1", "d1", "https://site.example/"))
        engine = MonitorEngine(self.repo, self.dns, Transport([(500, {}, 1), (500, {}, 1)]),
                               Controls(), None, self.clock)
        engine.run_once(); engine.run_once()
        state = self.repo.get_state("incident:m1")
        self.assertEqual(state["state"], "OFFLINE")
        self.assertEqual(state["pending_events"][0]["event_type"], "domain_watcher.incident.opened")

    def test_sdk_registration_uses_only_v1_plugin_context_surface(self):
        from core.contracts import CoreConfig
        from core.plugins import PluginContext
        from domain_watcher.plugin import DomainWatcherPlugin
        from domain_watcher_fakes import ResourceRegistry
        from flask import Flask

        class Scheduler:
            def __init__(self): self.job = None
            def register_periodic(self, name, interval, callback): self.job = (name, interval, callback)

        scheduler = Scheduler()
        accounts = AccountDirectory()
        accounts.set_service("acct1", "domain-watcher", "domain-watcher.domains")
        resources = ResourceRegistry()
        resources.allow_service("acct1", "domain-watcher.domains")
        core_events = Events()
        bundle = {"repository": self.repo,
                  "dns": self.dns, "transport": Transport([(500, {}, 1), (500, {}, 1), (500, {}, 1)]),
                  "observability": Controls(), "clock": self.clock,
                  "scheduler": scheduler, "account_directory": accounts}
        services = type("Services", (), {"plugin_ports": {"domain-watcher": bundle},
            "identity": type("IdentityPort", (), {"current_identity": lambda _self:
                type("Identity", (), {"authenticated": True, "role": "superadmin",
                                        "account_id": None, "subject_id": "admin-test"})()})(),
            "authorization": object()})()
        services.resources = resources
        services.audit = type("Audit", (), {
            "emit": staticmethod(lambda *_a, **_kw: None),
            "emit_log": staticmethod(lambda *_a, **_kw: True),
        })()
        stage = type("Stage", (), {"blueprints": [], "menus": [], "permissions": []})()
        context = PluginContext("domain-watcher", services, CoreConfig(), stage)
        # Current notification-dispatcher SDK scopes this official publisher
        # on PluginContext. The local base-v1 fixture predates that extension.
        context.events = core_events
        plugin = DomainWatcherPlugin(); plugin.register(context); plugin.initialize(context)
        self.assertIn("domain-watcher:admin", stage.permissions)
        self.assertFalse(any("hosting" in permission for permission in stage.permissions))
        self.assertEqual(stage.menus[0]["label"]["en"], "Domainer — Domains")
        self.assertEqual(scheduler.job[:2], ("domain-watcher.probe", 60))
        app = Flask("domain-watcher-test")
        app.secret_key = "test-only"
        app.jinja_env.globals["core_csrf_token"] = lambda: "c" * 43
        app.context_processor(lambda: {"dashboard_shell_tools": [{
            "path": "/domain-watcher/", "name": ("Domínios e monitorização", "Domains and monitoring"),
            "description": ("Monitorização de domínios", "Domain monitoring"),
            "category": ("Extensões", "Extensions")}]})
        blueprint, options, _permission, _policies = stage.blueprints[0]
        app.register_blueprint(blueprint, **options)
        client = app.test_client()
        response = client.get("/domain-watcher/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Domínios e monitorização", response.get_data(as_text=True))
        body = response.get_data(as_text=True)
        self.assertIn("core_csrf_token", app.jinja_env.globals)
        self.assertIn('name="csrf_token" value="' + "c" * 43, body)
        self.assertIn("/dashboard/admin/plugins/domain-watcher/settings", body)
        self.assertIn('name="domain"', body)
        self.assertIn('name="account_id"', body)
        self.assertIn("Adicionar domínio de demonstração", body)
        self.assertIn("Resource Registry", body)
        self.assertIn('name="csrf_token"', body)
        self.assertEqual(body.count('class="command-search"'), 1)
        self.assertEqual(body.count('class="dock"'), 1)
        self.assertIn('id="command-input"', body)
        self.assertIn('href="/domain-watcher/"', body)
        self.assertIn('src="/dashboard/preferences.js"', body)
        self.assertIn(".dw-content section", body)
        self.assertNotIn(":root{", body)
        self.assertNotIn("Os adapters de monitorização ou o scheduler ainda não estão operacionais.", body)
        self.clock.value = datetime.now(timezone.utc)
        self.assertEqual(scheduler.job[2]()[0:], ())
        status = client.get("/domain-watcher/?format=json").json["status"]
        self.assertTrue(status["worker_available"], self.repo.get_state("worker:probe"))
        self.assertTrue(status["scheduler_active"])
        self.assertFalse(status["fully_operational"])
        self.assertEqual(status["monitor_count"], 0)
        event_domain = self.service.add_admin("events.example", "acct1")
        MonitorService(self.repo).create(event_domain.id, "https://site.example/")
        scheduler.job[2](); scheduler.job[2](); scheduler.job[2]()
        incident_events = [row for row in core_events.rows
                           if row[0] == "domain_watcher.incident.opened"]
        self.assertEqual(len(incident_events), 1)
        self.assertEqual(incident_events[0][1]["account_id"], "acct1")
        self.assertEqual(incident_events[0][1]["service_id"], "domain-watcher.domains")
        self.assertEqual(incident_events[0][2], incident_events[0][1]["incident_id"] + ":opened")
        history_domain = self.service.add_admin("history.example", "acct1")
        history_monitor = MonitorService(self.repo).create(history_domain.id,
            "https://site.example/status/200")
        checked = self.clock.now()
        self.repo.append_result(ProbeResult(history_monitor.id, checked, "ONLINE", 200, 42))
        self.repo.set_state("incident:" + history_monitor.id, {
            "state": "ONLINE", "failures": 0, "successes": 2, "incident_id": None,
            "opened_at": "2026-11-15T06:00:00+00:00", "recovered_at": "2026-11-15T06:02:00+00:00",
            "last_incident": {"incident_id": "inc-test-1", "opened_at": "2026-11-15T06:00:00+00:00",
                "recovered_at": "2026-11-15T06:02:00+00:00", "duration_seconds": 120},
            "transitions": []})
        html_history = client.get("/domain-watcher/monitors/" + history_monitor.id + "/history",
                                  headers={"Accept": "text/html"})
        self.assertEqual(html_history.status_code, 200)
        self.assertIn("Histórico do monitor", html_history.get_data(as_text=True))
        self.assertIn("inc-test-1", html_history.get_data(as_text=True))
        history_body = html_history.get_data(as_text=True)
        self.assertEqual(history_body.count('class="command-search"'), 1)
        self.assertEqual(history_body.count('class="dock"'), 1)
        self.assertIn('class="dw-content"', history_body)
        context.services.identity.current_identity = lambda: type("Identity", (), {
            "authenticated": True, "role": "client", "account_id": None,
            "subject_id": "synthetic-client"})()
        context.services.client_context = lambda: type("ClientContext", (), {
            "access_account_id": "acct1"})()
        client_dashboard = client.get("/domain-watcher/")
        self.assertEqual(client_dashboard.status_code, 200)
        self.assertIn("/dashboard/notifications/preferences",
                      client_dashboard.get_data(as_text=True))
        disabled_by_client = client.post("/domain-watcher/preferences/" + history_monitor.id,
                                         json={"enabled": False})
        self.assertEqual(disabled_by_client.status_code, 409)
        self.assertEqual(disabled_by_client.json["error"],
                         "use_atlas_notification_preferences")
        self.assertIn("120 s", html_history.get_data(as_text=True))
        json_history = client.get("/domain-watcher/monitors/" + history_monitor.id + "/history?format=json")
        self.assertEqual(json_history.status_code, 200)
        self.assertEqual(json_history.json["incident"]["incident_id"], "inc-test-1")
        context.services.identity.current_identity = lambda: type("Identity", (), {
            "authenticated": True, "role": "superadmin", "account_id": None,
            "subject_id": "admin-test"})()
        # An unassigned admin domain remains monitorable when the host has no
        # account with the plugin service active; it must not be falsely shown
        # as publishable in the Resource Registry.
        accounts.service_map.pop(("acct1", "domain-watcher"), None)
        unassigned_body = client.get("/domain-watcher/").get_data(as_text=True)
        self.assertIn('name="account_id"', unassigned_body)
        self.assertIn('<option value="">Sem associação</option>', unassigned_body)
        self.assertIn("Nenhuma conta tem um serviço Domain Watcher ativo", unassigned_body)
        self.assertIn("não será publicado no Resource Registry", unassigned_body)
        # New administrative endpoints remain protected by their declared SDK policies.
        policies = stage.blueprints[0][3]
        self.assertEqual(policies["admin_edit_domain"], {"POST": "domain-watcher:admin"})
        self.assertEqual(policies["edit_monitor"], {"POST": "domain-watcher:manage"})

    def test_domain_resource_uses_registry_v1_and_is_independent_of_servers(self):
        from core.contracts import CoreConfig
        from domain_watcher.plugin import DomainWatcherPlugin
        from domain_watcher_fakes import ResourceRegistry

        resources = ResourceRegistry()
        accounts = AccountDirectory()
        accounts.set_service("acct1", "domain-watcher", "domain-watcher.domains")
        context_services = type("Services", (), {
            "plugin_ports": {"domain-watcher": {"domain_repository": self.repo,
                "account_directory": accounts,
                "dns": self.dns, "monitor_repository": self.repo,
                "transport": Transport(), "observability": Controls(),
                "clock": self.clock}},
            "resources": resources,
            "identity": type("IdentityPort", (), {"current_identity": lambda _self:
                type("Identity", (), {"authenticated": True, "role": "superadmin",
                    "account_id": None, "subject_id": "admin-test"})()})(),
            "authorization": object(), "audit": type("Audit", (), {
                "emit": staticmethod(lambda *_a, **_kw: None),
                "emit_log": staticmethod(lambda *_a, **_kw: True)})()})()
        stage = type("Stage", (), {"blueprints": [], "menus": [], "permissions": []})()
        context = type("PluginContextV1", (), {
            "name": "domain-watcher", "services": context_services,
            "resources": resources, "config": CoreConfig().for_plugin("domain-watcher"),
            "add_blueprint": lambda self, bp, **kwargs: stage.blueprints.append(
                (bp, {k: v for k, v in kwargs.items() if k not in {"policies", "permission"}},
                 kwargs.get("permission"), kwargs.get("policies", {})),
            ),
            "add_permission": lambda self, perm: stage.permissions.append(perm),
            "add_menu_item": lambda self, item: stage.menus.append(item),
        })()
        plugin = DomainWatcherPlugin(); plugin.register(context)
        client = __import__("flask").Flask("resource-registry-shape")
        blueprint, options, _permission, _policies = stage.blueprints[0]
        client.register_blueprint(blueprint, **options)
        test_client = client.test_client()
        accounts.set_service("acct1", "domain-watcher", "domain-watcher.domains")
        resources.allow_service("acct1", "domain-watcher.domains")
        domain_response = test_client.post("/domain-watcher/admin/domains",
            json={"domain": "registry.example", "account_id": "acct1",
                  "service_id": "forged-service"})
        self.assertEqual(domain_response.status_code, 201)
        self.assertNotIn("service_id", domain_response.json)
        # The deployment may omit Servers entirely; Domain Watcher still serves domains.
        domain_id = domain_response.json["id"]
        self.assertEqual(test_client.post("/domain-watcher/admin/domains/" + domain_id + "/archive").status_code, 200)
        self.assertTrue(any(call[0] == "register" and call[3] == "domain"
                            for call in resources.calls))
        domain_register = next(call for call in resources.calls
                               if call[0] == "register" and call[3] == "domain")
        self.assertEqual(domain_register[1:3], ("acct1", "domain-watcher.domains"))
        self.assertFalse(any(call[3] == "domain-watcher.hosting" for call in resources.calls
                             if call[0] == "register"))
        self.assertFalse(any("/admin/hosting" in rule.rule or "/hosting-servers" in rule.rule
                             for rule in client.url_map.iter_rules()))

    def test_registry_relation_associates_domain_to_existing_hosting_without_owning_it(self):
        from core.contracts import CoreConfig
        from domain_watcher.plugin import DomainWatcherPlugin
        from domain_watcher_fakes import ResourceRegistry
        from flask import Flask

        resources = ResourceRegistry()
        accounts = AccountDirectory()
        accounts.set_service("acct1", "domain-watcher", "domain-watcher.domains")
        resources.allow_service("acct1", "domain-watcher.domains")
        resources.allow_service("acct1", "servers.hosting", "servers")
        host = resources.register("acct1", "servers.hosting", "hosting", "host-1", {"name": "Test"})
        services = type("Services", (), {
            "plugin_ports": {"domain-watcher": {"domain_repository": self.repo,
                "account_directory": accounts, "dns": self.dns, "monitor_repository": self.repo,
                "transport": Transport(), "observability": Controls(),
                "clock": self.clock}}, "resources": resources,
            "identity": type("IdentityPort", (), {"current_identity": lambda _self:
                type("Identity", (), {"authenticated": True, "role": "superadmin",
                    "account_id": None, "subject_id": "admin-test"})()})(),
            "authorization": object(),
            "audit": type("Audit", (), {"emit": staticmethod(lambda *_a, **_kw: None),
                "emit_log": staticmethod(lambda *_a, **_kw: True)})(),
        })()
        stage = type("Stage", (), {"blueprints": [], "menus": [], "permissions": []})()
        context = type("Context", (), {"name": "domain-watcher", "services": services,
            "resources": resources, "config": CoreConfig().for_plugin("domain-watcher"),
            "add_blueprint": lambda self, bp, **kwargs: stage.blueprints.append(
                (bp, {k: v for k, v in kwargs.items() if k not in {"policies", "permission"}},
                 kwargs.get("permission"), kwargs.get("policies", {}))),
            "add_permission": lambda self, perm: stage.permissions.append(perm),
            "add_menu_item": lambda self, item: stage.menus.append(item)})()
        DomainWatcherPlugin().register(context)
        app = Flask("domain-hosting-relation")
        blueprint, options, _, _ = stage.blueprints[0]
        app.register_blueprint(blueprint, **options)
        client = app.test_client()
        created = client.post("/domain-watcher/admin/domains", json={
            "domain": "relation.example", "account_id": "acct1"})
        self.assertEqual(created.status_code, 201)
        from dataclasses import replace
        domain = self.repo.get_domain(created.json["id"])
        self.repo.save_domain(replace(domain, verified=True))
        self.assertTrue(self.repo.get_domain(created.json["id"]).verified)
        response = client.post("/domain-watcher/domains/" + created.json["id"] + "/hosting",
                               json={"resource_id": host.id})
        self.assertEqual(response.status_code, 200, (response.json, resources.calls))
        self.assertEqual(response.json["resource_id"], host.id)
        self.assertEqual(resources.relations[response.json["relation_id"]].type,
                         "domain-watcher.domain.hosted_on")
        self.assertEqual(resources.rows[host.id].provider_id, "servers")
        self.assertEqual(resources.rows[host.id].service_id, "servers.hosting")
        listing = client.get("/domain-watcher/hosting-resources")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json["resources"][0]["id"], host.id)
        association = client.get("/domain-watcher/domains/" + domain.id + "/hosting")
        self.assertEqual(association.status_code, 200)
        self.assertEqual(association.json["resources"][0]["id"], host.id)
        removed = client.delete("/domain-watcher/domains/" + domain.id + "/hosting")
        self.assertEqual(removed.status_code, 200)
        self.assertEqual(client.get("/domain-watcher/domains/" + domain.id + "/hosting").json["resources"], [])

    def test_domain_watcher_manifest_and_real_core_registry_v1_composition(self):
        import json
        from dataclasses import replace
        from importlib.resources import files
        from pathlib import Path
        from core.contracts import CoreConfig
        from core.plugins import PluginContext
        from core.plugin_registry import manifest_from_mapping
        from test_core_resource_registry import ResourceRegistryTests, manifest
        from domain_watcher.plugin import DomainWatcherPlugin
        from flask import Flask

        raw = json.loads((Path(__file__).parents[1] / "domain_watcher" / "manifest.json").read_text())
        # This resource-registry integration fixture targets the legacy local
        # Core snapshot. The current action manifest is validated separately
        # against the MCP operations Core candidate.
        legacy_raw = {key: value for key, value in raw.items()
                      if key != "assistant_actions"}
        plugin_manifest = manifest_from_mapping(legacy_raw)
        self.assertEqual(plugin_manifest.resource_types[0]["id"], "domain")
        self.assertEqual(plugin_manifest.resource_relations[0]["id"],
                         "domain-watcher.domain.hosted_on")

        fixture = ResourceRegistryTests()
        fixture.setUp()
        try:
            fixture.active.update({"domain-watcher": True, "servers": True})
            registry = fixture.registry
            registry.synchronize_lifecycle(fixture.active)
            fixture.service_map.update({("acct_a", "domain-watcher-acct_a"): "domain-watcher",
                                        ("acct_a", "servers-acct_a"): "servers"})
            fixture.services["acct_a"].extend([
                {"id": "domain-watcher-acct_a", "status": "active", "catalog_status": "active",
                 "plugin_id": "domain-watcher"},
                {"id": "servers-acct_a", "status": "active", "catalog_status": "active",
                 "plugin_id": "servers"},
            ])
            hosting_manifest = manifest("servers", resource_types=({"id": "hosting",
                "version": "1.0.0", "metadata": {"label": "string"}},))
            hosting_view = registry.for_plugin("servers", hosting_manifest,
                identity=fixture.identity, client_context=fixture.client_context,
                authorization=fixture.auth, active_plugin=lambda name: fixture.active.get(name) is True)
            domain_view = registry.for_plugin("domain-watcher", plugin_manifest,
                readable_types=("domain", "hosting"),
                readable_relations=("domain-watcher.domain.hosted_on",),
                identity=fixture.identity, client_context=fixture.client_context,
                authorization=fixture.auth, active_plugin=lambda name: fixture.active.get(name) is True)
            fixture.allow("acct_a", "domain-watcher:manage")
            fixture.allow("acct_a", "domain-watcher:view")
            host = hosting_view.register("acct_a", "servers-acct_a", "hosting", "host-1",
                                         {"label": "controlled-test-host"})
            accounts = type("Accounts", (), {
                "exists": lambda _self, account: account == "acct_a",
                "service_id": lambda _self, account, _provider:
                    "domain-watcher-acct_a" if account == "acct_a" else None})()
            identity = type("Identity", (), {"current_identity": lambda _self:
                type("User", (), {"authenticated": True, "role": "superadmin",
                    "account_id": "acct_a", "subject_id": "admin-integration"})()})()
            services = type("Services", (), {"plugin_ports": {"domain-watcher": {
                "domain_repository": self.repo, "monitor_repository": self.repo,
                "account_directory": accounts, "dns": self.dns, "transport": Transport(),
                "observability": Controls(), "clock": self.clock}},
                "resources": domain_view, "identity": identity, "authorization": fixture.auth,
                "client_context": fixture.client_context,
                "audit": type("Audit", (), {"emit": staticmethod(lambda *_a, **_kw: None),
                    "emit_log": staticmethod(lambda *_a, **_kw: True)})()})()
            stage = type("Stage", (), {"blueprints": [], "menus": [], "permissions": [],
                                       "assistant_actions": {}})()
            context = PluginContext("domain-watcher", services, CoreConfig(), stage,
                                    manifest=plugin_manifest)
            DomainWatcherPlugin().register(context)
            app = Flask("domain-watcher-real-registry-v1")
            blueprint, options, _, _ = stage.blueprints[0]
            self.assertEqual(blueprint.root_path, str(files("domain_watcher")))
            app.register_blueprint(blueprint, **options)
            client = app.test_client()
            created = client.post("/domain-watcher/admin/domains", json={
                "domain": "core-registry.example", "account_id": "acct_a"})
            self.assertEqual(created.status_code, 201)
            domain = self.repo.get_domain(created.json["id"])
            self.repo.save_domain(replace(domain, verified=True))
            response = client.post("/domain-watcher/domains/" + domain.id + "/hosting",
                                   json={"resource_id": host.id})
            self.assertEqual(response.status_code, 200, response.json)
            self.assertEqual(response.json["resource_id"], host.id)
            removed = client.delete("/domain-watcher/domains/" + domain.id + "/hosting")
            self.assertEqual(removed.status_code, 200, removed.json)
            self.assertEqual([row.id for row in domain_view.related(
                domain_view.discover("domain", permission="domain-watcher:manage")[0].id,
                "domain-watcher.domain.hosted_on",
                permission="domain-watcher:manage")], [])
        finally:
            fixture.tearDown()


if __name__ == "__main__": unittest.main()
