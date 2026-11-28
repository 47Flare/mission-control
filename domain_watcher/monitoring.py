"""HTTP probe runner and incident state machine, independent of any scheduler."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import http.client
import socket
import ssl
from time import monotonic
from urllib.parse import urljoin, urlsplit

from .contracts import ProbeResult
from .security import UnsafeTarget, public_addresses, validate_url


class MonitorEngine:
    def __init__(self, repository, dns, transport, observability, events, clock, maintenance=None,
                 *, fail_threshold=2, recover_threshold=2, max_redirects=3,
                 max_response_bytes=65536, service_id_for_account=None,
                 admin_notifications_suppressed=None, audit=None):
        self.repo, self.dns, self.transport = repository, dns, transport
        self.observability, self.events, self.clock = observability, events, clock
        self.maintenance = maintenance
        self.service_id_for_account = service_id_for_account
        self.admin_notifications_suppressed = admin_notifications_suppressed
        self.audit = audit
        self.last_controls = {}
        self.fail_threshold, self.recover_threshold = fail_threshold, recover_threshold
        self.max_redirects, self.max_response_bytes = max_redirects, max_response_bytes

    def _probe(self, monitor):
        url = monitor.url
        start = monotonic()
        deadline = start + monitor.timeout_seconds
        for hop in range(self.max_redirects + 1):
            remaining = deadline - monotonic()
            if remaining <= 0:
                return None, int((monotonic()-start)*1000), "timeout"
            host, port = validate_url(url)
            try:
                resolve_bounded = getattr(self.dns, "resolve_with_timeout", None)
                if callable(resolve_bounded):
                    resolved = resolve_bounded(host, port, remaining)
                else:
                    resolved = self.dns.resolve(host, port)
                addresses = public_addresses(resolved)
            except UnsafeTarget:
                raise
            except (TimeoutError, socket.timeout):
                return None, int((monotonic()-start)*1000), "dns_timeout"
            except socket.gaierror:
                return None, int((monotonic()-start)*1000), "dns_error"
            except Exception:
                return None, int((monotonic()-start)*1000), "dns_error"
            remaining = deadline - monotonic()
            if remaining <= 0:
                return None, int((monotonic()-start)*1000), "timeout"
            try:
                code, headers, _size = self.transport.request(
                    url, addresses, remaining, self.max_response_bytes)
            except UnsafeTarget: raise
            except (TimeoutError, socket.timeout): return None, int((monotonic()-start)*1000), "timeout"
            except ssl.SSLError: return None, int((monotonic()-start)*1000), "tls_error"
            except socket.gaierror: return None, int((monotonic()-start)*1000), "dns_error"
            except OSError as exc: return None, int((monotonic()-start)*1000), "connection_error"
            except http.client.HTTPException: return None, int((monotonic()-start)*1000), "connection_error"
            except ValueError: return None, int((monotonic()-start)*1000), "response_too_large"
            except Exception: return None, int((monotonic()-start)*1000), "transport_error"
            if code not in (301, 302, 303, 307, 308):
                return code, int((monotonic()-start)*1000), None
            location = next((v for k, v in headers.items() if k.lower() == "location"), None)
            if not location: return code, int((monotonic()-start)*1000), None
            if hop >= self.max_redirects: return None, int((monotonic()-start)*1000), "redirect_limit"
            url = urljoin(url, location)
        return None, int((monotonic()-start)*1000), "redirect_limit"

    def run_once(self):
        # Retry durable events first, including events left by a previous process.
        self._flush_events_for_monitors()
        try:
            controls = self.observability.check_controls()
            if not isinstance(controls, dict): controls = {}
        except Exception:
            controls = {}
        # Three configured independent controls are required. Two healthy
        # controls permit observation; a tie or smaller set fails closed.
        self.last_controls = {str(key): value is True for key, value in controls.items()}
        healthy = sum(self.last_controls.values())
        observable = len(self.last_controls) == 3 and healthy >= 2
        outcomes = []
        for monitor in self.repo.list_monitors():
            if not monitor.enabled:
                result = ProbeResult(monitor.id, self.clock.now(), "PAUSED")
                with self.repo.transaction():
                    prior_state = dict(self.repo.get_state("incident:" + monitor.id) or {})
                    self.repo.append_result(result)
                    self._transition(monitor.id, "PAUSED", None, None, monitor.domain_id, flush=False)
                    current_state = dict(self.repo.get_state("incident:" + monitor.id) or {})
                self._record_audit(monitor, result, prior_state, current_state)
                outcomes.append(result)
                continue
            if not observable:
                result = ProbeResult(monitor.id, self.clock.now(), "UNKNOWN", error="observer_unhealthy")
                with self.repo.transaction():
                    prior_state = dict(self.repo.get_state("incident:" + monitor.id) or {})
                    self.repo.append_result(result)
                    self._transition(monitor.id, "UNKNOWN", None, None, monitor.domain_id, flush=False)
                    current_state = dict(self.repo.get_state("incident:" + monitor.id) or {})
                self._record_audit(monitor, result, prior_state, current_state)
                outcomes.append(result)
                continue
            try:
                code, latency, error = self._probe(monitor)
                ok = code is not None and monitor.accepted_status_min <= code <= monitor.accepted_status_max
                result = ProbeResult(monitor.id, self.clock.now(), "ONLINE" if ok else "OFFLINE",
                                     code, latency, error)
            except UnsafeTarget as exc:
                result = ProbeResult(monitor.id, self.clock.now(), "UNKNOWN", error="unsafe_target")
            with self.repo.transaction():
                self.repo.append_result(result)
                prior_state = dict(self.repo.get_state("incident:" + monitor.id) or {})
                self._transition(monitor.id, result.state, result.status_code, result.latency_ms,
                                 monitor.domain_id, flush=False)
                current_state = dict(self.repo.get_state("incident:" + monitor.id) or {})
            self._record_audit(monitor, result, prior_state, current_state)
            outcomes.append(result)
        self._flush_events_for_monitors()
        return tuple(outcomes)

    def _record_audit(self, monitor, result, prior, current):
        if self.audit is None:
            return
        try:
            if result.state == "OFFLINE" or (result.error and result.error != "observer_unhealthy"):
                self.audit.probe_failed(monitor.id, result)
            if prior.get("state", "UNKNOWN") != current.get("state", "UNKNOWN"):
                self.audit.state_changed(monitor.domain_id, current.get("state", "UNKNOWN"))
            previous_incident = prior.get("incident_id")
            current_incident = current.get("incident_id")
            if not previous_incident and current_incident:
                self.audit.incident_transition(opened=True, monitor_id=monitor.id,
                    incident_id=current_incident, status_code=result.status_code)
            elif previous_incident and not current_incident:
                incident = current.get("last_incident") or {}
                self.audit.incident_transition(opened=False, monitor_id=monitor.id,
                    incident_id=previous_incident,
                    duration_seconds=incident.get("duration_seconds"))
        except Exception:
            # Audit outages must not interrupt probes, result persistence or
            # the independent notification outbox.
            pass

    def _flush_events_for_monitors(self):
        if callable(getattr(self.repo, "pending_events", None)):
            self._flush_events(None)
            return
        for monitor in self.repo.list_monitors():
            self._flush_events("incident:" + monitor.id)

    def _transition(self, monitor_id, observed, status, latency, domain_id, *, flush=True):
        key = "incident:" + monitor_id
        # Repository transaction is the concurrency boundary. A production
        # adapter must implement it with row locking/CAS and durable outbox.
        with self.repo.transaction():
            state = dict(self.repo.get_state(key) or {"state": "UNKNOWN", "failures": 0,
                                                      "successes": 0, "incident_id": None,
                                                      "transitions": [], "pending_events": []})
            self._apply_transition(key, state, monitor_id, observed, status, latency, domain_id)
        if flush:
            self._flush_events(key)

    def _apply_transition(self, key, state, monitor_id, observed, status, latency, domain_id):
        prior = state["state"]
        now = self.clock.now()
        suppress = bool(self.maintenance and self.maintenance.suppresses(monitor_id, domain_id, now))
        if callable(self.admin_notifications_suppressed):
            try:
                admin_suppressed = self.admin_notifications_suppressed(monitor_id, domain_id)
                suppress = suppress or admin_suppressed is not False
            except Exception:
                # A preference-store fault must not stop probes or leak a muted event.
                suppress = True
        if observed == "PAUSED":
            state.update(state="PAUSED", failures=0, successes=0)
        elif observed == "UNKNOWN":
            state.update(state="UNKNOWN", failures=0, successes=0)
            if prior != "UNKNOWN":
                context = self._incident_event_context(
                    monitor_id, domain_id, None, now, "warning", suppress)
                self._queue(state, "domain_watcher.monitor.unknown",
                            context, f"{monitor_id}:unknown:{self._event_timestamp(now)}")
        elif observed == "OFFLINE":
            state["failures"] = int(state.get("failures", 0)) + 1
            state["successes"] = 0
            if prior != "OFFLINE" and state["failures"] >= self.fail_threshold:
                incident_id = state.get("incident_id")
                new_incident = incident_id is None
                incident_id = incident_id or __import__("uuid").uuid4().hex
                state.update(state="OFFLINE", incident_id=incident_id, opened_at=now.isoformat())
                if new_incident:
                    self._queue(state, "domain_watcher.incident.opened",
                        {**self._incident_event_context(monitor_id, domain_id, incident_id,
                                                        now, "critical", suppress),
                         "status_code": status, "latency_ms": latency}, incident_id + ":opened")
        else:
            state["successes"] = int(state.get("successes", 0)) + 1
            state["failures"] = 0
            if prior == "OFFLINE" and state["successes"] >= self.recover_threshold:
                incident_id = state.get("incident_id")
                opened_at = state.get("opened_at")
                duration_seconds = self._duration_seconds(opened_at, now)
                state.update(state="ONLINE", incident_id=None, recovered_at=now.isoformat())
                state["last_incident"] = {"incident_id": incident_id, "opened_at": opened_at,
                    "recovered_at": now.isoformat(), "duration_seconds": duration_seconds}
                self._queue(state, "domain_watcher.incident.recovered",
                    {**self._incident_event_context(monitor_id, domain_id, incident_id,
                                                    now, "info", suppress),
                     "opened_at": opened_at, "recovered_at": now.isoformat(),
                     "duration_seconds": duration_seconds},
                    str(incident_id) + ":recovered")
            elif prior == "UNKNOWN" and state["successes"] >= self.recover_threshold:
                incident_id = state.get("incident_id")
                state["state"] = "ONLINE"
                if incident_id:
                    opened_at = state.get("opened_at")
                    state.update(incident_id=None, recovered_at=now.isoformat())
                    state["last_incident"] = {"incident_id": incident_id, "opened_at": opened_at,
                        "recovered_at": now.isoformat(), "duration_seconds": None}
                    self._queue(state, "domain_watcher.incident.recovered",
                        {**self._incident_event_context(monitor_id, domain_id, incident_id,
                                                        now, "info", suppress),
                         "opened_at": opened_at, "recovered_at": now.isoformat(),
                         "duration_seconds": None, "duration_available": False},
                        str(incident_id) + ":recovered")
                else:
                    context = self._incident_event_context(
                        monitor_id, domain_id, None, now, "success", suppress)
                    self._queue(state, "domain_watcher.monitor.restored", context,
                                f"{monitor_id}:restored:{self._event_timestamp(now)}")
        transitions = list(state.get("transitions", []))
        if prior != state["state"]:
            transitions.append({"from": prior, "to": state["state"], "at": now.isoformat()})
        state["transitions"] = transitions
        self.repo.set_state(key, state)

    def _incident_event_context(self, monitor_id, domain_id, incident_id, occurred_at,
                                severity, notifications_suppressed):
        domain = self.repo.get_domain(domain_id)
        resource = self.repo.get_state("resource-domain:" + domain_id) or {}
        account_id = getattr(domain, "account_id", None)
        service_id = resource.get("service_id")
        if account_id and callable(self.service_id_for_account):
            try:
                service_id = service_id or self.service_id_for_account(account_id)
            except Exception:
                pass
        return {"monitor_id": monitor_id, "incident_id": incident_id,
                "domain_id": domain_id, "domain_name": getattr(domain, "name", None),
                "account_id": account_id, "service_id": service_id,
                "resource_id": resource.get("resource_id"),
                "occurred_at": occurred_at.isoformat(), "severity": severity,
                "notifications_suppressed": notifications_suppressed}

    @staticmethod
    def _event_timestamp(value):
        if value.tzinfo is None:
            raise ValueError("event timestamp must be timezone-aware")
        return value.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")

    @staticmethod
    def _duration_seconds(opened_at, recovered_at):
        if not opened_at:
            return None
        try:
            start = datetime.fromisoformat(opened_at)
            if start.tzinfo is None:
                return None
            return max(0.0, (recovered_at - start).total_seconds())
        except (TypeError, ValueError):
            return None

    def _queue(self, state, event_type, payload, idempotency_key):
        enqueue = getattr(self.repo, "enqueue_event", None)
        if callable(enqueue):
            enqueue(event_type, payload, idempotency_key)
            return
        pending = list(state.get("pending_events", []))
        if not any(item.get("idempotency_key") == idempotency_key for item in pending):
            pending.append({"event_type": event_type, "payload": dict(payload),
                            "idempotency_key": idempotency_key})
        state["pending_events"] = pending

    def _flush_events(self, key):
        if self.events is None:
            return
        pending = getattr(self.repo, "pending_events", None)
        if callable(pending):
            items = pending()
            durable_outbox = True
        elif key is not None:
            items = tuple((self.repo.get_state(key) or {}).get("pending_events", []))
            durable_outbox = False
        else:
            items, durable_outbox = (), False
        for item in items:
            try:
                self.events.emit(item["event_type"], item["payload"], item["idempotency_key"])
            except Exception:
                attempt = getattr(self.repo, "mark_event_attempt", None)
                if durable_outbox and callable(attempt):
                    attempt(item["idempotency_key"])
                if (self.audit is not None and int(item.get("attempts", 0) or 0) == 0
                        and callable(getattr(self.audit, "event_delivery_failed", None))):
                    self.audit.event_delivery_failed(item.get("event_type", ""))
                continue
            if durable_outbox:
                self.repo.acknowledge_event(item["idempotency_key"])
                continue
            with self.repo.transaction():
                current = dict(self.repo.get_state(key) or {})
                current["pending_events"] = [event for event in current.get("pending_events", [])
                                             if event.get("idempotency_key") != item["idempotency_key"]]
                self.repo.set_state(key, current)


class ControlTargetsObservability:
    """Tests configured, distinct external control targets without hard-coded vendors."""
    def __init__(self, dns, transport, targets, *, timeout_seconds=3):
        if not isinstance(targets, dict) or len(targets) != 3:
            raise ValueError("exactly three configured control targets are required")
        hosts = []
        for key, url in targets.items():
            if not isinstance(key, str) or not key or len(key) > 48:
                raise ValueError("control target identifiers must be short strings")
            hostname, _port = validate_url(url)
            if urlsplit(url).scheme != "https":
                raise ValueError("control targets must use HTTPS")
            if hostname in hosts:
                raise ValueError("control targets must use distinct hostnames")
            hosts.append(hostname)
        self.dns, self.transport, self.targets = dns, transport, dict(targets)
        self.timeout_seconds = min(max(float(timeout_seconds), 1.0), 5.0)

    def check_controls(self):
        with ThreadPoolExecutor(max_workers=3, thread_name_prefix="dw-observer") as workers:
            futures = {workers.submit(self._check_one, key, url): key
                       for key, url in self.targets.items()}
            results = {}
            for future, key in futures.items():
                try:
                    results[key] = future.result()
                except Exception:
                    results[key] = False
            return results

    def _check_one(self, key, url):
        try:
            hostname, port = validate_url(url)
            resolve_bounded = getattr(self.dns, "resolve_with_timeout", None)
            if callable(resolve_bounded):
                resolved = resolve_bounded(hostname, port, self.timeout_seconds)
            else:
                resolved = self.dns.resolve(hostname, port)
            addresses = public_addresses(resolved)
            # Receiving any valid HTTP response proves DNS, TCP and (for
            # HTTPS) TLS path; the app's own status is irrelevant here.
            self.transport.request(url, addresses, self.timeout_seconds, 1024)
            return True
        except Exception:
            return False


class SettingsControlTargetsObservability:
    """Load the three host-configured independent controls on each cycle."""
    def __init__(self, dns, transport, settings, *, timeout_seconds=3):
        self.dns, self.transport, self.settings = dns, transport, settings
        try:
            self.timeout_seconds = min(max(int(timeout_seconds), 1), 5)
        except (TypeError, ValueError):
            self.timeout_seconds = 3

    def check_controls(self):
        if self.settings is None or not callable(getattr(self.settings, "get", None)):
            return {}
        targets = {
            name: self.settings.get("domain-watcher.control_target_" + suffix)
            for name, suffix in (("control-a", "a"), ("control-b", "b"), ("control-c", "c"))
        }
        if any(not isinstance(url, str) or not url.strip() for url in targets.values()):
            return {}
        configured_timeout = self.settings.get("domain-watcher.control_timeout_seconds",
                                              self.timeout_seconds)
        try:
            return ControlTargetsObservability(self.dns, self.transport, targets,
                timeout_seconds=configured_timeout).check_controls()
        except (TypeError, ValueError):
            return {}


def in_maintenance(now: datetime, starts_at: datetime, ends_at: datetime) -> bool:
    """UTC-aware half-open maintenance interval [start, end)."""
    if now.tzinfo is None or starts_at.tzinfo is None or ends_at.tzinfo is None:
        raise ValueError("maintenance datetimes must be timezone-aware")
    return starts_at <= now < ends_at
