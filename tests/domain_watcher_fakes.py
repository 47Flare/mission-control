from contextlib import contextmanager
from datetime import datetime, timezone
from threading import RLock
import copy


class Clock:
    def __init__(self): self.value = datetime(2026, 1, 1, tzinfo=timezone.utc)
    def now(self): return self.value


class Repository:
    def __init__(self):
        self.domains, self.monitors, self.kv, self.history = {}, {}, {}, {}
        self.servers, self.assignments = {}, {}
        self.lock = RLock()
        self.fail_assignment_write = False
    def get_domain(self, key): return self.domains.get(key)
    def find_domain(self, name): return next((d for d in self.domains.values() if d.name == name), None)
    def save_domain(self, domain): self.domains[domain.id] = domain
    def list_domains(self, account_id=None):
        return tuple(d for d in self.domains.values() if account_id is None or d.account_id == account_id)
    def get_monitor(self, key): return self.monitors.get(key)
    def list_monitors(self): return tuple(self.monitors.values())
    def save_monitor(self, monitor): self.monitors[monitor.id] = monitor
    def append_result(self, result): self.history.setdefault(result.monitor_id, []).append(result)
    def results(self, monitor_id, limit=100): return tuple(self.history.get(monitor_id, [])[-limit:])
    def get_state(self, key): return self.kv.get(key)
    def set_state(self, key, value): self.kv[key] = dict(value)
    def get_server(self, key): return self.servers.get(key)
    def find_server(self, key): return next((server for server in self.servers.values()
                                             if server.key == key), None)
    def list_servers(self, include_archived=False):
        return tuple(server for server in self.servers.values()
                     if include_archived or server.administrative_state != "ARCHIVED")
    def save_server(self, server): self.servers[server.id] = server
    def list_assignments(self, assignment_type, resource_id=None):
        return tuple(row for row in self.assignments.values()
                     if row.assignment_type == assignment_type
                     and (resource_id is None or row.resource_id == resource_id))
    def save_assignment(self, row):
        if self.fail_assignment_write: raise RuntimeError("simulated storage failure")
        self.assignments[row.id] = row
    @contextmanager
    def transaction(self):
        with self.lock:
            snapshot = copy.deepcopy((self.domains, self.monitors, self.kv, self.history,
                                      self.servers, self.assignments))
            try: yield
            except Exception:
                (self.domains, self.monitors, self.kv, self.history,
                 self.servers, self.assignments) = snapshot
                raise


class DNS:
    def __init__(self): self.txt = {}; self.addresses = {"site.example": ["93.184.216.34"]}
    def txt_records(self, name): return self.txt.get(name, ())
    def resolve(self, hostname, port): return self.addresses.get(hostname, ["93.184.216.34"])


class Transport:
    def __init__(self, outcomes=()): self.outcomes = list(outcomes); self.calls = 0
    def request(self, url, addresses, timeout, max_bytes):
        self.calls += 1
        outcome = self.outcomes.pop(0) if self.outcomes else (200, {}, 0)
        if isinstance(outcome, Exception): raise outcome
        return outcome


class Controls:
    def __init__(self, values=None): self.values = values or {"a": True, "b": True, "c": True}
    def check_controls(self): return dict(self.values)


class Events:
    def __init__(self): self.rows = []; self.keys = set()
    def emit(self, event_type, payload, idempotency_key):
        if idempotency_key in self.keys: return
        self.keys.add(idempotency_key); self.rows.append((event_type, dict(payload), idempotency_key))


class AccountDirectory:
    def exists(self, account_id): return account_id in {"acct1", "acct2"}
