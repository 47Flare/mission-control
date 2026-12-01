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
        self.lock = RLock()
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
    @contextmanager
    def transaction(self):
        with self.lock:
            snapshot = copy.deepcopy((self.domains, self.monitors, self.kv, self.history))
            try: yield
            except Exception:
                (self.domains, self.monitors, self.kv, self.history) = snapshot
                raise


class DNS:
    def __init__(self): self.txt = {}; self.addresses = {"site.example": ["93.184.216.34"]}
    def txt_records(self, name): return self.txt.get(name, ())
    def resolve(self, hostname, port): return self.addresses.get(hostname, ["93.184.216.34"])


class Transport:
    def __init__(self, outcomes=()): self.outcomes = list(outcomes); self.calls = 0; self.timeouts = []
    def request(self, url, addresses, timeout, max_bytes):
        self.calls += 1
        self.timeouts.append(timeout)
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
    def __init__(self): self.service_map = {}
    def exists(self, account_id): return account_id in {"acct1", "acct2"}
    def list_active(self): return ({"id": "acct1", "name": "Demo one"},
                                  {"id": "acct2", "name": "Demo two"})
    def service_id(self, account_id, provider_id):
        return self.service_map.get((account_id, provider_id))
    def set_service(self, account_id, provider_id, service_id):
        self.service_map[(account_id, provider_id)] = service_id


class ResourceRegistry:
    """Conformance-shaped fake for Atlas ResourceRegistryView v1."""
    def __init__(self):
        from types import SimpleNamespace
        self.rows, self.relations = {}, {}
        self.service_accounts = set()
        self.service_providers = {}
        self.relation_types = {"domain-watcher.domain.hosted_on": ("domain", "hosting", "domain-watcher")}
        self.calls = []
        self._simple = SimpleNamespace

    def allow_service(self, account_id, service_id, provider_id="domain-watcher"):
        self.service_accounts.add((account_id, service_id))
        self.service_providers[(account_id, service_id)] = provider_id

    def register(self, account_id, service_id, resource_type, external_ref, metadata):
        if (account_id, service_id) not in self.service_accounts:
            raise PermissionError("service_not_owned_or_active")
        existing = next((item for item in self.rows.values()
                         if item.account_id == account_id and item.service_id == service_id
                         and item.type == resource_type and item.external_ref == external_ref
                         and item.status != "revoked"), None)
        if existing is not None:
            return self.update(existing.id, expected_revision=existing.revision,
                               metadata=metadata, status="active")
        resource_id = "res_" + str(len(self.rows) + 1)
        item = self._simple(id=resource_id, type=resource_type, account_id=account_id,
            provider_id=self.service_providers[(account_id, service_id)], service_id=service_id, status="active",
            metadata=dict(metadata), revision=1, external_ref=external_ref)
        self.rows[item.id] = item
        self.calls.append(("register", account_id, service_id, resource_type, external_ref))
        return item

    def update(self, resource_id, *, expected_revision, metadata=None, status=None, service_id=None):
        item = self.rows[resource_id]
        if item.revision != expected_revision: raise ValueError("revision_conflict")
        changed = self._simple(**vars(item))
        changed.metadata = dict(metadata) if metadata is not None else item.metadata
        changed.status = status or item.status
        changed.service_id = service_id or item.service_id
        changed.revision = item.revision + 1
        self.rows[resource_id] = changed
        self.calls.append(("update", resource_id, expected_revision))
        return changed

    def invalidate(self, resource_id, *, expected_revision):
        return self.update(resource_id, expected_revision=expected_revision, status="revoked")

    def get(self, resource_id, *, permission):
        self.calls.append(("get", resource_id, permission))
        item = self.rows.get(resource_id)
        return item if item and item.status == "active" else None

    def relate(self, source_id, relation_type, target_id):
        source, target = self.rows.get(source_id), self.rows.get(target_id)
        source_type, target_type, provider_id = self.relation_types.get(relation_type, (None, None, None))
        if (not source or not target or source.status != "active" or target.status != "active"
                or source.provider_id != provider_id or source.type != source_type
                or target.type != target_type or source.account_id != target.account_id
                or (target.account_id, target.service_id) not in self.service_accounts):
            raise PermissionError("resource_relation_not_authorized")
        relation_id = "rel_" + str(len(self.relations) + 1)
        row = self._simple(id=relation_id, type=relation_type, source_id=source_id,
                           target_id=target_id, account_id=self.rows[source_id].account_id,
                           provider_id="domain-watcher", revision=1)
        self.relations[relation_id] = row
        self.calls.append(("relate", source_id, relation_type, target_id))
        return row

    def unrelate(self, relation_id):
        self.calls.append(("unrelate", relation_id))
        self.relations.pop(relation_id, None)

    def related(self, resource_id, relation_type, *, permission):
        self.calls.append(("related", resource_id, relation_type, permission))
        return tuple(self.rows[row.target_id] for row in self.relations.values()
                     if row.source_id == resource_id and row.type == relation_type
                     and row.target_id in self.rows)

    def discover(self, resource_type, *, permission):
        self.calls.append(("discover", resource_type, permission))
        return tuple(row for row in self.rows.values() if row.type == resource_type and row.status == "active")
    def discover_services(self, resource_type, *, permission): return ()
