"""Task-bound, entitlement-scoped read access to the Core Resource Registry."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import re
from uuid import uuid4

from .contracts import ResourceChangeBatch, ResourceChangeEvent
from .resource_registry import ResourceRegistryDenied, _now, _prune_resource_change_outbox


_TASK_BINDING = ContextVar("core_worker_resource_task", default=None)


class WorkerTaskBindingAuthority:
    """Host-owned binder; plugin callbacks never supply their own validator."""

    def __init__(self, validate_composition):
        if not callable(validate_composition):
            raise ValueError("worker_composition_validator_required")
        self._validate_composition = validate_composition
        self._authority_token = object()
        self._verifier = _WorkerTaskBindingVerifier(
            self._authority_token, validate_composition)

    @contextmanager
    def bind(self, plugin_id, task_id, composition_id):
        if (not isinstance(plugin_id, str) or not isinstance(task_id, str)
                or not isinstance(composition_id, str)):
            raise ResourceRegistryDenied("worker_task_binding_invalid")
        try:
            if self._validate_composition(composition_id) != composition_id:
                raise ResourceRegistryDenied("worker_composition_changed")
        except ResourceRegistryDenied:
            raise
        except Exception:
            raise ResourceRegistryDenied("worker_composition_unavailable") from None
        binding = (self._authority_token, plugin_id, task_id, composition_id)
        token = _TASK_BINDING.set(binding)
        try:
            yield
        finally:
            _TASK_BINDING.reset(token)

    def current_task(self, plugin_id):
        return self._verifier.current_task(plugin_id)


class _WorkerTaskBindingVerifier:
    """Read-only half of task authority; safe to retain in a plugin view."""

    def __init__(self, authority_token, validate_composition):
        self._authority_token = authority_token
        self._validate_composition = validate_composition

    def current_task(self, plugin_id):
        binding = _TASK_BINDING.get()
        if binding is None or binding[0] is not self._authority_token:
            raise ResourceRegistryDenied("worker_task_context_required")
        _authority, bound_plugin, task_id, composition_id = binding
        if bound_plugin != plugin_id:
            raise ResourceRegistryDenied("worker_task_context_required")
        try:
            if self._validate_composition(composition_id) != composition_id:
                raise ResourceRegistryDenied("worker_composition_changed")
        except ResourceRegistryDenied:
            raise
        except Exception:
            raise ResourceRegistryDenied("worker_composition_unavailable") from None
        return task_id, composition_id


class WorkerResourceReader:
    """Host provider. Its plugin views require a live host task binding."""

    def __init__(self, registry, administration, *, audit=None, pseudonym_key,
                 validate_composition, registry_restore_epoch=None):
        if not isinstance(pseudonym_key, bytes) or len(pseudonym_key) < 32:
            raise ValueError("worker_audit_hmac_key_required")
        self._registry = registry
        self._administration = administration
        self._audit = audit
        self._pseudonym_key = pseudonym_key
        self._registry_restore_epoch = registry_restore_epoch
        self._task_authority = WorkerTaskBindingAuthority(validate_composition)

    def for_plugin(self, plugin_id, scopes, *, active_plugin):
        if (not isinstance(plugin_id, str) or not callable(active_plugin)
                or not isinstance(scopes, tuple)):
            raise ValueError("worker_resource_reader_scope_invalid")
        return _PluginWorkerResourceReader(
            self._registry, self._administration, self._audit, self._pseudonym_key,
            self._registry_restore_epoch, self._task_authority._verifier, plugin_id,
            {scope.task_id: scope for scope in scopes}, active_plugin)


class _PluginWorkerResourceReader:
    def __init__(self, registry, administration, audit, pseudonym_key,
                 registry_restore_epoch, task_verifier, plugin_id, scopes, active_plugin):
        self._registry = registry
        self._administration = administration
        self._audit_sink = audit
        self._pseudonym_key = pseudonym_key
        self._registry_restore_epoch = registry_restore_epoch
        self._task_verifier = task_verifier
        self.plugin_id = plugin_id
        self._scopes = scopes
        self._active_plugin = active_plugin

    def _scope(self):
        task_id, composition_id = self._task_verifier.current_task(self.plugin_id)
        plugin_id = self.plugin_id
        scope = self._scopes.get(task_id)
        if scope is None or self._active_plugin(plugin_id) is not True:
            raise ResourceRegistryDenied("worker_task_not_approved")
        binding = (plugin_id, task_id, composition_id)
        return scope, binding

    def _subscription_hash(self, scope):
        epoch = self._registry_restore_epoch
        if (not isinstance(epoch, str)
                or re.fullmatch(r"[A-Za-z0-9._:-]{1,160}", epoch) is None):
            raise ResourceRegistryDenied("worker_registry_restore_epoch_unavailable")
        return _change_subscription_hash(scope, epoch)

    def discover(self, resource_type):
        scope, binding = self._scope()
        if resource_type not in scope.resource_types:
            raise ResourceRegistryDenied("worker_resource_type_not_approved")
        results = []
        for account_id in self._accounts(scope):
            self._registry._sync_core_servers(account_id)
            db = self._registry._connect()
            try:
                rows = db.execute("""SELECT r.*,p.epoch,p.active FROM core_resources r
                    JOIN resource_registry_providers p ON p.plugin_id=r.provider_id
                    WHERE r.account_id=? AND r.resource_type=? AND r.status='active'
                    ORDER BY r.id LIMIT ?""",
                    (account_id, resource_type, scope.max_results + 1)).fetchall()
            finally:
                db.close()
            if len(rows) > scope.max_results:
                self._audit(binding, account_id, "discover", "limit_exceeded", len(rows))
                raise ResourceRegistryDenied("worker_result_limit_exceeded")
            for row in rows:
                if self._resource_visible(account_id, row, scope):
                    results.append(self._registry._resource(row))
                    if len(results) > scope.max_results:
                        self._audit(binding, account_id, "discover", "limit_exceeded", len(results))
                        raise ResourceRegistryDenied("worker_result_limit_exceeded")
        active_accounts = set(self._accounts(scope))
        results = [item for item in results
                   if item.account_id in active_accounts]
        self._audit(binding, "all", "discover", "ok", len(results))
        return tuple(results)

    def get(self, resource_id):
        scope, binding = self._scope()
        resource_id = _resource_ref(resource_id)
        for account_id in self._accounts(scope):
            self._registry._sync_core_servers(account_id)
            db = self._registry._connect()
            try:
                row = db.execute("""SELECT r.*,p.epoch,p.active FROM core_resources r
                    JOIN resource_registry_providers p ON p.plugin_id=r.provider_id
                    WHERE r.id=? AND r.account_id=? AND r.status='active'""",
                    (resource_id, account_id)).fetchone()
            finally:
                db.close()
            if row is not None and self._resource_visible(account_id, row, scope):
                if account_id not in self._accounts(scope):
                    self._audit(binding, account_id, "get", "revoked", 0, resource_id)
                    return None
                self._audit(binding, account_id, "get", "ok", 1, resource_id)
                return self._registry._resource(row)
        self._audit(binding, "unknown", "get", "not_found", 0, resource_id)
        return None

    def related(self, resource_id, relation_type):
        scope, binding = self._scope()
        resource_id = _resource_ref(resource_id)
        if relation_type not in scope.relation_types:
            raise ResourceRegistryDenied("worker_relation_not_approved")
        for account_id in self._accounts(scope):
            db = self._registry._connect()
            try:
                source = db.execute("""SELECT r.*,p.epoch,p.active FROM core_resources r
                    JOIN resource_registry_providers p ON p.plugin_id=r.provider_id
                    WHERE r.id=? AND r.account_id=? AND r.status='active'""",
                    (resource_id, account_id)).fetchone()
                if source is None or not self._resource_visible(account_id, source, scope):
                    continue
                rows = db.execute("""SELECT t.*,p.epoch,p.active FROM core_resource_relations x
                    JOIN resource_registry_providers xp ON xp.plugin_id=x.provider_id
                    JOIN core_resources t ON t.id=x.target_id
                    JOIN resource_registry_providers p ON p.plugin_id=t.provider_id
                    WHERE x.source_id=? AND x.account_id=? AND x.relation_type=?
                      AND x.status='active' AND xp.active=1 AND x.provider_epoch=xp.epoch
                      AND x.provider_id=? AND x.provider_epoch=?
                      AND t.status='active' AND t.resource_type IN ({})
                    ORDER BY t.id LIMIT ?""".format(
                        ",".join("?" for _ in scope.resource_types)),
                    (resource_id, account_id, relation_type, source["provider_id"],
                     source["provider_epoch"], *scope.resource_types,
                     scope.max_results + 1)).fetchall()
            finally:
                db.close()
            if len(rows) > scope.max_results:
                self._audit(binding, account_id, "related", "limit_exceeded", len(rows), resource_id)
                raise ResourceRegistryDenied("worker_result_limit_exceeded")
            visible = [self._registry._resource(row) for row in rows
                       if self._resource_visible(account_id, row, scope)]
            if account_id not in self._accounts(scope):
                self._audit(binding, account_id, "related", "revoked", 0, resource_id)
                return ()
            if len(visible) > scope.max_results:
                self._audit(binding, account_id, "related", "limit_exceeded", len(visible), resource_id)
                raise ResourceRegistryDenied("worker_result_limit_exceeded")
            self._audit(binding, account_id, "related", "ok", len(visible), resource_id)
            return tuple(visible)
        self._audit(binding, "unknown", "related", "not_found", 0, resource_id)
        return ()

    def resource_changes(self, limit=100):
        scope, binding = self._scope()
        if (not scope.change_event_types or not scope.relation_types
                or type(limit) is not int or not 1 <= limit <= 100):
            raise ResourceRegistryDenied("worker_change_subscription_not_approved")
        accounts = tuple(self._accounts(scope))
        if not accounts:
            return ResourceChangeBatch()
        subscription_hash = self._subscription_hash(scope)
        db = self._registry._connect()
        outcome = "ok"
        try:
            db.execute("BEGIN IMMEDIATE")
            _prepare_worker_account_scope(db, accounts)
            _prune_resource_change_outbox(db)
            cursor_cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(
                timespec="seconds")
            db.execute("DELETE FROM core_resource_change_cursors WHERE updated_at<?",
                       (cursor_cutoff,))
            cursor = db.execute("""SELECT acked_sequence,resync_token,
                    resync_through_sequence,last_completed_resync_token
                FROM core_resource_change_cursors
                WHERE plugin_id=? AND task_id=? AND subscription_hash=?""",
                (self.plugin_id, scope.task_id, subscription_hash)).fetchone()
            if cursor is None:
                token = "rsync_" + uuid4().hex
                current = _resource_change_high_water(db)
                db.execute("""INSERT INTO core_resource_change_cursors
                    (plugin_id,task_id,subscription_hash,acked_sequence,
                     last_acked_event_id,resync_token,resync_through_sequence,
                     last_completed_resync_token,updated_at)
                    VALUES(?,?,?, ?,NULL,?,?,NULL,?)""",
                    (self.plugin_id, scope.task_id, subscription_hash, current,
                     token, current, _now()))
                batch = ResourceChangeBatch((), True, token)
                outcome = "initial_resync_required"
            elif cursor["resync_token"] is not None:
                batch = ResourceChangeBatch((), True, cursor["resync_token"])
                outcome = "resync_required"
            else:
                watermark = db.execute("""SELECT COALESCE(MAX(w.pruned_sequence),0)
                    FROM core_resource_change_watermarks w
                    JOIN worker_reader_allowed_accounts a ON a.account_id=w.account_id""")\
                    .fetchone()[0]
                if cursor["acked_sequence"] < watermark:
                    token = "rsync_" + uuid4().hex
                    current = _resource_change_high_water(db)
                    db.execute("""UPDATE core_resource_change_cursors
                        SET resync_token=?,resync_through_sequence=?,updated_at=?
                        WHERE plugin_id=? AND task_id=? AND subscription_hash=?""",
                        (token, current, _now(), self.plugin_id, scope.task_id,
                         subscription_hash))
                    batch = ResourceChangeBatch((), True, token)
                    outcome = "resync_required"
                else:
                    rows = db.execute(*_resource_change_query(
                        cursor["acked_sequence"], scope, limit)).fetchall()
                    batch = ResourceChangeBatch(
                        tuple(_resource_change(row) for row in rows))
            if set(accounts) != set(self._accounts(scope)):
                raise ResourceRegistryDenied("worker_capability_changed")
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        self._audit(binding, "all", "resource_changes", outcome, len(batch.events))
        return batch

    def complete_resource_resync(self, resync_token):
        """Advance a stale cursor after its consumer persisted a complete snapshot."""
        scope, binding = self._scope()
        if not scope.change_event_types or not scope.relation_types:
            raise ResourceRegistryDenied("worker_change_subscription_not_approved")
        if (not isinstance(resync_token, str)
                or re.fullmatch(r"rsync_[a-f0-9]{32}", resync_token) is None):
            raise ResourceRegistryDenied("worker_change_resync_token_invalid")
        accounts = tuple(self._accounts(scope))
        if not accounts:
            raise ResourceRegistryDenied("worker_change_subscription_not_found")
        subscription_hash = self._subscription_hash(scope)
        db = self._registry._connect()
        outcome = "ok"
        try:
            db.execute("BEGIN IMMEDIATE")
            _prepare_worker_account_scope(db, accounts)
            _prune_resource_change_outbox(db)
            cursor = db.execute("""SELECT resync_token,resync_through_sequence,
                    last_completed_resync_token,updated_at
                FROM core_resource_change_cursors
                WHERE plugin_id=? AND task_id=? AND subscription_hash=?""",
                (self.plugin_id, scope.task_id, subscription_hash)).fetchone()
            if cursor is None:
                raise ResourceRegistryDenied("worker_change_subscription_uninitialized")
            if cursor["resync_token"] != resync_token:
                if (cursor["resync_token"] is None
                        and cursor["last_completed_resync_token"] == resync_token):
                    completed = True
                    outcome = "complete_resync_duplicate"
                else:
                    raise ResourceRegistryDenied("worker_change_resync_token_invalid")
            else:
                watermark = db.execute("""SELECT COALESCE(MAX(w.pruned_sequence),0)
                    FROM core_resource_change_watermarks w
                    JOIN worker_reader_allowed_accounts a ON a.account_id=w.account_id""")\
                    .fetchone()[0]
                through = cursor["resync_through_sequence"]
                age_cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(
                    timespec="seconds")
                if cursor["updated_at"] < age_cutoff:
                    token = "rsync_" + uuid4().hex
                    current = _resource_change_high_water(db)
                    db.execute("""UPDATE core_resource_change_cursors
                        SET resync_token=?,resync_through_sequence=?,updated_at=?
                        WHERE plugin_id=? AND task_id=? AND subscription_hash=?""",
                        (token, current, _now(), self.plugin_id, scope.task_id,
                         subscription_hash))
                    outcome = "resync_expired"
                    completed = False
                elif watermark > through:
                    token = "rsync_" + uuid4().hex
                    current = _resource_change_high_water(db)
                    db.execute("""UPDATE core_resource_change_cursors
                        SET resync_token=?,resync_through_sequence=?,updated_at=?
                        WHERE plugin_id=? AND task_id=? AND subscription_hash=?""",
                        (token, current, _now(), self.plugin_id, scope.task_id,
                         subscription_hash))
                    outcome = "resync_extended"
                    completed = False
                else:
                    db.execute("""UPDATE core_resource_change_cursors
                        SET acked_sequence=?,last_acked_event_id=NULL,
                            resync_token=NULL,resync_through_sequence=NULL,
                            last_completed_resync_token=?,updated_at=?
                        WHERE plugin_id=? AND task_id=? AND subscription_hash=?""",
                        (through, resync_token, _now(), self.plugin_id, scope.task_id,
                         subscription_hash))
                    completed = True
            if set(accounts) != set(self._accounts(scope)):
                raise ResourceRegistryDenied("worker_capability_changed")
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        self._audit(binding, "all", "complete_resource_resync", outcome, 0)
        return completed

    def ack_resource_change(self, event_id):
        scope, binding = self._scope()
        if not scope.change_event_types or not scope.relation_types:
            raise ResourceRegistryDenied("worker_change_subscription_not_approved")
        if (not isinstance(event_id, str)
                or re.fullmatch(r"chg_[a-f0-9]{32}", event_id) is None):
            raise ResourceRegistryDenied("worker_change_event_invalid")
        accounts = tuple(self._accounts(scope))
        if not accounts:
            raise ResourceRegistryDenied("worker_change_event_not_found")
        subscription_hash = self._subscription_hash(scope)
        db = self._registry._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            _prepare_worker_account_scope(db, accounts)
            cursor = db.execute("""SELECT acked_sequence,last_acked_event_id,resync_token
                FROM core_resource_change_cursors
                WHERE plugin_id=? AND task_id=? AND subscription_hash=?""",
                (self.plugin_id, scope.task_id, subscription_hash)).fetchone()
            if cursor is None:
                raise ResourceRegistryDenied("worker_change_subscription_uninitialized")
            event = db.execute(*_resource_change_event_query(
                event_id, scope)).fetchone()
            if event is None:
                if (cursor["last_acked_event_id"] == event_id
                        and cursor["resync_token"] is None):
                    if set(accounts) != set(self._accounts(scope)):
                        raise ResourceRegistryDenied("worker_capability_changed")
                    db.commit()
                    self._audit(binding, "all", "ack_resource_change",
                                "duplicate", 0, event_id)
                    return True
                raise ResourceRegistryDenied("worker_change_event_not_found")
            if cursor["resync_token"] is not None:
                raise ResourceRegistryDenied("worker_change_resync_in_progress")
            if event["sequence"] <= cursor[0]:
                if set(accounts) != set(self._accounts(scope)):
                    raise ResourceRegistryDenied("worker_capability_changed")
                db.commit()
                self._audit(binding, event["account_id"], "ack_resource_change",
                            "duplicate", 0, event_id)
                return True
            first = db.execute(*_resource_change_query(
                cursor[0], scope, 1)).fetchone()
            if first is None or first["event_id"] != event_id:
                raise ResourceRegistryDenied("worker_change_ack_out_of_order")
            now = _now()
            db.execute("""UPDATE core_resource_change_cursors
                SET acked_sequence=?,last_acked_event_id=?,updated_at=?
                WHERE plugin_id=? AND task_id=? AND subscription_hash=?""",
                (event["sequence"], event_id, now, self.plugin_id, scope.task_id,
                 subscription_hash))
            if set(accounts) != set(self._accounts(scope)):
                raise ResourceRegistryDenied("worker_capability_changed")
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        self._audit(binding, event["account_id"], "ack_resource_change",
                    "ok", 1, event_id)
        return True

    def _accounts(self, scope):
        try:
            accounts = self._administration.active_accounts_for_worker_capability(
                self.plugin_id, scope.service_key, scope.package_capability)
        except Exception:
            raise ResourceRegistryDenied("worker_capability_unavailable") from None
        return accounts

    def _resource_visible(self, account_id, row, scope):
        try:
            provider_id = row["provider_id"]
            return bool(row["resource_type"] in scope.resource_types
                        and row["active"] and row["epoch"] == row["provider_epoch"]
                        and self._administration.account_is_active(account_id) is True
                        and self._active_plugin(provider_id) is True
                        and self._registry._service_is_active(
                            account_id, row["service_id"], provider_id) is True)
        except Exception:
            raise ResourceRegistryDenied("worker_resource_unavailable") from None

    def _audit(self, binding, account_id, operation, result, count, resource_id=None):
        if self._audit_sink is None:
            return
        plugin_id, task_id, composition_id = binding
        encoded = lambda value: str(value).encode("utf-8")
        def pseudonym(value):
            return hmac.new(self._pseudonym_key, encoded(value),
                            hashlib.sha256).hexdigest()[:24]
        fields = {"plugin_id": plugin_id, "task_id": task_id,
                  "composition_id": composition_id,
                  "account_ref": pseudonym(account_id), "operation": operation,
                  "result": result, "result_count": count}
        if resource_id is not None:
            fields["resource_ref"] = pseudonym(resource_id)
        try:
            self._audit_sink("core.worker_resource_reader.access", fields)
        except Exception:
            raise ResourceRegistryDenied("worker_audit_unavailable") from None


def _resource_ref(value):
    if (not isinstance(value, str)
            or re.fullmatch(r"(?:res_[a-f0-9]{32}|srv_[A-Za-z0-9_-]{1,60})", value) is None):
        raise ValueError("resource_ref_invalid")
    return value


def _change_subscription_hash(scope, registry_restore_epoch):
    value = {
        "service_key": scope.service_key,
        "package_capability": scope.package_capability,
        "task_id": scope.task_id,
        "event_types": sorted(scope.change_event_types),
        "resource_types": sorted(scope.resource_types),
        "relation_types": sorted(scope.relation_types),
        "registry_restore_epoch": registry_restore_epoch,
    }
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _prepare_worker_account_scope(db, accounts):
    db.execute("CREATE TEMP TABLE worker_reader_allowed_accounts "
               "(account_id TEXT PRIMARY KEY) WITHOUT ROWID")
    db.executemany("INSERT INTO worker_reader_allowed_accounts(account_id) VALUES(?)",
                   ((account_id,) for account_id in accounts))


def _resource_change_predicate(scope):
    event_marks = ",".join("?" for _ in scope.change_event_types)
    relation_marks = ",".join("?" for _ in scope.relation_types)
    type_marks = ",".join("?" for _ in scope.resource_types)
    predicate = (f"event_type IN ({event_marks}) AND relation_type IN ({relation_marks}) "
                 f"AND source_type IN ({type_marks}) AND target_type IN ({type_marks})")
    params = (*scope.change_event_types, *scope.relation_types,
              *scope.resource_types, *scope.resource_types)
    return predicate, params


def _resource_change_query(after_sequence, scope, limit):
    predicate, params = _resource_change_predicate(scope)
    return ("SELECT o.* FROM core_resource_change_outbox o "
            "JOIN worker_reader_allowed_accounts a ON a.account_id=o.account_id "
            f"WHERE o.sequence>? AND {predicate} ORDER BY o.sequence LIMIT ?",
            (after_sequence, *params, limit))


def _resource_change_event_query(event_id, scope):
    predicate, params = _resource_change_predicate(scope)
    return ("SELECT o.* FROM core_resource_change_outbox o "
            "JOIN worker_reader_allowed_accounts a ON a.account_id=o.account_id "
            f"WHERE o.event_id=? AND {predicate}",
            (event_id, *params))


def _resource_change(row):
    return ResourceChangeEvent(
        event_id=row["event_id"], event_type=row["event_type"],
        occurred_at=row["occurred_at"], relation_id=row["relation_id"],
        relation_type=row["relation_type"], relation_revision=row["relation_revision"],
        state=row["relation_state"], source_ref=row["source_id"],
        source_type=row["source_type"], source_revision=row["source_revision"],
        target_ref=row["target_id"], target_type=row["target_type"],
        target_revision=row["target_revision"], producer_id=row["producer_id"])


def _resource_change_high_water(db):
    row = db.execute(
        "SELECT seq FROM sqlite_sequence WHERE name='core_resource_change_outbox'").fetchone()
    return row[0] if row is not None else 0

