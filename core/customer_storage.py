"""Core-owned account storage accounting bound to Resource Registry IDs.

This is a measurement ledger, not a second resource inventory. Resources are
always resolved from the existing Core Resource Registry and measurements are
unique per canonical resource ID. No provider can choose a storage path or a
quota policy.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import os
import re
import sqlite3
import stat
from pathlib import Path


_QUOTA_UNITS = {"GB": 1_000_000_000, "GiB": 1_073_741_824}
_MEASUREMENT_STATES = frozenset({"measured", "estimated", "stale", "unavailable"})
_COUNTED_TYPES = frozenset({
    "site", "hosting", "database", "mailbox", "email_box", "maily.mailbox",
})
_BACKUP_TYPES = frozenset({"backup", "backup_set", "backup_archive"})
_MAX_BYTES = 2**63 - 1


class CustomerStorageError(RuntimeError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _utc_now():
    return datetime.now(timezone.utc)


def _timestamp(value):
    if not isinstance(value, str) or len(value) > 40:
        raise CustomerStorageError("measurement_timestamp_invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CustomerStorageError("measurement_timestamp_invalid") from exc
    if parsed.tzinfo is None:
        raise CustomerStorageError("measurement_timestamp_invalid")
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")


def quota_bytes(value, unit):
    if unit not in _QUOTA_UNITS:
        raise CustomerStorageError("quota_unit_invalid")
    if isinstance(value, bool) or not isinstance(value, (str, int, float, Decimal)):
        raise CustomerStorageError("quota_value_invalid")
    try:
        amount = Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise CustomerStorageError("quota_value_invalid") from exc
    if not amount.is_finite() or amount < 0 or amount > Decimal(_MAX_BYTES) / _QUOTA_UNITS[unit]:
        raise CustomerStorageError("quota_value_invalid")
    return int((amount * _QUOTA_UNITS[unit]).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


class SQLiteCustomerStorage:
    """Quota and usage ledger stored beside the canonical Resource Registry."""

    def __init__(self, path, *, service_is_active, plugin_is_active,
                 plugin_port_is_approved, account_is_active, audit,
                 hosting_measure=None, freshness_days=7):
        self.path = Path(path)
        self._service_is_active = service_is_active
        self._plugin_is_active = plugin_is_active
        self._plugin_port_is_approved = plugin_port_is_approved
        self._account_is_active = account_is_active
        self._audit = audit
        self._hosting_measure = hosting_measure
        if type(freshness_days) is not int or not 1 <= freshness_days <= 90:
            raise ValueError("customer_storage_freshness_invalid")
        self.freshness_days = freshness_days

    def _connect(self):
        if self.path.is_symlink() or not self.path.is_file():
            raise CustomerStorageError("customer_storage_unavailable")
        if os.name != "nt":
            metadata = self.path.stat()
            if (stat.S_IMODE(metadata.st_mode) & 0o077
                    or hasattr(os, "geteuid") and metadata.st_uid != os.geteuid()):
                raise CustomerStorageError("customer_storage_permissions_invalid")
        db = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def initialize_schema(self):
        db = self._connect()
        try:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS core_customer_storage_schema (
                    version INTEGER NOT NULL CHECK(version=1)
                );
                INSERT INTO core_customer_storage_schema(version)
                    SELECT 1 WHERE NOT EXISTS
                      (SELECT 1 FROM core_customer_storage_schema);
                CREATE TABLE IF NOT EXISTS core_customer_storage_quotas (
                    account_id TEXT PRIMARY KEY,
                    quota_bytes INTEGER NOT NULL CHECK(quota_bytes >= 0),
                    display_unit TEXT NOT NULL CHECK(display_unit IN ('GB','GiB')),
                    updated_at TEXT NOT NULL,
                    updated_by TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS core_customer_storage_measurements (
                    resource_id TEXT PRIMARY KEY REFERENCES core_resources(id) ON DELETE CASCADE,
                    account_id TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    usage_bytes INTEGER CHECK(usage_bytes IS NULL OR usage_bytes >= 0),
                    assigned_bytes INTEGER CHECK(assigned_bytes IS NULL OR assigned_bytes >= 0),
                    state TEXT NOT NULL CHECK(state IN ('measured','estimated','stale','unavailable')),
                    measured_at TEXT,
                    source TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS core_customer_storage_account
                    ON core_customer_storage_measurements(account_id,resource_type);
                CREATE TABLE IF NOT EXISTS core_customer_storage_measurement_history (
                    measurement_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    resource_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    usage_bytes INTEGER CHECK(usage_bytes IS NULL OR usage_bytes >= 0),
                    assigned_bytes INTEGER CHECK(assigned_bytes IS NULL OR assigned_bytes >= 0),
                    state TEXT NOT NULL CHECK(state IN ('measured','estimated','stale','unavailable')),
                    measured_at TEXT,
                    source TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS core_customer_storage_history_resource
                    ON core_customer_storage_measurement_history(resource_id,measurement_id);
                CREATE TABLE IF NOT EXISTS core_customer_storage_migrations (
                    name TEXT PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
            """)
            # Preserve the pre-history current projection once. No FK is used
            # in the history table so deleting a Registry resource cannot erase
            # its past measurement events.
            db.execute("BEGIN IMMEDIATE")
            migrated = db.execute(
                "SELECT 1 FROM core_customer_storage_migrations WHERE name=?",
                ("measurement-history-v1",)).fetchone()
            if migrated is None:
                now = _utc_now().isoformat(timespec="seconds")
                db.execute("""INSERT INTO core_customer_storage_measurement_history
                    (resource_id,account_id,resource_type,provider_id,usage_bytes,
                     assigned_bytes,state,measured_at,source,recorded_at)
                    SELECT resource_id,account_id,resource_type,provider_id,usage_bytes,
                           assigned_bytes,state,measured_at,source,updated_at
                    FROM core_customer_storage_measurements""")
                db.execute("INSERT INTO core_customer_storage_migrations(name,applied_at) VALUES(?,?)",
                           ("measurement-history-v1", now))
            db.commit()
            version = db.execute(
                "SELECT version FROM core_customer_storage_schema LIMIT 1").fetchone()
            if version is None or version[0] != 1:
                raise CustomerStorageError("customer_storage_schema_unsupported")
            if os.name != "nt":
                self.path.chmod(0o600)
        finally:
            db.close()

    def _resource(self, db, provider_id, resource_id):
        row = db.execute("""SELECT r.id,r.account_id,r.resource_type,r.provider_id,
                                  r.service_id,r.provider_epoch,p.epoch,p.active,r.status
                           FROM core_resources r JOIN resource_registry_providers p
                             ON p.plugin_id=r.provider_id
                           WHERE r.id=?""", (resource_id,)).fetchone()
        if (row is None or row["status"] != "active" or not row["active"]
                or row["epoch"] != row["provider_epoch"]
                or row["provider_id"] != provider_id
                or not self._plugin_is_active(provider_id)
                or self._service_is_active(row["account_id"], row["service_id"], provider_id) is not True
                or self._account_is_active(row["account_id"]) is not True):
            raise CustomerStorageError("storage_resource_unavailable")
        return row

    def _port_for(self, plugin_id):
        """Build a provider-bound API after the host checks its allowlist."""
        if (not isinstance(plugin_id, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", plugin_id)
                or self._plugin_port_is_approved(plugin_id, "core.customer_storage") is not True):
            raise CustomerStorageError("storage_port_not_approved")
        # PluginManager binds scoped services while constructing a candidate
        # composition, before its runtime active-state callback can report the
        # new plugin as applied. Binding is safe here because the host allowlist
        # is checked; record_measurement revalidates active state and approval
        # on every write.
        return CustomerStorageProviderPort(self, plugin_id)

    def for_plugin(self, plugin_id):
        """Plugin Manager hook: only give a provider its own scoped port."""
        return self._port_for(plugin_id)

    def record_measurement(self, provider_id, *, resource_id, usage_bytes,
                           assigned_bytes=None, state="measured", measured_at=None):
        # A previously handed-out in-process port is not authority forever:
        # re-check the host allowlist on every write as well as plugin/resource
        # lifecycle below, so configuration revocation takes effect promptly.
        if self._plugin_port_is_approved(provider_id, "core.customer_storage") is not True:
            raise CustomerStorageError("storage_port_not_approved")
        if state not in _MEASUREMENT_STATES:
            raise CustomerStorageError("measurement_state_invalid")
        for value in (usage_bytes, assigned_bytes):
            if value is not None and (type(value) is not int or not 0 <= value <= _MAX_BYTES):
                raise CustomerStorageError("measurement_bytes_invalid")
        if state in {"unavailable", "stale"} and usage_bytes is not None:
            raise CustomerStorageError("measurement_state_value_mismatch")
        if state in {"measured", "estimated"} and usage_bytes is None:
            raise CustomerStorageError("measurement_value_required")
        measured = _timestamp(measured_at) if measured_at is not None else None
        if state in {"measured", "estimated"} and measured is None:
            measured = _utc_now().isoformat(timespec="seconds")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            resource = self._resource(db, provider_id, resource_id)
            if resource["resource_type"] not in _COUNTED_TYPES | _BACKUP_TYPES:
                raise CustomerStorageError("storage_resource_type_not_supported")
            recorded_at = _utc_now().isoformat(timespec="seconds")
            values = (resource_id, resource["account_id"], resource["resource_type"], provider_id,
                      usage_bytes, assigned_bytes, state, measured, provider_id, recorded_at)
            db.execute("""INSERT INTO core_customer_storage_measurement_history
                       (resource_id,account_id,resource_type,provider_id,usage_bytes,
                        assigned_bytes,state,measured_at,source,recorded_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""", values)
            db.execute("""INSERT INTO core_customer_storage_measurements
                       (resource_id,account_id,resource_type,provider_id,usage_bytes,
                        assigned_bytes,state,measured_at,source,updated_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(resource_id) DO UPDATE SET
                         account_id=excluded.account_id,resource_type=excluded.resource_type,
                         provider_id=excluded.provider_id,usage_bytes=excluded.usage_bytes,
                         assigned_bytes=excluded.assigned_bytes,state=excluded.state,
                         measured_at=excluded.measured_at,source=excluded.source,
                         updated_at=excluded.updated_at""",
                       values)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        self._audit("customer_storage.measurement_recorded", provider_id, resource["account_id"],
                    resource_id, state)
        return {"status": "recorded", "state": state}

    def measure_hosting(self, provider_id, *, resource_id):
        """Measure one Registry-owned hosting via a host-configured Filer port.

        The callback receives only canonical Registry account/resource IDs;
        the host resolves server, agent and root bindings from private config.
        """
        if (provider_id != "servers-manager"
                or self._plugin_is_active(provider_id) is not True
                or self._plugin_port_is_approved(provider_id,
                                                  "core.customer_storage") is not True):
            raise CustomerStorageError("storage_port_not_approved")
        if not callable(self._hosting_measure):
            raise CustomerStorageError("storage_measurement_unavailable")
        db = self._connect()
        try:
            resource = self._resource(db, provider_id, resource_id)
            if resource["resource_type"] != "hosting":
                raise CustomerStorageError("storage_resource_type_not_supported")
            account_id = resource["account_id"]
        finally:
            db.close()
        try:
            result = self._hosting_measure(account_id, resource_id)
        except Exception as exc:
            reason = getattr(exc, "code", "storage_measurement_unavailable")
            if not isinstance(reason, str) or not re.fullmatch(
                    r"[a-z][a-z0-9_]{0,79}", reason):
                reason = "storage_measurement_unavailable"
            self._audit("customer_storage.measurement_failed", provider_id,
                        account_id, resource_id, reason)
            raise CustomerStorageError("storage_measurement_unavailable") from exc
        keys = {"usage_bytes", "measured_at", "completeness", "error_code"}
        if not isinstance(result, dict) or set(result) != keys:
            raise CustomerStorageError("storage_measurement_response_invalid")
        usage = result["usage_bytes"]
        if usage is not None and (type(usage) is not int or not 0 <= usage <= _MAX_BYTES):
            raise CustomerStorageError("storage_measurement_response_invalid")
        completeness = result["completeness"]
        if completeness not in {"complete", "partial", "unavailable"}:
            raise CustomerStorageError("storage_measurement_response_invalid")
        if ((completeness == "complete" and usage is None)
                or (completeness == "unavailable" and usage is not None)):
            raise CustomerStorageError("storage_measurement_response_invalid")
        measured_at = _timestamp(result["measured_at"])
        error_code = result["error_code"]
        allowed_errors = {
            "directory_unavailable", "entry_unavailable", "mount_boundary_skipped",
            "measurement_timeout", "measurement_node_limit", "measurement_byte_limit",
            "allocated_size_unavailable", "unsupported_entry_skipped",
            "measurement_incomplete", "measurement_failed",
        }
        if (error_code is not None and error_code not in allowed_errors
                or (completeness == "complete") != (error_code is None)):
            raise CustomerStorageError("storage_measurement_response_invalid")
        self._audit("customer_storage.measurement_requested", provider_id, account_id,
                    resource_id, completeness)
        return {"resource_id": resource_id, "usage_bytes": usage,
                "measured_at": measured_at, "completeness": completeness,
                "error_code": error_code}

    def set_quota(self, account_id, *, bytes_limit, unit, actor_id):
        if (not isinstance(account_id, str) or not account_id or len(account_id) > 160
                or type(bytes_limit) is not int or not 0 <= bytes_limit <= _MAX_BYTES
                or unit not in _QUOTA_UNITS or not isinstance(actor_id, str) or not actor_id):
            raise CustomerStorageError("quota_input_invalid")
        if self._account_is_active(account_id) is not True:
            raise CustomerStorageError("storage_account_unavailable")
        now = _utc_now().isoformat(timespec="seconds")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""INSERT INTO core_customer_storage_quotas
                        (account_id,quota_bytes,display_unit,updated_at,updated_by)
                        VALUES(?,?,?,?,?) ON CONFLICT(account_id) DO UPDATE SET
                        quota_bytes=excluded.quota_bytes,display_unit=excluded.display_unit,
                        updated_at=excluded.updated_at,updated_by=excluded.updated_by""",
                       (account_id, bytes_limit, unit, now, actor_id))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        self._audit("customer_storage.quota_updated", actor_id, account_id,
                    "account", unit)

    def account_summary(self, account_id):
        if self._account_is_active(account_id) is not True:
            raise CustomerStorageError("storage_account_unavailable")
        # The Registry remains the sole inventory. Only active, current-epoch
        # provider resources are considered. Domains and generic resources do
        # not consume quota; backups are reported in a separate bucket.
        db = self._connect()
        try:
            resources = db.execute("""SELECT r.id,r.resource_type,r.provider_id,r.service_id,
                    r.status,r.provider_epoch,p.active AS provider_active,p.epoch AS current_epoch
                FROM core_resources r JOIN resource_registry_providers p
                  ON p.plugin_id=r.provider_id
                WHERE r.account_id=? AND r.status='active'
                ORDER BY r.id""", (account_id,)).fetchall()
            quota = db.execute("SELECT quota_bytes,display_unit,updated_at FROM core_customer_storage_quotas WHERE account_id=?",
                               (account_id,)).fetchone()
            measurements = {row["resource_id"]: row for row in db.execute(
                "SELECT * FROM core_customer_storage_measurements WHERE account_id=?",
                (account_id,)).fetchall()}
            relation_rows = db.execute("""SELECT source.id AS source_id,
                    source.resource_type AS source_type,target.id AS target_id,
                    target.resource_type AS target_type
                FROM core_resource_relations rel
                JOIN core_resources source ON source.id=rel.source_id
                JOIN core_resources target ON target.id=rel.target_id
                JOIN resource_registry_providers rp ON rp.plugin_id=rel.provider_id
                WHERE rel.account_id=? AND rel.status='active'
                  AND rp.active=1 AND rp.epoch=rel.provider_epoch
                  AND source.status='active' AND target.status='active'
                  AND ((source.resource_type='site' AND target.resource_type='hosting')
                    OR (source.resource_type='hosting' AND target.resource_type='site'))""",
                (account_id,)).fetchall()
        finally:
            db.close()
        active = {}
        backups = []
        resource_by_id = {}
        now = _utc_now()
        for resource in resources:
            if (not resource["provider_active"]
                    or resource["provider_epoch"] != resource["current_epoch"]
                    or not self._plugin_is_active(resource["provider_id"])
                    or self._service_is_active(account_id, resource["service_id"],
                                               resource["provider_id"]) is not True):
                continue
            resource_by_id[resource["id"]] = resource
            kind = resource["resource_type"]
            if kind in _COUNTED_TYPES:
                active[resource["id"]] = resource
            elif kind in _BACKUP_TYPES:
                backups.append((resource, measurements.get(resource["id"])))

        # Sites related to a hosting are an alternate view of that hosting's
        # storage. Prefer a whole-host measurement; use all child sites only as
        # a complete fallback. A multiply-bound site makes the unit unknown.
        sites_by_host = {}
        hosts_by_site = {}
        for edge in relation_rows:
            if edge["source_type"] == "site":
                site_id, host_id = edge["source_id"], edge["target_id"]
            else:
                host_id, site_id = edge["source_id"], edge["target_id"]
            if site_id in active and host_id in active:
                sites_by_host.setdefault(host_id, set()).add(site_id)
                hosts_by_site.setdefault(site_id, set()).add(host_id)
        units = []
        consumed_sites = set()
        for host_id, site_ids in sorted(sites_by_host.items()):
            children = sorted(site_ids)
            ambiguous = any(len(hosts_by_site.get(site_id, ())) != 1
                            for site_id in children)
            units.append((None, None) if ambiguous else (host_id, children))
            consumed_sites.update(children)
        for resource_id, resource in active.items():
            if resource["resource_type"] == "site" and resource_id in consumed_sites:
                continue
            if resource["resource_type"] == "hosting" and resource_id in sites_by_host:
                continue
            units.append((resource_id, None))
        backups = [(resource, measurement) for resource, measurement in backups]

        def fresh_value(resource_id, field, allowed_states):
            resource = resource_by_id.get(resource_id)
            if resource is None:
                return None
            measurement = measurements.get(resource_id)
            if measurement is None or measurement["state"] not in allowed_states:
                return None
            value = measurement[field]
            timestamp = measurement["measured_at"]
            if value is None or not timestamp:
                return None
            try:
                observed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except (ValueError, TypeError):
                return None
            if (observed > now + timedelta(minutes=5)
                    or now - observed > timedelta(days=self.freshness_days)):
                return None
            return value

        def fresh_measured(resource_id, field):
            return fresh_value(resource_id, field, {"measured"})

        def fresh_estimated(resource_id, field):
            return fresh_value(resource_id, field, {"estimated"})

        def aggregate(items, *, canonical_units=False):
            total_known = 0
            unknown = 0
            for item in items:
                if canonical_units:
                    primary, fallback = item
                    value = fresh_measured(primary, "usage_bytes")
                    if value is None and fallback:
                        child_values = [fresh_measured(child, "usage_bytes")
                                        for child in fallback]
                        if all(x is not None for x in child_values):
                            value = sum(child_values)
                        else:
                            # Preserve a known subtotal without claiming the
                            # grouped hosting unit is complete.
                            total_known += sum(x for x in child_values if x is not None)
                            value = None
                else:
                    _resource_row, measurement = item
                    value = (fresh_measured(measurement["resource_id"], "usage_bytes")
                             if measurement is not None else None)
                if value is None:
                    unknown += 1
                else:
                    total_known += value
            return {"known_bytes": total_known,
                    "complete": bool(items) and unknown == 0,
                    "unknown_resources": unknown, "resource_count": len(items),
                    "total_bytes": total_known if unknown == 0 else None}

        usage = aggregate(units, canonical_units=True)
        backup_usage = aggregate(backups)
        email_resources = [resource_id for resource_id, resource in active.items()
                           if resource["resource_type"] in {"mailbox", "email_box", "maily.mailbox"}]
        database_resources = [resource_id for resource_id, resource in active.items()
                              if resource["resource_type"] == "database"]

        def resource_aggregate(resource_ids, reader):
            values = [reader(resource_id, "usage_bytes") for resource_id in resource_ids]
            known = sum(value for value in values if value is not None)
            unknown = sum(value is None for value in values)
            return {"known_bytes": known, "complete": bool(values) and unknown == 0,
                    "unknown_resources": unknown, "resource_count": len(values),
                    "total_bytes": known if values and unknown == 0 else None}

        email_usage = resource_aggregate(email_resources, fresh_measured)
        estimate_values = [fresh_estimated(resource_id, "usage_bytes")
                           for resource_id in database_resources]
        estimated_known = sum(value for value in estimate_values if value is not None)
        estimated_missing = sum(value is None for value in estimate_values)
        database_estimated = {
            "known_bytes": estimated_known,
            "complete": bool(database_resources) and estimated_missing == 0,
            "unknown_resources": estimated_missing,
            "resource_count": sum(value is not None for value in estimate_values),
            "expected_resources": len(database_resources),
            "total_bytes": estimated_known if database_resources and estimated_missing == 0 else None,
        }
        email_assigned = [fresh_value(resource_id, "assigned_bytes", {"measured", "estimated"})
                          for resource_id in email_resources]
        email_assigned_unknown = sum(value is None for value in email_assigned)
        email_assigned_total = (sum(value for value in email_assigned if value is not None)
                                if email_assigned and not email_assigned_unknown else None)
        email_available = (email_assigned_total - email_usage["total_bytes"]
                           if email_assigned_total is not None
                           and email_usage["total_bytes"] is not None else None)
        assigned_known = bool(units)
        assigned = 0
        for primary, fallback in units:
            value = fresh_measured(primary, "assigned_bytes")
            if value is None and fallback:
                child_values = [fresh_measured(child, "assigned_bytes") for child in fallback]
                value = sum(child_values) if all(x is not None for x in child_values) else None
            if value is None:
                assigned_known = False
            else:
                assigned += value
        quota_bytes_value = quota["quota_bytes"] if quota else None
        remaining = (quota_bytes_value - usage["total_bytes"]
                     if quota_bytes_value is not None and usage["complete"] else None)
        return {
            "quota_bytes": quota_bytes_value,
            "quota_unit": quota["display_unit"] if quota else None,
            "quota_updated_at": quota["updated_at"] if quota else None,
            "usage": usage,
            "estimated_usage": database_estimated,
            "email": {"mailbox_count": len(email_resources),
                      "assigned_bytes": email_assigned_total,
                      "assigned_unknown_resources": email_assigned_unknown,
                      "measured_usage": email_usage,
                      "available_bytes": email_available},
            "assigned_quota_bytes": assigned if assigned_known else None,
            "assigned_quota_complete": assigned_known,
            "available_bytes": remaining,
            "backup_usage": backup_usage,
            "backup_policy": "excluded_from_customer_quota",
            "quota_enforcement": "monitoring_only",
            "freshness_days": self.freshness_days,
        }

    def account_resource_rows(self, account_id):
        """Safe measurement projection for the existing admin infrastructure view."""
        summary = self.account_summary(account_id)
        db = self._connect()
        try:
            rows = db.execute("""SELECT r.id,r.resource_type,r.provider_id,r.service_id,
                                      r.status,r.provider_epoch,p.active AS provider_active,
                                      p.epoch AS current_epoch,m.usage_bytes,m.assigned_bytes,
                                      m.state,m.measured_at
                FROM core_resources r JOIN resource_registry_providers p
                  ON p.plugin_id=r.provider_id
                LEFT JOIN core_customer_storage_measurements m
                  ON m.resource_id=r.id AND m.account_id=r.account_id
                WHERE r.account_id=? AND r.status IN ('active','stale','unavailable','revoked')
                ORDER BY r.id""", (account_id,)).fetchall()
        finally:
            db.close()
        # Never expose registry IDs or provider references in this projection.
        result = []
        for row in rows:
            if row["resource_type"] not in _COUNTED_TYPES | _BACKUP_TYPES:
                continue
            operational = (row["status"] == "active" and row["provider_active"]
                           and row["provider_epoch"] == row["current_epoch"]
                           and self._plugin_is_active(row["provider_id"])
                           and self._service_is_active(account_id, row["service_id"],
                                                       row["provider_id"]) is True)
            state = row["state"] if row["state"] else "unavailable"
            usage = row["usage_bytes"]
            assigned = row["assigned_bytes"]
            measured_at = row["measured_at"]
            if operational and state in {"measured", "estimated"}:
                try:
                    observed = datetime.fromisoformat(measured_at.replace("Z", "+00:00"))
                    fresh = (observed <= _utc_now() + timedelta(minutes=5)
                             and _utc_now() - observed <= timedelta(days=self.freshness_days))
                except (ValueError, TypeError, AttributeError):
                    fresh = False
                if not fresh:
                    state, usage, assigned = "stale", None, None
            elif not operational:
                state, usage, assigned = "unavailable", None, None
            result.append({"type": row["resource_type"],
                           "usage_bytes": usage if operational else None,
                           "assigned_bytes": assigned if operational else None,
                           "state": state,
                           "measured_at": measured_at if operational else None})
        return summary, tuple(result)


class CustomerStorageProviderPort:
    """Narrow provider interface; no quota writes or account enumeration."""

    __slots__ = ("_ledger", "_plugin_id")

    def __init__(self, ledger, plugin_id):
        self._ledger = ledger
        self._plugin_id = plugin_id

    def __getattribute__(self, name):
        if name in {"_ledger", "_plugin_id"}:
            raise AttributeError("provider port internals are host-only")
        return object.__getattribute__(self, name)

    def record(self, *, resource_id, usage_bytes, assigned_bytes=None,
               state="measured", measured_at=None):
        ledger = object.__getattribute__(self, "_ledger")
        plugin_id = object.__getattribute__(self, "_plugin_id")
        return ledger.record_measurement(
            plugin_id, resource_id=resource_id,
            usage_bytes=usage_bytes, assigned_bytes=assigned_bytes,
            state=state, measured_at=measured_at)

    def measure(self, *, resource_id):
        ledger = object.__getattribute__(self, "_ledger")
        plugin_id = object.__getattribute__(self, "_plugin_id")
        return ledger.measure_hosting(plugin_id, resource_id=resource_id)
