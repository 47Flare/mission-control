"""Host-owned, audited Domain Ownership migration controls.

This module exposes only immutable snapshots and pending crosswalk proposals.
It never changes Resource Registry records and is not a domain inventory API.
"""
from __future__ import annotations

from .contracts import AuthorizationRequest
from .domain_ownership import DomainOwnershipError, emit_domain_core_audit


class DomainOwnershipMigrationService:
    """Superadmin control plane and plugin-scoped migration snapshot port."""

    def __init__(self, store, *, registry_path, identity, authorization,
                 plugin_is_active, service_is_active, audit=None):
        self._store = store
        self._registry_path = registry_path
        self._identity = identity
        self._authorization = authorization
        self._plugin_is_active = plugin_is_active
        self._service_is_active = service_is_active
        self._audit_sink = audit

    def for_plugin(self, plugin_id):
        if plugin_id != "domain-watcher":
            raise ValueError("domain_migration_plugin_not_approved")
        return DomainOwnershipMigrationView(self, plugin_id)

    def _identity_and_authorize(self):
        try:
            identity = self._identity.current_identity()
            if (identity is None or identity.authenticated is not True
                    or identity.role != "superadmin"):
                raise DomainOwnershipError("admin_required")
            decision = self._authorization.authorize(AuthorizationRequest(
                identity=identity, permission="admin:core"))
        except DomainOwnershipError:
            raise
        except Exception:
            raise DomainOwnershipError("admin_required") from None
        if getattr(decision, "allowed", False) is not True:
            raise DomainOwnershipError("admin_required")
        return identity

    def _emit_audit(self, identity, suffix, result, *, count=None, metadata=None):
        if (self._audit_sink is None
                or not callable(getattr(self._audit_sink, "emit_plugin_event", None))
                and not callable(getattr(self._audit_sink, "emit", None))):
            raise DomainOwnershipError("domain_migration_audit_unavailable")
        safe_metadata = {"operation": "domain_migration"}
        if count is not None:
            safe_metadata["count"] = count
        if isinstance(metadata, dict):
            safe_metadata.update(metadata)
        try:
            emit_domain_core_audit(self._audit_sink, identity,
                "domain.ownership_migration_" + suffix, result, metadata=safe_metadata)
        except Exception:
            # A migration export must fail closed if its audit record cannot be written.
            raise DomainOwnershipError("domain_migration_audit_unavailable") from None

    @staticmethod
    def _plugin_actor(plugin_id):
        # A port instance is created only for a host-approved distribution.
        # Use a fixed, non-user-controlled subject for its audit identity.
        class PluginActor:
            subject_id = "host-plugin:" + plugin_id
        return PluginActor()

    def status(self):
        identity = self._identity_and_authorize()
        state = self._store.migration_control()
        if state is None:
            raise DomainOwnershipError("domain_migration_control_unavailable")
        self._emit_audit(identity, "status_read", "success")
        return state

    def freeze_core_writer(self, *, reason):
        identity = self._identity_and_authorize()
        if self._plugin_is_active("domain-watcher") is not True:
            raise DomainOwnershipError("domain_migration_plugin_unavailable")
        result = self._store.freeze_core_writer(
            actor_id=identity.subject_id, reason=reason)
        self._emit_audit(identity, "frozen", "accepted")
        return result

    def report_plugin_writer_state(self, *, operation_id, state):
        return self._report_plugin_writer_state(
            plugin_id="domain-watcher", operation_id=operation_id, state=state)

    def _report_plugin_writer_state(self, *, plugin_id, operation_id, state):
        if plugin_id != "domain-watcher" or self._plugin_is_active(plugin_id) is not True:
            raise DomainOwnershipError("domain_migration_plugin_unavailable")
        result = self._store.report_plugin_writer_state(
            operation_id=operation_id,
            actor_id="host-plugin:" + plugin_id, state=state)
        self._emit_audit(self._plugin_actor(plugin_id), "plugin_writer_state", "updated")
        return result

    def _report_plugin_parity(self, *, plugin_id, operation_id, snapshot_id, checksum):
        if plugin_id != "domain-watcher" or self._plugin_is_active(plugin_id) is not True:
            raise DomainOwnershipError("domain_migration_plugin_unavailable")
        try:
            result = self._store.report_plugin_parity(operation_id=operation_id,
                snapshot_id=snapshot_id, actor_id="host-plugin:" + plugin_id,
                checksum=checksum)
        except DomainOwnershipError as exc:
            self._emit_audit(self._plugin_actor(plugin_id), "parity_rejected", "rejected",
                metadata={"reason_code": exc.code})
            raise
        self._emit_audit(self._plugin_actor(plugin_id), "parity_reported", "recorded")
        return result

    def create_snapshot(self, *, operation_id, reason):
        identity = self._identity_and_authorize()
        self._store._safe_reason(reason)
        result = self._store.create_migration_snapshot(
            registry_path=self._registry_path, actor_id=identity.subject_id,
            operation_id=operation_id)
        self._emit_audit(identity, "snapshot_created", "created",
                    count=sum(item["count"] for item in result["sections"].values()))
        return result

    def snapshot_manifest(self, snapshot_id):
        identity = self._identity_and_authorize()
        result = self._store.migration_snapshot_manifest(snapshot_id)
        self._emit_audit(identity, "snapshot_manifest_read", "success")
        return result

    def read_snapshot_page(self, *, snapshot_id, section, cursor=0, limit=100):
        identity = self._identity_and_authorize()
        result = self._store.migration_snapshot_page(
            snapshot_id=snapshot_id, section=section, cursor=cursor, limit=limit)
        self._emit_audit(identity, "snapshot_page_read", "success",
                    count=len(result["rows"]))
        return result

    def stage_crosswalk(self, *, snapshot_id, proposals):
        identity = self._identity_and_authorize()
        if self._plugin_is_active("domain-watcher") is not True:
            raise DomainOwnershipError("domain_migration_plugin_unavailable")
        result = self._store.stage_migration_crosswalk(
            snapshot_id=snapshot_id, actor_id=identity.subject_id,
            proposals=proposals, service_is_active=self._service_is_active)
        self._emit_audit(identity, "crosswalk_staged", "pending",
                    count=len(result))
        return result

    def staged_crosswalk(self, *, snapshot_id):
        identity = self._identity_and_authorize()
        result = self._store.list_migration_crosswalk(snapshot_id=snapshot_id)
        self._emit_audit(identity, "crosswalk_read", "success", count=len(result))
        return result

    def unfreeze_core_writer(self, *, operation_id, reason):
        identity = self._identity_and_authorize()
        self._store._safe_reason(reason)
        result = self._store.unfreeze_core_writer(
            operation_id=operation_id, actor_id=identity.subject_id, reason=reason)
        self._emit_audit(identity, "unfrozen", "accepted")
        return result

    def retire_legacy_reads(self, *, operation_id, snapshot_id, confirmation):
        identity = self._identity_and_authorize()
        if confirmation != "RETIRE_CORE_DOMAIN_SOURCE":
            raise DomainOwnershipError("domain_migration_confirmation_required")
        if self._plugin_is_active("domain-watcher") is not True:
            raise DomainOwnershipError("domain_migration_plugin_unavailable")
        result = self._store.retire_legacy_read_source(
            snapshot_id=snapshot_id, operation_id=operation_id,
            actor_id=identity.subject_id, registry_path=self._registry_path)
        self._emit_audit(identity, "legacy_reads_retired", "accepted")
        return result


class DomainOwnershipMigrationView:
    """Port bound to the single host-approved migration consumer."""

    __slots__ = ("_service", "_plugin_id")

    def __init__(self, service, plugin_id):
        self._service, self._plugin_id = service, plugin_id

    def report_writer_state(self, *, operation_id, state):
        return self._service._report_plugin_writer_state(
            plugin_id=self._plugin_id, operation_id=operation_id, state=state)

    def report_parity(self, *, operation_id, snapshot_id, checksum):
        return self._service._report_plugin_parity(plugin_id=self._plugin_id,
            operation_id=operation_id, snapshot_id=snapshot_id, checksum=checksum)

    def snapshot_manifest(self, snapshot_id):
        return self._service.snapshot_manifest(snapshot_id)

    def read_snapshot_page(self, *, snapshot_id, section, cursor=0, limit=100):
        return self._service.read_snapshot_page(snapshot_id=snapshot_id,
            section=section, cursor=cursor, limit=limit)

    def stage_crosswalk(self, *, snapshot_id, proposals):
        return self._service.stage_crosswalk(snapshot_id=snapshot_id,
                                             proposals=proposals)

    def staged_crosswalk(self, *, snapshot_id):
        return self._service.staged_crosswalk(snapshot_id=snapshot_id)
