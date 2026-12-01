"""Host-owned, audited Domain Ownership migration controls.

This module exposes only immutable snapshots and pending crosswalk proposals.
It never changes Resource Registry records and is not a domain inventory API.
"""
from __future__ import annotations

from dataclasses import asdict, is_dataclass
import hashlib
import json
import re

from .contracts import AuthorizationRequest
from .domain_ownership import (DomainOwnershipError, emit_domain_core_audit,
                              normalize_domain)


class DomainOwnershipMigrationService:
    """Superadmin control plane and plugin-scoped migration snapshot port."""

    def __init__(self, store, *, registry_path, identity, authorization,
                 plugin_is_active, service_is_active, resource_is_active=None,
                 plugin_host_hook=None, audit=None):
        self._store = store
        self._registry_path = registry_path
        self._identity = identity
        self._authorization = authorization
        self._plugin_is_active = plugin_is_active
        self._service_is_active = service_is_active
        self._resource_is_active = resource_is_active
        self._plugin_host_hook = plugin_host_hook
        self._audit_sink = audit

    @staticmethod
    def _canonical_digest(value):
        try:
            raw = json.dumps(value, ensure_ascii=True, sort_keys=True,
                separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError):
            raise DomainOwnershipError("domain_migration_plan_invalid") from None
        return hashlib.sha256(raw).hexdigest()

    def _plugin_hook(self, name, *args):
        if (self._plugin_is_active("domain-watcher") is not True
                or not callable(self._plugin_host_hook)):
            raise DomainOwnershipError("domain_migration_plugin_unavailable")
        try:
            return self._plugin_host_hook("domain-watcher", name, *args)
        except Exception:
            raise DomainOwnershipError("domain_migration_plugin_unavailable") from None

    def _validated_plan(self, *, operation_id, snapshot_id, plan_digest):
        if (not isinstance(plan_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", plan_digest)
                or not isinstance(operation_id, str) or not re.fullmatch(r"dmo_[a-f0-9]{32}", operation_id)
                or not isinstance(snapshot_id, str) or not re.fullmatch(r"dms_[a-f0-9]{32}", snapshot_id)):
            raise DomainOwnershipError("domain_migration_plan_invalid")
        raw = self._plugin_hook("migration_import_plan", plan_digest)
        if not isinstance(raw, dict):
            raise DomainOwnershipError("domain_migration_plan_invalid")
        plan = dict(raw)
        supplied_digest = plan.pop("plan_digest", None)
        for key in ("state", "approved_by_hash", "approved_at", "import_result", "rolled_back_at"):
            plan.pop(key, None)
        if supplied_digest != plan_digest or self._canonical_digest(plan) != plan_digest:
            raise DomainOwnershipError("domain_migration_plan_integrity_failure")
        if (plan.get("operation_id") != operation_id or plan.get("snapshot_id") != snapshot_id
                or type(plan.get("manual_review_count")) is not int
                or plan["manual_review_count"] < 0
                or not isinstance(plan.get("blocked_reason_counts"), dict)
                or any(type(value) is not int or value != 0
                       for value in plan["blocked_reason_counts"].values())):
            raise DomainOwnershipError("domain_migration_plan_requires_review")
        decisions = self._store.list_migration_crosswalk_resolutions(snapshot_id=snapshot_id)
        resolution_ids = sorted(item["resolution_id"] for item in decisions["resolutions"])
        if decisions["revision"]:
            supplied_ids = plan.get("crosswalk_resolution_ids")
            if (plan.get("crosswalk_revision") != decisions["revision"]
                    or not isinstance(supplied_ids, list)
                    or any(not isinstance(value, str)
                           or not re.fullmatch(r"dwr_[a-f0-9]{32}", value)
                           for value in supplied_ids)
                    or supplied_ids != sorted(set(supplied_ids))
                    or supplied_ids != resolution_ids):
                raise DomainOwnershipError("domain_migration_plan_crosswalk_stale")
        elif plan.get("crosswalk_revision", 0) != 0 or plan.get("crosswalk_resolution_ids", []) != []:
            raise DomainOwnershipError("domain_migration_plan_crosswalk_stale")
        candidates, targets = plan.get("candidates"), plan.get("target_rows")
        if (not isinstance(candidates, list) or not isinstance(targets, list)
                or len(candidates) != len(targets)
                or len(candidates) > 100_000
                or plan.get("domain_count") != len(candidates)
                or self._canonical_digest(targets) != plan.get("expected_target_digest")):
            raise DomainOwnershipError("domain_migration_plan_invalid")
        manifest = self._store.migration_snapshot_manifest(snapshot_id)
        if (manifest.get("operation_id") != operation_id
                or manifest.get("sha256") != plan.get("snapshot_sha256")
                or manifest.get("event_watermark") != plan.get("event_watermark")
                or manifest.get("registry_audit_watermark") != plan.get("registry_audit_watermark")):
            raise DomainOwnershipError("domain_migration_plan_snapshot_mismatch")
        sections = {}
        for section in ("core_domains", "core_service_links", "core_ownership_events",
                        "registry_resources", "registry_relations", "registry_audit"):
            count = manifest["sections"][section]["count"]
            rows, cursor = [], 0
            while True:
                page = self._store.migration_snapshot_page(snapshot_id=snapshot_id,
                    section=section, cursor=cursor, limit=min(100, max(1, count - cursor)))
                rows.extend(page["rows"])
                next_cursor = page.get("next_cursor")
                if next_cursor is None:
                    break
                if (type(next_cursor) is not int
                        or next_cursor != cursor + len(page["rows"])
                        or next_cursor <= cursor):
                    raise DomainOwnershipError("domain_migration_snapshot_unavailable")
                cursor = next_cursor
            if len(rows) != count:
                raise DomainOwnershipError("domain_migration_snapshot_unavailable")
            sections[section] = rows
        core_by_id = {row.get("id"): row for row in sections["core_domains"]}
        registry_by_id = {row.get("id"): row for row in sections["registry_resources"]}
        relation_by_id = {row.get("id"): row for row in sections["registry_relations"]}
        target_ids, target_names = set(), set()
        for candidate, target in zip(candidates, targets):
            if not isinstance(candidate, dict) or not isinstance(target, dict):
                raise DomainOwnershipError("domain_migration_plan_invalid")
            account_id = candidate.get("account_id")
            source_id = candidate.get("source_ref")
            target_id = candidate.get("target_domain_id")
            domain_name = candidate.get("canonical_domain")
            if (not isinstance(account_id, str) or not account_id
                    or not isinstance(target_id, str) or target.get("id") != target_id
                    or target.get("account_id") != account_id
                    or not isinstance(domain_name, str)
                    or normalize_domain(domain_name) != domain_name
                    or target.get("name") != domain_name
                    or target_id in target_ids or domain_name in target_names):
                raise DomainOwnershipError("domain_migration_plan_target_mismatch")
            target_ids.add(target_id)
            target_names.add(domain_name)
            source = core_by_id.get(source_id) if source_id else None
            if source_id and (source is None or source.get("account_id") != account_id
                    or source.get("canonical_domain") != domain_name):
                raise DomainOwnershipError("domain_migration_plan_source_mismatch")
            links = candidate.get("service_links", [])
            if not isinstance(links, list):
                raise DomainOwnershipError("domain_migration_plan_registry_mismatch")
            for link in links:
                if not isinstance(link, dict) or link.get("account_id") != account_id:
                    raise DomainOwnershipError("domain_migration_plan_registry_mismatch")
                resource = registry_by_id.get(link.get("resource_id"))
                if (resource is None or resource.get("account_id") != account_id
                        or resource.get("provider_id") != link.get("plugin_id")
                        or resource.get("resource_type") != link.get("resource_type")
                        or resource.get("status") != "active"
                        or resource.get("provider_active") is not True
                        or resource.get("provider_epoch_current") is not True
                        or link.get("plugin_id") not in {"domain-watcher", "maily"}):
                    raise DomainOwnershipError("domain_migration_plan_registry_mismatch")
                try:
                    service_active = self._service_is_active(
                        account_id, resource.get("service_id"), link.get("plugin_id")) is True
                except Exception:
                    service_active = False
                if not service_active:
                    raise DomainOwnershipError("domain_migration_plan_registry_mismatch")
            target_links = target.get("service_links", [])
            if not isinstance(target_links, list):
                raise DomainOwnershipError("domain_migration_plan_registry_mismatch")
            for link in target_links:
                if (not isinstance(link, dict) or link.get("account_id") != account_id
                        or link not in links):
                    raise DomainOwnershipError("domain_migration_plan_registry_mismatch")
            hosting_relations = target.get("hosting_relations", [])
            if not isinstance(hosting_relations, list):
                raise DomainOwnershipError("domain_migration_plan_registry_mismatch")
            for relation in hosting_relations:
                if not isinstance(relation, dict):
                    raise DomainOwnershipError("domain_migration_plan_registry_mismatch")
                source_resource = registry_by_id.get(relation.get("resource_id"))
                relation_row = relation_by_id.get(relation.get("relation_id"))
                if (relation_row is None or source_resource is None
                        or relation_row.get("account_id") != account_id
                        or relation_row.get("provider_id") != "domain-watcher"
                        or relation_row.get("relation_type") != "domain-watcher.domain.hosted_on"
                        or relation_row.get("provider_active") is not True
                        or relation_row.get("provider_epoch") != relation_row.get("current_epoch")
                        or relation_row.get("source_type") != "domain"
                        or relation_row.get("source_status") != "active"
                        or relation_row.get("target_status") != "active"
                        or relation_row.get("source_id") != relation.get("resource_id")
                        or relation_row.get("target_id") != relation.get("target_id")
                        or relation_row.get("status") != "active"
                        or source_resource.get("account_id") != account_id):
                    raise DomainOwnershipError("domain_migration_plan_registry_mismatch")
        for decision in decisions["resolutions"]:
            matches = [candidate for candidate in candidates
                if candidate.get("source_ref") == decision["source_domain_id"]
                and candidate.get("account_id") == decision["account_id"]
                and candidate.get("canonical_domain") == decision["canonical_domain"]
                and any(isinstance(link, dict)
                    and link.get("plugin_id") == "domain-watcher"
                    and link.get("resource_type") == "domain"
                    and link.get("resource_id") == decision["resource_id"]
                    and link.get("account_id") == decision["account_id"]
                    for link in candidate.get("service_links", []))]
            if len(matches) != 1:
                raise DomainOwnershipError("domain_migration_plan_crosswalk_stale")
        if plan["manual_review_count"] != 0:
            raise DomainOwnershipError("domain_migration_plan_requires_review")
        return plan, manifest, sections

    def approve_import_plan(self, *, operation_id, snapshot_id, plan_digest):
        identity = self._identity_and_authorize()
        state = self._store.migration_control()
        if (self._plugin_is_active("domain-watcher") is not True or not state
                or state.get("core_frozen") != 1
                or state.get("operation_id") != operation_id
                or state.get("plugin_writer_state") != "frozen"):
            raise DomainOwnershipError("domain_migration_writers_not_frozen")
        plan, manifest, _ = self._validated_plan(operation_id=operation_id,
            snapshot_id=snapshot_id, plan_digest=plan_digest)
        result = self._store.approve_migration_import_plan(
            operation_id=operation_id, snapshot_id=snapshot_id, actor_id=identity.subject_id,
            plan_digest=plan_digest, snapshot_checksum=manifest["sha256"],
            event_watermark=manifest["event_watermark"],
            registry_audit_watermark=manifest["registry_audit_watermark"],
            expected_target_digest=plan["expected_target_digest"],
            domain_count=plan["domain_count"],
            plan_json=json.dumps(plan, ensure_ascii=True, sort_keys=True,
                separators=(",", ":"), allow_nan=False))
        self._emit_audit(identity, "import_plan_approved", "accepted",
            count=plan["domain_count"])
        return result

    def assert_import_plan_approved(self, *, operation_id, snapshot_id, plan_digest):
        state = self._store.migration_control()
        if (not state or state.get("core_frozen") != 1
                or state.get("operation_id") != operation_id
                or state.get("plugin_writer_state") != "frozen"):
            raise DomainOwnershipError("domain_migration_writers_not_frozen")
        row = self._store.migration_import_plan(operation_id=operation_id,
            snapshot_id=snapshot_id, plan_digest=plan_digest)
        if row.get("state") not in {"approved", "verified"}:
            raise DomainOwnershipError("domain_migration_plan_not_approved")
        self._validated_plan(operation_id=operation_id, snapshot_id=snapshot_id,
            plan_digest=plan_digest)
        return {"plan_digest": plan_digest, "state": row["state"]}

    def verify_import(self, *, operation_id, snapshot_id, plan_digest):
        identity = self._identity_and_authorize()
        self.assert_import_plan_approved(operation_id=operation_id,
            snapshot_id=snapshot_id, plan_digest=plan_digest)
        evidence = self._plugin_hook("verify_import", operation_id, snapshot_id, plan_digest)
        if is_dataclass(evidence):
            evidence = asdict(evidence)
        if not isinstance(evidence, dict):
            raise DomainOwnershipError("domain_migration_import_evidence_invalid")
        plan, _, _ = self._validated_plan(operation_id=operation_id,
            snapshot_id=snapshot_id, plan_digest=plan_digest)
        required = {"schema_version", "operation_id", "snapshot_id", "plan_digest",
            "snapshot_sha256", "event_watermark", "registry_audit_watermark",
            "target_digest", "domain_count", "history_counts", "history_digests",
            "writer_state", "plugin_version", "verified"}
        if (set(evidence) != required or evidence.get("schema_version") != 1
                or evidence.get("verified") is not True
                or evidence.get("operation_id") != operation_id
                or evidence.get("snapshot_id") != snapshot_id
                or evidence.get("plan_digest") != plan_digest
                or evidence.get("snapshot_sha256") != plan.get("snapshot_sha256")
                or evidence.get("event_watermark") != plan.get("event_watermark")
                or evidence.get("registry_audit_watermark") != plan.get("registry_audit_watermark")
                or evidence.get("target_digest") != plan.get("expected_target_digest")
                or evidence.get("domain_count") != plan.get("domain_count")
                or evidence.get("writer_state") != "frozen"
                or not isinstance(evidence.get("plugin_version"), str)
                or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", evidence["plugin_version"]) is None
                or not isinstance(evidence.get("history_counts"), dict)
                or not isinstance(evidence.get("history_digests"), dict)
                or set(evidence["history_counts"]) != set(plan.get("histories", {}))
                or set(evidence["history_digests"]) != set(plan.get("histories", {}))):
            raise DomainOwnershipError("domain_migration_import_evidence_invalid")
        for section, rows in plan["histories"].items():
            if (evidence["history_counts"].get(section) != len(rows)
                    or evidence["history_digests"].get(section) != self._canonical_digest(rows)):
                raise DomainOwnershipError("domain_migration_import_evidence_invalid")
        stored = self._store.record_migration_import_verification(
            operation_id=operation_id, snapshot_id=snapshot_id, plan_digest=plan_digest,
            evidence_json=json.dumps(evidence, ensure_ascii=True, sort_keys=True,
                separators=(",", ":"), allow_nan=False), actor_id=identity.subject_id)
        self._emit_audit(identity, "import_verified", "accepted", count=evidence["domain_count"])
        return stored

    def record_import_rollback(self, *, operation_id, snapshot_id, plan_digest):
        identity = self._identity_and_authorize()
        state = self._store.migration_control()
        if (not state or state.get("core_frozen") != 1
                or state.get("operation_id") != operation_id
                or state.get("plugin_writer_state") != "frozen"
                or state.get("legacy_read_retired") == 1):
            raise DomainOwnershipError("domain_migration_rollback_not_allowed")
        self._store.migration_import_plan(operation_id=operation_id,
            snapshot_id=snapshot_id, plan_digest=plan_digest)
        plugin_state = self._plugin_hook("migration_import_state", plan_digest)
        if (not isinstance(plugin_state, dict)
                or plugin_state.get("operation_id") != operation_id
                or plugin_state.get("snapshot_id") != snapshot_id
                or plugin_state.get("plan_digest") != plan_digest
                or plugin_state.get("state") != "rolled_back"):
            raise DomainOwnershipError("domain_migration_rollback_evidence_required")
        result = self._store.record_migration_import_rollback(
            operation_id=operation_id, snapshot_id=snapshot_id,
            plan_digest=plan_digest, actor_id=identity.subject_id)
        self._emit_audit(identity, "import_rolled_back", "accepted")
        return result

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
        if state == "unfrozen":
            self.assert_plugin_writer_unfreeze_allowed(operation_id=operation_id)
            control = self._store.migration_control()
            if control.get("legacy_read_retired") == 1:
                status = self._plugin_hook("migration_writer_state")
                if (not isinstance(status, dict)
                        or status.get("state") not in {"unfreezing", "unfrozen"}
                        or status.get("operation_id") != operation_id):
                    raise DomainOwnershipError("domain_migration_cutover_evidence_required")
        result = self._store.report_plugin_writer_state(
            operation_id=operation_id,
            actor_id="host-plugin:" + plugin_id, state=state)
        self._emit_audit(self._plugin_actor(plugin_id), "plugin_writer_state", "updated")
        return result

    def assert_plugin_writer_unfreeze_allowed(self, *, operation_id):
        state = self._store.migration_control()
        if (not state or state.get("core_frozen") != 1
                or state.get("operation_id") != operation_id):
            raise DomainOwnershipError("domain_migration_writers_not_frozen")
        if state.get("plugin_writer_state") == "unfrozen":
            if state.get("legacy_read_retired") == 1 and state.get("domainer_writer_active") == 1:
                return {"allowed": True, "state": "active"}
            raise DomainOwnershipError("domain_migration_writers_not_frozen")
        digest = state.get("plugin_import_plan_digest")
        if state.get("plugin_import_verified") == 1:
            plan = self._store.migration_import_plan(operation_id=operation_id,
                snapshot_id=state.get("plugin_parity_snapshot_id"), plan_digest=digest)
            if state.get("legacy_read_retired") == 1:
                if plan.get("state") != "verified":
                    raise DomainOwnershipError("domain_migration_cutover_evidence_required")
            elif plan.get("state") != "rolled_back":
                raise DomainOwnershipError("domain_migration_import_rollback_required")
        return {"allowed": True, "state": "authorized"}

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

    def crosswalk_resolutions(self, *, snapshot_id):
        """Return the latest host decisions, never the decision reason text."""
        identity = self._identity_and_authorize()
        result = self._store.list_migration_crosswalk_resolutions(snapshot_id=snapshot_id)
        self._emit_audit(identity, "crosswalk_resolutions_read", "success",
                         count=len(result["resolutions"]))
        return result

    def resolve_crosswalk(self, *, snapshot_id, proposal_id, source_domain_id,
                          account_id, resource_id, reason):
        identity = self._identity_and_authorize()
        if (self._plugin_is_active("domain-watcher") is not True
                or not callable(self._resource_is_active)):
            raise DomainOwnershipError("domain_migration_plugin_unavailable")
        self._store._safe_reason(reason)
        result = self._store.resolve_migration_crosswalk(
            snapshot_id=snapshot_id, proposal_id=proposal_id,
            source_domain_id=source_domain_id, account_id=account_id,
            resource_id=resource_id, actor_id=identity.subject_id,
            reason=reason, service_is_active=self._service_is_active,
            resource_is_active=self._resource_is_active)
        self._emit_audit(identity, "crosswalk_resolved", "accepted", count=1,
            metadata={"resolution_id_hash": hashlib.sha256(
                result["resolution_id"].encode()).hexdigest()[:24]})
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

    def crosswalk_resolutions(self, *, snapshot_id):
        return self._service.crosswalk_resolutions(snapshot_id=snapshot_id)

    def approve_import_plan(self, *, operation_id, snapshot_id, plan_digest):
        return self._service.approve_import_plan(operation_id=operation_id,
            snapshot_id=snapshot_id, plan_digest=plan_digest)

    def assert_import_plan_approved(self, *, operation_id, snapshot_id, plan_digest):
        return self._service.assert_import_plan_approved(operation_id=operation_id,
            snapshot_id=snapshot_id, plan_digest=plan_digest)

    def verify_import(self, *, operation_id, snapshot_id, plan_digest):
        return self._service.verify_import(operation_id=operation_id,
            snapshot_id=snapshot_id, plan_digest=plan_digest)

    def record_import_rollback(self, *, operation_id, snapshot_id, plan_digest):
        return self._service.record_import_rollback(operation_id=operation_id,
            snapshot_id=snapshot_id, plan_digest=plan_digest)

    def assert_writer_unfreeze_allowed(self, *, operation_id):
        return self._service.assert_plugin_writer_unfreeze_allowed(
            operation_id=operation_id)
