"""Pure, redacted planning tools for Core/Domain Watcher consolidation.

This module deliberately has no Core database adapter and performs no import or
cutover. Inputs must come from a complete, authorized export/snapshot adapter.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
import secrets
from typing import Mapping, Protocol, Sequence

from .contracts import Domain, Monitor
from .security import canonical_domain


CORE_STATES = frozenset({"pending_verification", "active", "expired", "unlinked"})
CHALLENGE_SOURCES = frozenset({"domain_watcher", "core_domain_ownership"})


class ConsolidationInputError(ValueError):
    """The supplied snapshot is incomplete or violates its declared contract."""


@dataclass(frozen=True)
class ServiceLinkSnapshot:
    plugin_id: str
    resource_type: str
    resource_ref: str
    service_ref: str | None = None
    state: str = "active"
    link_ref: str | None = field(default=None, repr=False)
    domain_ref: str | None = field(default=None, repr=False)
    account_id: str | None = field(default=None, repr=False)
    linked_at: str | None = None
    actor_ref: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class VerificationChallengeSnapshot:
    source: str
    account_id: str
    token_sha256: str = field(repr=False)
    expires_at: str
    record_name: str
    value_prefix: str
    failures: int = 0
    attempt_limit: int | None = None
    state: str = "pending_verification"

    def validate(self, *, canonical_name: str | None = None) -> None:
        if self.source not in CHALLENGE_SOURCES:
            raise ConsolidationInputError("challenge_source_invalid")
        if not isinstance(self.account_id, str) or not self.account_id:
            raise ConsolidationInputError("challenge_account_missing")
        if re.fullmatch(r"[a-f0-9]{64}", self.token_sha256 or "") is None:
            raise ConsolidationInputError("challenge_hash_invalid")
        if self.state != "pending_verification":
            raise ConsolidationInputError("challenge_not_pending")
        if type(self.failures) is not int or self.failures < 0:
            raise ConsolidationInputError("challenge_failures_invalid")
        if self.attempt_limit is not None and (
                type(self.attempt_limit) is not int or self.attempt_limit < 1
                or self.failures >= self.attempt_limit):
            raise ConsolidationInputError("challenge_attempt_limit_invalid")
        try:
            expiry = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError) as exc:
            raise ConsolidationInputError("challenge_expiry_invalid") from exc
        if expiry.tzinfo is None:
            raise ConsolidationInputError("challenge_expiry_timezone_required")
        if not isinstance(self.record_name, str) or not self.record_name:
            raise ConsolidationInputError("challenge_record_name_missing")
        if not isinstance(self.value_prefix, str):
            raise ConsolidationInputError("challenge_value_format_invalid")
        if canonical_name is not None:
            expected = {
                "domain_watcher": ("_47flare-verification." + canonical_name,
                                   "47flare-verification="),
                "core_domain_ownership": ("_47flare-verify." + canonical_name, ""),
            }[self.source]
            if (self.record_name, self.value_prefix) != expected:
                raise ConsolidationInputError("challenge_convention_mismatch")


@dataclass(frozen=True)
class CoreDomainSnapshot:
    source_ref: str = field(repr=False)
    domain: str = field(repr=False)
    account_id: str | None = field(repr=False)
    state: str
    created_at: str
    updated_at: str
    verification_method: str | None = None
    verified_at: str | None = None
    challenge: VerificationChallengeSnapshot | None = field(default=None, repr=False)
    service_links: tuple[ServiceLinkSnapshot, ...] = ()
    normalization_finding: str | None = None

    def validate(self) -> None:
        if not self.source_ref or self.state not in CORE_STATES:
            raise ConsolidationInputError("core_domain_record_invalid")
        canonical_name = canonical_domain(self.domain)
        if self.state == "pending_verification":
            if self.challenge is None:
                raise ConsolidationInputError("pending_challenge_missing")
            self.challenge.validate(canonical_name=canonical_name)


@dataclass(frozen=True)
class RegistryResourceSnapshot:
    resource_ref: str = field(repr=False)
    resource_type: str
    fqdn: str = field(repr=False)
    account_id: str | None = field(repr=False)
    provider_id: str
    service_id: str = field(repr=False)
    status: str
    revision: int
    provider_epoch: int | None = None
    current_provider_epoch: int | None = None
    incarnation: int | None = None
    provider_active: bool | None = None
    created_at: str | None = None
    updated_at: str | None = None


@dataclass(frozen=True)
class RegistryRelationSnapshot:
    relation_ref: str = field(repr=False)
    relation_type: str
    source_ref: str = field(repr=False)
    target_ref: str = field(repr=False)
    state: str
    account_id: str | None = field(default=None, repr=False)
    provider_id: str | None = None
    provider_epoch: int | None = None
    current_provider_epoch: int | None = None
    provider_active: bool | None = None
    revision: int | None = None
    source_type: str | None = None
    source_status: str | None = None
    target_type: str | None = None
    target_status: str | None = None
    created_at: str | None = None
    updated_at: str | None = None


@dataclass(frozen=True)
class PluginRelationSnapshot:
    domain_id: str = field(repr=False)
    resource_ref: str = field(repr=False)
    relation_ref: str = field(repr=False)
    target_ref: str = field(repr=False)
    state: str


@dataclass(frozen=True)
class PluginSnapshot:
    domains: tuple[Domain, ...]
    monitors: tuple[Monitor, ...] = ()
    pending_challenges: tuple[tuple[str, VerificationChallengeSnapshot], ...] = ()
    resource_links: tuple[tuple[str, str], ...] = ()
    hosting_relations: tuple[PluginRelationSnapshot, ...] = ()
    complete: bool = True
    frozen_operation_id: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class RegistrySnapshot:
    resources: tuple[RegistryResourceSnapshot, ...] = ()
    relations: tuple[RegistryRelationSnapshot, ...] = ()
    complete: bool = True
    audit_rows: tuple[Mapping[str, object], ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class CoreExportSnapshot:
    """Normalized input DTO; not an Atlas SDK type or Core endpoint."""
    snapshot_ref: str = field(repr=False)
    complete: bool
    records: tuple[CoreDomainSnapshot, ...]
    generated_at: str
    schema_version: str
    operation_id: str | None = field(default=None, repr=False)
    expires_at: str | None = None
    event_watermark: int | None = None
    registry_audit_watermark: int | None = None
    historical_sections: Mapping[str, tuple[Mapping[str, object], ...]] = field(
        default_factory=dict, repr=False)


@dataclass(frozen=True)
class Finding:
    code: str
    subject_ref: str
    severity: str = "review"


@dataclass(frozen=True)
class ReconciliationReport:
    counts: Mapping[str, int]
    findings: tuple[Finding, ...]
    snapshot_complete: bool

    def safe_dict(self) -> dict[str, object]:
        """Serialize only aggregate counts and keyed, non-reversible references."""
        return {"snapshot_complete": self.snapshot_complete,
                "counts": dict(sorted(self.counts.items())),
                "findings": [{"code": f.code, "subject_ref": f.subject_ref,
                              "severity": f.severity} for f in self.findings]}


@dataclass(frozen=True)
class ImportCandidate:
    operation: str
    source_ref: str = field(repr=False)
    target_domain_id: str = field(repr=False)
    canonical_domain: str = field(repr=False)
    account_id: str = field(repr=False)
    created_at: str
    updated_at: str
    verified_at: str | None = None
    challenge: VerificationChallengeSnapshot | None = field(default=None, repr=False)
    service_links: tuple[ServiceLinkSnapshot, ...] = field(default=(), repr=False)
    verification_method: str | None = None


@dataclass(frozen=True)
class ImportPlan:
    plan_ref: str
    snapshot_ref: str = field(repr=False)
    candidates: tuple[ImportCandidate, ...] = field(repr=False)
    manual_review_count: int
    blocked_reason_counts: Mapping[str, int]


class AuthorizedSnapshotSource(Protocol):
    """Future adapter boundary; implementation requires an Atlas-approved export."""
    def export_complete_snapshot(self) -> CoreExportSnapshot: ...


class StagedImportPort(Protocol):
    """Optional, plugin-owned staging adapter; never the live DomainRepository."""
    def transaction(self): ...
    def read_plan(self, plan_ref: str) -> tuple[ImportCandidate, ...] | None: ...
    def write_plan(self, plan_ref: str, snapshot_ref: str,
                   candidates: Sequence[ImportCandidate]) -> None: ...
    def delete_plan(self, plan_ref: str) -> None: ...


def new_report_key() -> bytes:
    """Return an ephemeral HMAC key; never persist or log it."""
    return secrets.token_bytes(32)


def _subject_ref(key: bytes, kind: str, value: str) -> str:
    digest = hmac.new(key, (kind + "\0" + value).encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[:20]


def _group_by_domain(records, value_getter):
    grouped = defaultdict(list)
    invalid = []
    for record in records:
        value = value_getter(record)
        try:
            grouped[canonical_domain(value)].append(record)
        except (TypeError, ValueError):
            invalid.append(record)
    return grouped, invalid


def _state_matches(core: CoreDomainSnapshot, plugin: Domain | None,
                   challenge_present: bool) -> bool:
    if core.state == "active":
        return bool(plugin and plugin.verified and not plugin.archived
                    and plugin.account_id == core.account_id)
    if core.state == "pending_verification":
        return bool(challenge_present and core.challenge is not None
                    and core.challenge.account_id == core.account_id)
    if core.state == "expired":
        return bool(plugin is None or (not plugin.verified and not plugin.archived))
    if core.state == "unlinked":
        return bool(plugin and plugin.account_id is None and not plugin.verified)
    return False


def reconcile_snapshots(core: CoreExportSnapshot, plugin: PluginSnapshot,
                        registry: RegistrySnapshot, *, fingerprint_key: bytes) -> ReconciliationReport:
    """Compare snapshots without mutating data or exposing domain/account IDs."""
    if not isinstance(fingerprint_key, bytes) or len(fingerprint_key) < 32:
        raise ConsolidationInputError("report_key_invalid")
    if not core.complete:
        raise ConsolidationInputError("core_snapshot_incomplete")
    if not plugin.complete:
        raise ConsolidationInputError("plugin_snapshot_incomplete")
    if not registry.complete:
        raise ConsolidationInputError("registry_snapshot_incomplete")
    for record in core.records:
        record.validate()

    counts = Counter({name: 0 for name in (
        "core_records", "plugin_records", "registry_records", "matched",
        "core_only", "plugin_only", "association_matches", "association_conflicts",
        "state_matches", "state_conflicts", "duplicate_core_names",
        "duplicate_plugin_names", "invalid_domain_records", "registry_missing",
        "registry_duplicates", "registry_account_conflicts", "orphan_monitors",
        "pending_core_challenges", "pending_plugin_challenges",
        "service_relation_inconsistencies", "core_service_link_inconsistencies",
        "registry_stale_resources")})
    findings: list[Finding] = []

    for row in core.records:
        if row.normalization_finding:
            findings.append(Finding(row.normalization_finding,
                _subject_ref(fingerprint_key, "core-ref", row.source_ref)))

    core_by_name, invalid_core = _group_by_domain(core.records, lambda row: row.domain)
    plugin_by_name, invalid_plugin = _group_by_domain(plugin.domains, lambda row: row.name)
    all_names = set(core_by_name) | set(plugin_by_name)
    counts["core_records"] = len(core.records)
    counts["plugin_records"] = len(plugin.domains)
    counts["registry_records"] = len(registry.resources)
    counts["invalid_domain_records"] = len(invalid_core) + len(invalid_plugin)

    for row in invalid_core:
        findings.append(Finding("core_domain_invalid",
            _subject_ref(fingerprint_key, "core-ref", row.source_ref)))
    for row in invalid_plugin:
        findings.append(Finding("plugin_domain_invalid",
            _subject_ref(fingerprint_key, "plugin-ref", row.id)))

    duplicate_names = set()
    for name, rows in core_by_name.items():
        if len(rows) > 1:
            duplicate_names.add(name)
            counts["duplicate_core_names"] += 1
            findings.append(Finding("duplicate_core_domain",
                _subject_ref(fingerprint_key, "domain", name)))
    for name, rows in plugin_by_name.items():
        if len(rows) > 1:
            duplicate_names.add(name)
            counts["duplicate_plugin_names"] += 1
            findings.append(Finding("duplicate_plugin_domain",
                _subject_ref(fingerprint_key, "domain", name)))

    challenge_by_name = {}
    for name, challenge in plugin.pending_challenges:
        canonical = canonical_domain(name)
        challenge.validate(canonical_name=canonical)
        if canonical in challenge_by_name:
            findings.append(Finding("duplicate_plugin_challenge",
                _subject_ref(fingerprint_key, "domain", canonical)))
        challenge_by_name[canonical] = challenge
    counts["pending_core_challenges"] = sum(
        1 for row in core.records if row.challenge is not None and row.state == "pending_verification")
    counts["pending_plugin_challenges"] = len(plugin.pending_challenges)

    for name in sorted(all_names):
        core_rows, plugin_rows = core_by_name.get(name, []), plugin_by_name.get(name, [])
        if name in duplicate_names:
            continue
        if core_rows and not plugin_rows:
            counts["core_only"] += 1
            findings.append(Finding("core_only_domain",
                _subject_ref(fingerprint_key, "domain", name)))
            continue
        if plugin_rows and not core_rows:
            counts["plugin_only"] += 1
            findings.append(Finding("plugin_only_domain",
                _subject_ref(fingerprint_key, "domain", name)))
            continue
        if not core_rows or not plugin_rows:
            continue
        counts["matched"] += 1
        core_row, plugin_row = core_rows[0], plugin_rows[0]
        if core_row.account_id == plugin_row.account_id:
            counts["association_matches"] += 1
        else:
            counts["association_conflicts"] += 1
            findings.append(Finding("association_conflict",
                _subject_ref(fingerprint_key, "domain", name)))
        pending = challenge_by_name.get(name)
        if _state_matches(core_row, plugin_row, pending is not None):
            counts["state_matches"] += 1
        else:
            counts["state_conflicts"] += 1
            findings.append(Finding("state_conflict",
                _subject_ref(fingerprint_key, "domain", name)))

    plugin_ids = {row.id for row in plugin.domains}
    for monitor in plugin.monitors:
        if monitor.domain_id not in plugin_ids:
            counts["orphan_monitors"] += 1
            findings.append(Finding("orphan_monitor",
                _subject_ref(fingerprint_key, "monitor", monitor.id)))

    resource_by_ref = {row.resource_ref: row for row in registry.resources}
    registry_by_name = defaultdict(list)
    for resource in registry.resources:
        if (resource.resource_type == "domain" and resource.provider_id == "domain-watcher"
                and resource.status == "active"):
            if (resource.provider_active is False or
                    (resource.provider_epoch is not None and
                     resource.current_provider_epoch != resource.provider_epoch)):
                counts["registry_stale_resources"] += 1
                findings.append(Finding("registry_provider_stale",
                    _subject_ref(fingerprint_key, "resource-ref", resource.resource_ref)))
                continue
            try:
                registry_by_name[canonical_domain(resource.fqdn)].append(resource)
            except (TypeError, ValueError):
                findings.append(Finding("registry_domain_invalid",
                    _subject_ref(fingerprint_key, "resource-ref", resource.resource_ref)))
    for domain in plugin.domains:
        if domain.account_id is None or domain.archived:
            continue
        try:
            name = canonical_domain(domain.name)
        except ValueError:
            continue
        rows = registry_by_name.get(name, [])
        if not rows:
            counts["registry_missing"] += 1
            findings.append(Finding("registry_resource_missing",
                _subject_ref(fingerprint_key, "domain", name)))
        elif len(rows) > 1:
            counts["registry_duplicates"] += 1
            findings.append(Finding("registry_resource_duplicate",
                _subject_ref(fingerprint_key, "domain", name)))
        elif rows[0].account_id != domain.account_id:
            counts["registry_account_conflicts"] += 1
            findings.append(Finding("registry_account_conflict",
                _subject_ref(fingerprint_key, "domain", name)))

    for domain_id, resource_ref in plugin.resource_links:
        linked_resource = resource_by_ref.get(resource_ref)
        plugin_domain = next((row for row in plugin.domains if row.id == domain_id), None)
        if linked_resource is None:
            findings.append(Finding("plugin_resource_link_missing",
                _subject_ref(fingerprint_key, "plugin-domain-ref", domain_id)))
        elif (plugin_domain is None or linked_resource.status != "active"
              or linked_resource.provider_id != "domain-watcher"
              or linked_resource.resource_type != "domain"
              or linked_resource.account_id != plugin_domain.account_id
              or canonical_domain(linked_resource.fqdn) != canonical_domain(plugin_domain.name)):
            counts["registry_account_conflicts"] += 1
            findings.append(Finding("registry_resource_inconsistent",
                _subject_ref(fingerprint_key, "plugin-domain-ref", domain_id)))
    active_registry_relations = {row.relation_ref: row for row in registry.relations
        if row.relation_type == "domain-watcher.domain.hosted_on" and row.state == "active"}
    for link in plugin.hosting_relations:
        actual = active_registry_relations.get(link.relation_ref)
        inconsistent = (actual is None or actual.source_ref != link.resource_ref
            or actual.target_ref != link.target_ref or actual.provider_active is False
            or (actual.provider_epoch is not None and
                actual.current_provider_epoch != actual.provider_epoch)
            or (actual.source_status is not None and actual.source_status != "active")
            or (actual.target_status is not None and actual.target_status != "active"))
        if link.state == "active" and inconsistent:
            counts["service_relation_inconsistencies"] += 1
            findings.append(Finding("hosting_relation_conflict",
                _subject_ref(fingerprint_key, "plugin-domain-ref", link.domain_id)))
    local_active = {row.relation_ref for row in plugin.hosting_relations if row.state == "active"}
    for relation_ref, relation in active_registry_relations.items():
        if relation_ref not in local_active:
            counts["service_relation_inconsistencies"] += 1
            findings.append(Finding("registry_relation_untracked",
                _subject_ref(fingerprint_key, "relation-ref", relation_ref)))

    core_service_refs = {link.resource_ref for row in core.records for link in row.service_links
                         if link.state == "active" and link.plugin_id == "domain-watcher"}
    core_domain_ids = {row.source_ref for row in core.records}
    core_domain_accounts = {row.source_ref: row.account_id for row in core.records}
    for link in core.historical_sections.get("core_service_links", ()):
        domain_ref = link.get("domain_id")
        inconsistent = (domain_ref not in core_domain_ids or
            (domain_ref in core_domain_ids and link.get("account_id") !=
             core_domain_accounts.get(domain_ref)) or not link.get("plugin_id") or
            not link.get("service_id") or not link.get("resource_id"))
        if inconsistent:
            counts["core_service_link_inconsistencies"] += 1
            findings.append(Finding("core_service_link_orphan_or_inconsistent",
                _subject_ref(fingerprint_key, "service-link-ref", str(link.get("id", "unknown")))))
    for resource_ref in core_service_refs:
        if resource_ref not in resource_by_ref:
            counts["core_service_link_inconsistencies"] += 1
            findings.append(Finding("core_service_link_missing_resource",
                _subject_ref(fingerprint_key, "resource-ref", resource_ref)))

    return ReconciliationReport(dict(counts), tuple(findings), core.complete)


def build_import_plan(core: CoreExportSnapshot, plugin: PluginSnapshot,
                      report: ReconciliationReport, *, plan_key: bytes) -> ImportPlan:
    """Plan safe inserts only; never plans a transfer or overwrites a plugin row."""
    if not core.complete or not report.snapshot_complete:
        raise ConsolidationInputError("complete_snapshot_required")
    if not isinstance(plan_key, bytes) or len(plan_key) < 32:
        raise ConsolidationInputError("plan_key_invalid")
    plugin_by_name, _invalid = _group_by_domain(plugin.domains, lambda row: row.name)
    core_by_name, _invalid = _group_by_domain(core.records, lambda row: row.domain)
    duplicate_core = {name for name, rows in core_by_name.items() if len(rows) != 1}
    duplicate_plugin = {name for name, rows in plugin_by_name.items() if len(rows) != 1}
    plugin_domain_ids = {row.id for row in plugin.domains}
    resource_to_domain = defaultdict(list)
    for domain_id, resource_ref in plugin.resource_links:
        resource_to_domain[resource_ref].append(domain_id)
    challenge_by_name = {canonical_domain(name): challenge
                         for name, challenge in plugin.pending_challenges}
    candidates, blocked = [], Counter()
    for name, rows in sorted(core_by_name.items()):
        record = rows[0]
        if name in duplicate_core or name in duplicate_plugin:
            blocked["duplicate_name"] += 1
            continue
        if name in plugin_by_name:
            current = plugin_by_name[name][0]
            if current.account_id != record.account_id:
                blocked["association_conflict_no_transfer"] += 1
            else:
                blocked["already_present_no_overwrite"] += 1
            continue
        if not record.account_id:
            blocked["unassociated_manual_review"] += 1
            continue
        if record.state == "active" and record.verified_at:
            operation, challenge = "insert_active", None
        elif record.state == "pending_verification" and record.challenge is not None:
            record.challenge.validate(canonical_name=name)
            if record.challenge.account_id != record.account_id:
                blocked["challenge_account_conflict"] += 1
                continue
            operation, challenge = "insert_pending_preserve_challenge", record.challenge
        else:
            blocked["state_requires_manual_review"] += 1
            continue
        linked_refs = tuple(link.resource_ref for link in record.service_links
                            if link.plugin_id == "domain-watcher" and link.state == "active"
                            and link.resource_type == "domain")
        mapped_ids = tuple(dict.fromkeys(domain_id for ref in linked_refs
            for domain_id in resource_to_domain.get(ref, ())))
        if len(mapped_ids) > 1:
            blocked["ambiguous_plugin_resource_mapping"] += 1
            continue
        target_domain_id = mapped_ids[0] if mapped_ids else record.source_ref
        if target_domain_id in plugin_domain_ids:
            blocked["domain_id_collision"] += 1
            continue
        candidates.append(ImportCandidate(operation, record.source_ref, target_domain_id, name,
            record.account_id, record.created_at, record.updated_at,
            record.verified_at, challenge, record.service_links,
            record.verification_method))

    canonical_plan = json.dumps({"snapshot": core.snapshot_ref,
        "candidates": [(item.operation, item.source_ref, item.target_domain_id, item.canonical_domain,
                        item.account_id) for item in candidates],
        "blocked": sorted(blocked.items())}, sort_keys=True, separators=(",", ":"))
    plan_ref = hmac.new(plan_key, canonical_plan.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    blocking_codes = {"association_conflict", "state_conflict", "duplicate_core_domain",
        "duplicate_plugin_domain", "core_domain_invalid", "plugin_domain_invalid",
        "registry_resource_duplicate", "registry_account_conflict", "registry_resource_missing",
        "registry_resource_inconsistent", "hosting_relation_conflict", "registry_relation_untracked",
        "core_service_link_missing_resource", "core_service_link_orphan_or_inconsistent",
        "plugin_resource_link_missing", "orphan_monitor"}
    unresolved_findings = sum(f.code in blocking_codes for f in report.findings)
    manual_review = sum(blocked.values()) + unresolved_findings
    return ImportPlan(plan_ref, core.snapshot_ref, tuple(candidates), manual_review, dict(blocked))


def stage_import_plan(plan: ImportPlan, staging: StagedImportPort) -> str:
    """Persist a reversible staging batch only; does not write live domain rows."""
    if plan.manual_review_count:
        raise ConsolidationInputError("manual_review_required")
    with staging.transaction():
        existing = staging.read_plan(plan.plan_ref)
        if existing is not None:
            if tuple(existing) != tuple(plan.candidates):
                raise ConsolidationInputError("staged_plan_conflict")
            return "already_staged"
        staging.write_plan(plan.plan_ref, plan.snapshot_ref, plan.candidates)
    return "staged"


def rollback_staged_plan(plan_ref: str, staging: StagedImportPort) -> bool:
    """Delete only a staged, unapplied batch; applying/cutover is not implemented."""
    if not isinstance(plan_ref, str) or not re.fullmatch(r"[a-f0-9]{24}", plan_ref):
        raise ConsolidationInputError("plan_ref_invalid")
    with staging.transaction():
        existing = staging.read_plan(plan_ref)
        if existing is None:
            return False
        staging.delete_plan(plan_ref)
    return True


@dataclass(frozen=True)
class CutoverReadiness:
    core_export_complete: bool
    core_writes_frozen: bool
    plugin_writes_frozen: bool
    plugin_backup_verified: bool
    core_export_backup_verified: bool
    registry_snapshot_verified: bool
    pending_challenges_accounted_for: bool
    conflicts_reviewed: bool
    staged_import_verified: bool
    rollback_rehearsed: bool
    audit_retention_confirmed: bool


def cutover_blockers(readiness: CutoverReadiness) -> tuple[str, ...]:
    """Return fail-closed cutover prerequisites; this function never cuts over."""
    names = ("core_export_complete", "core_writes_frozen", "plugin_writes_frozen",
        "plugin_backup_verified", "core_export_backup_verified", "registry_snapshot_verified",
        "pending_challenges_accounted_for", "conflicts_reviewed", "staged_import_verified",
        "rollback_rehearsed", "audit_retention_confirmed")
    return tuple(name for name in names if getattr(readiness, name) is not True)
