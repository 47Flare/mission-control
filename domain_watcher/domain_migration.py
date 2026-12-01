"""Read-only coordinator for a frozen Domainer dry-run."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .consolidation import (
    ConsolidationInputError, PluginRelationSnapshot, PluginSnapshot,
    VerificationChallengeSnapshot,
    build_import_plan, new_report_key, reconcile_snapshots,
)
from .domain_migration_adapter import AtlasMigrationSnapshot
from .security import canonical_domain


@dataclass(frozen=True)
class DomainMigrationDryRun:
    operation_id: str = field(repr=False)
    snapshot_id: str = field(repr=False)
    report: dict
    plan_ref: str
    import_candidate_count: int
    blocked_reason_counts: dict[str, int]
    crosswalk_proposals: tuple[dict, ...] = field(repr=False)
    historical_counts: dict[str, int]
    planned_only: bool = True

    def safe_dict(self):
        return {
            "operation_id": self.operation_id,
            "snapshot_id": self.snapshot_id,
            "reconciliation": self.report,
            "plan_ref": self.plan_ref,
            "import_candidate_count": self.import_candidate_count,
            "blocked_reason_counts": dict(sorted(self.blocked_reason_counts.items())),
            "crosswalk_proposal_count": len(self.crosswalk_proposals),
            "historical_counts": dict(sorted(self.historical_counts.items())),
            "parity": "planned_only_not_reported",
            "cutover_authorized": False,
        }


def build_local_plugin_snapshot(repository, monitor_repository, *, operation_id):
    """Capture local domain, challenge, monitor and Registry-link references."""
    domains = tuple(repository.list_domains())
    monitors = tuple(monitor_repository.list_monitors())
    pending = []
    resource_links = []
    hosting_relations = []
    for domain in domains:
        challenge = repository.get_state("challenge:" + domain.name) or {}
        if (challenge.get("state", "pending_verification") == "pending_verification"
                and not challenge.get("used") and challenge.get("token_hash")):
            pending.append((domain.name, VerificationChallengeSnapshot(
                "domain_watcher", challenge.get("account_id"), challenge["token_hash"],
                challenge.get("expires_at"), challenge.get("record_name") or
                ("_47flare-verification." + domain.name),
                challenge.get("record_value_prefix", "47flare-verification="),
                int(challenge.get("verification_failures", 0)),
                challenge.get("attempt_limit"))))
        link = repository.get_state("resource-domain:" + domain.id) or {}
        if link.get("resource_id") and link.get("status") != "revoked":
            resource_links.append((domain.id, link["resource_id"]))
        relation = repository.get_state("hosting-relation:" + domain.id) or {}
        if relation.get("relation_id"):
            resource_links_for_domain = dict(resource_links)
            resource_ref = resource_links_for_domain.get(domain.id)
            if resource_ref:
                hosting_relations.append(PluginRelationSnapshot(
                    domain.id, resource_ref, relation["relation_id"],
                    relation.get("resource_id", ""), relation.get("status", "unknown")))
    return PluginSnapshot(domains, monitors, tuple(pending), tuple(resource_links),
                          tuple(hosting_relations), True, operation_id)


def build_crosswalk_proposals(core, plugin, registry):
    """Create review proposals only for unique same-account existing resources."""
    core_by_name = defaultdict(list)
    plugin_by_name = defaultdict(list)
    resource_by_name_account = defaultdict(list)
    for row in core.records:
        try:
            core_by_name[canonical_domain(row.domain)].append(row)
        except (TypeError, ValueError):
            continue
    for row in plugin.domains:
        if row.account_id and row.verified and not row.archived:
            try:
                plugin_by_name[canonical_domain(row.name)].append(row)
            except (TypeError, ValueError):
                continue
    for resource in registry.resources:
        if (resource.provider_id != "domain-watcher" or resource.resource_type != "domain"
                or resource.status != "active" or resource.provider_active is not True
                or resource.provider_epoch is None
                or resource.provider_epoch != resource.current_provider_epoch):
            continue
        try:
            resource_by_name_account[(canonical_domain(resource.fqdn), resource.account_id)].append(resource)
        except (TypeError, ValueError):
            continue

    proposals = []
    for name, plugin_rows in sorted(plugin_by_name.items()):
        core_rows = core_by_name.get(name, [])
        if len(plugin_rows) != 1 or len(core_rows) > 1:
            continue
        domain = plugin_rows[0]
        resources = resource_by_name_account.get((name, domain.account_id), [])
        if len(resources) != 1:
            continue
        source_id = None
        if core_rows:
            core_row = core_rows[0]
            if core_row.state != "active" or core_row.account_id != domain.account_id:
                continue
            source_id = core_row.source_ref
        proposals.append({"source_domain_id": source_id,
            "plugin_domain_id": domain.id, "account_id": domain.account_id,
            "domain": name, "resource_id": resources[0].resource_ref})
    return tuple(proposals)


def run_dry_run(snapshot: AtlasMigrationSnapshot, plugin_snapshot: PluginSnapshot,
                 *, operation_id: str) -> DomainMigrationDryRun:
    if snapshot.core.operation_id != operation_id:
        raise ConsolidationInputError("migration_operation_mismatch")
    if plugin_snapshot.frozen_operation_id != operation_id:
        raise ConsolidationInputError("plugin_writer_not_frozen_for_operation")
    report = reconcile_snapshots(snapshot.core, plugin_snapshot, snapshot.registry,
                                 fingerprint_key=new_report_key())
    plan = build_import_plan(snapshot.core, plugin_snapshot, report,
                             plan_key=new_report_key())
    proposals = build_crosswalk_proposals(snapshot.core, plugin_snapshot, snapshot.registry)
    histories = snapshot.core.historical_sections
    return DomainMigrationDryRun(operation_id, snapshot.core.snapshot_ref,
        report.safe_dict(), plan.plan_ref, len(plan.candidates),
        dict(plan.blocked_reason_counts), proposals,
        {name: len(rows) for name, rows in histories.items()}, True)
