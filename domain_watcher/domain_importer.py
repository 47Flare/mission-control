"""Persistent, additive Core ownership importer and read-back verifier.

This module writes only through the DomainRepository supplied by the Atlas
plugin-storage adapter. It has no Core/Registry database access and no cutover
operation.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
import hashlib
import importlib.resources
import json
from typing import Mapping

from .contracts import Domain
from .consolidation import build_import_plan
from .domain_migration_adapter import AtlasMigrationSnapshot
from .security import canonical_domain


PLAN_PREFIX = "domain-migration:import-plan:"
IMPORT_PREFIX = "domain-migration:import-result:"
HISTORY_CHUNK_SIZE = 100
IMPORT_ACTIVITY_KEY = "domain-migration:import-active"


class DomainImportError(RuntimeError):
    pass


def canonical_bytes(value) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
        separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _challenge_dict(challenge):
    if challenge is None:
        return None
    return {"account_id": challenge.account_id, "token_sha256": challenge.token_sha256,
        "expires_at": challenge.expires_at, "record_name": challenge.record_name,
        "value_prefix": challenge.value_prefix, "failures": challenge.failures,
        "attempt_limit": challenge.attempt_limit, "state": "pending_verification"}


def _link_dict(link):
    return {"plugin_id": link.plugin_id, "resource_type": link.resource_type,
        "resource_id": link.resource_ref, "service_id": link.service_ref,
        "state": link.state, "link_id": link.link_ref, "account_id": link.account_id}


def _target_record(candidate, hosting_relations):
    all_links = [_link_dict(item) for item in candidate.service_links]
    links = [row for row in all_links if row["plugin_id"] == "domain-watcher"
             and row["resource_type"] == "domain" and row["state"] == "active"]
    resource_ids = {row["resource_id"] for row in links}
    relations = [{"relation_id": item.relation_ref, "resource_id": item.source_ref,
                  "target_id": item.target_ref, "state": item.state}
        for item in hosting_relations if item.source_ref in resource_ids
        and item.relation_type == "domain-watcher.domain.hosted_on" and item.state == "active"]
    return {"id": candidate.target_domain_id, "name": canonical_domain(candidate.canonical_domain),
        "account_id": candidate.account_id, "archived": False,
        "verified": candidate.operation == "insert_active", "created_at": candidate.created_at,
        "updated_at": candidate.updated_at,
        "ownership_state": "active" if candidate.operation == "insert_active" else "pending_verification",
        "verification_method": candidate.verification_method,
        "verified_at": candidate.verified_at,
        "domain_kind": "customer_associated", "challenge": _challenge_dict(candidate.challenge),
        "service_links": all_links, "hosting_relations": relations}


def _candidate_payload(candidate):
    return {"operation": candidate.operation, "source_ref": candidate.source_ref,
        "target_domain_id": candidate.target_domain_id,
        "canonical_domain": canonical_domain(candidate.canonical_domain),
        "account_id": candidate.account_id, "created_at": candidate.created_at,
        "updated_at": candidate.updated_at, "verified_at": candidate.verified_at,
        "verification_method": candidate.verification_method,
        "challenge": _challenge_dict(candidate.challenge),
        "service_links": [_link_dict(link) for link in candidate.service_links]}


def _candidate_from_payload(row):
    from .consolidation import ImportCandidate, ServiceLinkSnapshot, VerificationChallengeSnapshot
    challenge = row.get("challenge")
    if challenge:
        challenge = VerificationChallengeSnapshot("core_domain_ownership",
            challenge["account_id"], challenge["token_sha256"], challenge["expires_at"],
            challenge["record_name"], challenge["value_prefix"], challenge["failures"],
            challenge["attempt_limit"], challenge.get("state", "pending_verification"))
    links = tuple(ServiceLinkSnapshot(item["plugin_id"], item["resource_type"],
        item["resource_id"], item.get("service_id"), item["state"], item.get("link_id"),
        row["source_ref"], item.get("account_id")) for item in row.get("service_links", ()))
    return ImportCandidate(row["operation"], row["source_ref"], row["target_domain_id"],
        row["canonical_domain"], row["account_id"], row["created_at"], row["updated_at"],
        row.get("verified_at"), challenge, links, row.get("verification_method"))


@dataclass(frozen=True)
class ImportProposal:
    operation_id: str
    snapshot_id: str
    snapshot_sha256: str
    event_watermark: int
    registry_audit_watermark: int
    plan_digest: str
    expected_target_digest: str
    candidates: tuple[dict, ...]
    target_rows: tuple[dict, ...]
    histories: Mapping[str, tuple[Mapping[str, object], ...]]
    blocked_reason_counts: Mapping[str, int]
    manual_review_count: int

    def safe_dict(self):
        return {"operation_id": self.operation_id, "snapshot_id": self.snapshot_id,
            "plan_digest": self.plan_digest, "expected_target_digest": self.expected_target_digest,
            "candidate_count": len(self.candidates), "manual_review_count": self.manual_review_count,
            "blocked_reason_counts": dict(sorted(self.blocked_reason_counts.items()))}


@dataclass(frozen=True)
class DomainImportVerifierEvidence:
    schema_version: int
    operation_id: str
    snapshot_id: str
    plan_digest: str
    snapshot_sha256: str
    event_watermark: int
    registry_audit_watermark: int
    target_digest: str
    domain_count: int
    history_counts: Mapping[str, int]
    history_digests: Mapping[str, str]
    writer_state: str
    plugin_version: str
    verified: bool


class DomainImportManager:
    def __init__(self, repository, clock):
        self.repo, self.clock = repository, clock

    def propose(self, snapshot: AtlasMigrationSnapshot, plugin_snapshot):
        from .consolidation import new_report_key, reconcile_snapshots
        core = snapshot.core
        if plugin_snapshot.frozen_operation_id != core.operation_id:
            raise DomainImportError("domain_migration_freeze_mismatch")
        report = reconcile_snapshots(core, plugin_snapshot, snapshot.registry,
                                     fingerprint_key=new_report_key())
        plan = build_import_plan(core, plugin_snapshot, report, plan_key=b"domain-import-plan-key-v2-32-bytes")
        candidates = tuple(_candidate_payload(candidate) for candidate in plan.candidates)
        relations = snapshot.registry.relations
        targets = tuple(_target_record(_candidate_from_payload(row), relations) for row in candidates)
        histories = {name: tuple(rows) for name, rows in snapshot.sections.items()
                     if name in {"core_ownership_events", "registry_audit", "core_service_links"}}
        manifest = {"operation_id": core.operation_id, "snapshot_id": core.snapshot_ref,
            "snapshot_sha256": None, "expires_at": core.expires_at,
            "event_watermark": core.event_watermark,
            "registry_audit_watermark": core.registry_audit_watermark,
            "candidates": candidates, "target_rows": targets,
            "histories": histories, "blocked_reason_counts": dict(plan.blocked_reason_counts),
            "manual_review_count": plan.manual_review_count}
        # Snapshot checksum is the digest of the already verified ordered sections.
        from .domain_migration_adapter import checksum_snapshot
        manifest["snapshot_sha256"] = checksum_snapshot(snapshot.sections)
        manifest["expected_target_digest"] = digest(targets)
        manifest["domain_count"] = len(candidates)
        manifest["plan_digest"] = digest(manifest)
        proposal = ImportProposal(core.operation_id, core.snapshot_ref,
            manifest["snapshot_sha256"], core.event_watermark, core.registry_audit_watermark,
            manifest["plan_digest"], manifest["expected_target_digest"], candidates, targets,
            histories, plan.blocked_reason_counts, plan.manual_review_count)
        self._require_frozen(core.operation_id)
        with self.repo.transaction():
            self._require_frozen(core.operation_id)
            existing = self.repo.get_state(PLAN_PREFIX + proposal.plan_digest)
            stored = {**manifest, "state": "proposed", "approved_by_hash": None,
                      "approved_at": None}
            if existing is not None and existing != stored:
                raise DomainImportError("domain_migration_plan_collision")
            if existing is None:
                self.repo.set_state(PLAN_PREFIX + proposal.plan_digest, stored)
        return proposal

    def migration_import_plan(self, plan_digest):
        """Return immutable plan facts only to the in-process host verifier."""
        state = self._plan(plan_digest)
        return {key: value for key, value in state.items() if key not in {
            "state", "approved_by_hash", "approved_at", "import_result", "rolled_back_at"}}

    def import_state(self, plan_digest):
        """Return only lifecycle state to the host rollback coordinator."""
        return self._safe_status(self._plan(plan_digest))

    def approve(self, plan_digest, *, operation_id, actor_id, crosswalk_proposal_ids=()):
        if not isinstance(actor_id, str) or not actor_id:
            raise DomainImportError("domain_migration_approver_required")
        actor_hash = hashlib.sha256(actor_id.encode("utf-8", "replace")).hexdigest()
        with self.repo.transaction():
            self._require_frozen(operation_id)
            state = self._plan(plan_digest)
            self._require_operation(state, operation_id)
            if state.get("state") != "proposed":
                raise DomainImportError("domain_migration_plan_not_proposed")
            if state.get("manual_review_count") != 0:
                raise DomainImportError("domain_migration_manual_review_required")
            if crosswalk_proposal_ids:
                raise DomainImportError("domain_migration_crosswalk_approval_requires_host_review")
            state.update(state="approved", approved_by_hash=actor_hash,
                         approved_at=self.clock.now().isoformat())
            self.repo.set_state(PLAN_PREFIX + plan_digest, state)
        return self._safe_status(state)

    def import_approved(self, plan_digest, *, operation_id):
        state = self._plan(plan_digest)
        self._require_operation(state, operation_id)
        self._require_frozen(operation_id)
        if state.get("state") == "import_persisted":
            self.verify_import(operation_id, state["snapshot_id"], plan_digest)
            return self._safe_status(state)
        if state.get("state") != "approved":
            raise DomainImportError("domain_migration_plan_not_approved")
        if state.get("manual_review_count") != 0:
            raise DomainImportError("domain_migration_manual_review_required")
        if datetime.fromisoformat(state["expires_at"]) <= self.clock.now():
            raise DomainImportError("domain_migration_snapshot_expired")
        state["state"] = "import_in_progress"
        result_key = IMPORT_PREFIX + operation_id
        with self.repo.transaction():
            self._require_frozen(operation_id)
            fresh = self._plan(plan_digest)
            if fresh.get("state") != "approved":
                raise DomainImportError("domain_migration_plan_not_approved")
            self.repo.set_state(IMPORT_ACTIVITY_KEY, {
                "operation_id": operation_id, "plan_digest": plan_digest,
                "state": "import_in_progress"})
            self.repo.set_state(PLAN_PREFIX + plan_digest, state)
        with self.repo.transaction():
            self._require_frozen(operation_id)
            prior = self.repo.get_state(result_key)
            if prior:
                if prior.get("plan_digest") != plan_digest:
                    raise DomainImportError("domain_migration_import_conflict")
                result_manifest = self.repo.get_state(result_key)
                if not result_manifest or result_manifest.get("plan_digest") != plan_digest:
                    raise DomainImportError("domain_migration_import_manifest_missing")
                state.update(state="import_persisted")
                self.repo.set_state(PLAN_PREFIX + plan_digest, state)
                self.repo.set_state(IMPORT_ACTIVITY_KEY, {
                    "operation_id": operation_id, "plan_digest": plan_digest,
                    "state": "import_persisted"})
                return self._safe_status(state)
            candidates = [_candidate_from_payload(item) for item in state["candidates"]]
            target_rows = state["target_rows"]
            for candidate, target in zip(candidates, target_rows):
                existing_id = self.repo.get_domain(candidate.target_domain_id)
                existing_name = self.repo.find_domain(candidate.canonical_domain)
                if existing_id is not None or existing_name is not None:
                    raise DomainImportError("domain_migration_target_collision")
                created = datetime.fromisoformat(candidate.created_at)
                updated = datetime.fromisoformat(candidate.updated_at)
                domain = Domain(candidate.target_domain_id, candidate.canonical_domain,
                    candidate.account_id, False, candidate.operation == "insert_active",
                    created, updated, "customer_associated")
                self.repo.save_domain(domain)
                self.repo.set_state("domain-ownership-meta:" + domain.id, {
                    "state": target["ownership_state"],
                    "verification_method": target.get("verification_method"),
                    "verified_at": target.get("verified_at"),
                    "source_domain_id": candidate.source_ref,
                    "source_snapshot_id": state["snapshot_id"]})
                challenge = target.get("challenge")
                if challenge:
                    self.repo.set_state("challenge:" + domain.name, {
                        "token_hash": challenge["token_sha256"], "account_id": challenge["account_id"],
                        "expires_at": challenge["expires_at"], "used": False,
                        "state": "pending_verification", "record_name": challenge["record_name"],
                        "record_value_prefix": challenge["value_prefix"],
                        "verification_failures": challenge["failures"],
                        "attempt_limit": challenge["attempt_limit"]})
                links = target.get("service_links", [])
                if links:
                    domain_watcher_links = [item for item in links
                        if item["plugin_id"] == "domain-watcher"
                        and item["resource_type"] == "domain" and item["state"] == "active"]
                    if domain_watcher_links:
                        first = domain_watcher_links[0]
                        self.repo.set_state("resource-domain:" + domain.id, {
                            "resource_id": first["resource_id"], "status": "active",
                            "revision": 1, "imported_from_core": True,
                            "links": domain_watcher_links})
                    self.repo.set_state("domain-services:" + domain.id, {"links": links})
                relations = target.get("hosting_relations", [])
                if relations:
                    relation = relations[0]
                    self.repo.set_state("hosting-relation:" + domain.id, {
                        "relation_id": relation["relation_id"],
                        "resource_id": relation["target_id"], "status": "active",
                        "imported_from_core": True})
            history_counts, history_digests = {}, {}
            for section, rows in sorted(state["histories"].items()):
                history_counts[section] = len(rows)
                history_digests[section] = digest(rows)
                for chunk_index in range(0, len(rows), HISTORY_CHUNK_SIZE):
                    chunk = rows[chunk_index:chunk_index + HISTORY_CHUNK_SIZE]
                    key = f"domain-migration:history:{operation_id}:{section}:{chunk_index // HISTORY_CHUNK_SIZE}"
                    self.repo.set_state(key, {"rows": list(chunk),
                        "section_digest": history_digests[section], "offset": chunk_index})
            result = {"schema_version": 1, "operation_id": operation_id,
                "snapshot_id": state["snapshot_id"], "plan_digest": plan_digest,
                "expected_target_digest": state["expected_target_digest"],
                "imported_domain_ids": [item["target_domain_id"] for item in state["candidates"]],
                "domain_count": len(state["candidates"]), "history_counts": history_counts,
                "history_digests": history_digests, "persisted_at": self.clock.now().isoformat()}
            self.repo.set_state(result_key, result)
            state.update(state="import_persisted", import_result=result)
            self.repo.set_state(PLAN_PREFIX + plan_digest, state)
            self.repo.set_state(IMPORT_ACTIVITY_KEY, {
                "operation_id": operation_id, "plan_digest": plan_digest,
                "state": "import_persisted"})
        return self._safe_status(state)

    def recover_interrupted(self, plan_digest, *, operation_id):
        state = self._plan(plan_digest)
        self._require_operation(state, operation_id)
        self._require_frozen(operation_id)
        if state.get("state") != "import_in_progress":
            raise DomainImportError("domain_migration_import_not_interrupted")
        with self.repo.transaction():
            self._require_frozen(operation_id)
            state = self._plan(plan_digest)
            if self.repo.get_state(IMPORT_PREFIX + operation_id):
                raise DomainImportError("domain_migration_import_requires_readback")
            for candidate in state["candidates"]:
                if (self.repo.get_domain(candidate["target_domain_id"]) is not None
                        or self.repo.find_domain(candidate["canonical_domain"]) is not None):
                    raise DomainImportError("domain_migration_partial_import_detected")
            state["state"] = "approved"
            self.repo.delete_state(IMPORT_ACTIVITY_KEY)
            self.repo.set_state(PLAN_PREFIX + plan_digest, state)
        return self._safe_status(state)

    def verify_import(self, operation_id, snapshot_id, plan_digest):
        """Host callback: read durable rows back and recompute bounded evidence."""
        state = self._plan(plan_digest)
        self._require_operation(state, operation_id)
        if state.get("snapshot_id") != snapshot_id or state.get("state") != "import_persisted":
            raise DomainImportError("domain_migration_import_not_persisted")
        result_manifest = self.repo.get_state(IMPORT_PREFIX + operation_id)
        if not result_manifest or result_manifest.get("plan_digest") != plan_digest:
            raise DomainImportError("domain_migration_import_manifest_missing")
        manifest = {**result_manifest,
            "history_counts": {name: len(rows) for name, rows in state["histories"].items()},
            "history_digests": {name: digest(rows) for name, rows in state["histories"].items()}}
        actual = []
        for expected in state["target_rows"]:
            domain = self.repo.get_domain(expected["id"])
            if domain is None:
                raise DomainImportError("domain_migration_import_readback_mismatch")
            challenge_state = self.repo.get_state("challenge:" + domain.name) or {}
            resource_state = self.repo.get_state("resource-domain:" + domain.id) or {}
            relation_state = self.repo.get_state("hosting-relation:" + domain.id) or {}
            actual.append({"id": domain.id, "name": domain.name, "account_id": domain.account_id,
                "archived": domain.archived, "verified": domain.verified,
                "created_at": domain.created_at.isoformat(), "updated_at": domain.updated_at.isoformat(),
                "domain_kind": domain.domain_kind,
                "ownership_state": (self.repo.get_state("domain-ownership-meta:" + domain.id) or {}).get(
                    "state", "active" if domain.verified else "pending_verification"),
                "verification_method": (self.repo.get_state("domain-ownership-meta:" + domain.id) or {}).get(
                    "verification_method"),
                "verified_at": (self.repo.get_state("domain-ownership-meta:" + domain.id) or {}).get(
                    "verified_at"),
                "challenge": ({"account_id": challenge_state.get("account_id"),
                    "token_sha256": challenge_state.get("token_hash"),
                    "expires_at": challenge_state.get("expires_at"),
                    "record_name": challenge_state.get("record_name"),
                    "value_prefix": challenge_state.get("record_value_prefix", ""),
                    "failures": challenge_state.get("verification_failures", 0),
                    "attempt_limit": challenge_state.get("attempt_limit"),
                    "state": challenge_state.get("state")} if expected.get("challenge") else None),
                "service_links": list((self.repo.get_state("domain-services:" + domain.id) or {}).get("links", [])),
                "hosting_relations": ([{"relation_id": relation_state.get("relation_id"),
                    "resource_id": expected["hosting_relations"][0]["resource_id"],
                    "target_id": relation_state.get("resource_id"),
                    "state": relation_state.get("status")}]
                    if expected.get("hosting_relations") else [])})
        actual_digest = digest(actual)
        verified = actual_digest == state["expected_target_digest"]
        if verified:
            for section, count in manifest.get("history_counts", {}).items():
                rows = []
                chunk = 0
                while True:
                    item = self.repo.get_state(
                        f"domain-migration:history:{operation_id}:{section}:{chunk}")
                    if item is None:
                        break
                    rows.extend(item.get("rows", [])); chunk += 1
                if len(rows) != count or digest(rows) != manifest["history_digests"].get(section):
                    verified = False
                    break
        if not verified:
            raise DomainImportError("domain_migration_import_readback_mismatch")
        writer_state = self.repo.get_state("domain-migration:writer-state") or {}
        try:
            package_manifest = json.loads(importlib.resources.files("domain_watcher").joinpath("manifest.json").read_text(encoding="utf-8"))
            plugin_version = str(package_manifest["version"])
        except Exception as exc:
            raise DomainImportError("domain_migration_plugin_version_unavailable") from exc
        with self.repo.transaction():
            activity = self.repo.get_state(IMPORT_ACTIVITY_KEY) or {}
            if (activity.get("operation_id") != operation_id
                    or activity.get("plan_digest") != plan_digest
                    or activity.get("state") not in {
                        "import_persisted", "verified", "rollback_in_progress"}):
                raise DomainImportError("domain_migration_import_activity_mismatch")
            self.repo.set_state(IMPORT_ACTIVITY_KEY, {
                "operation_id": operation_id, "plan_digest": plan_digest,
                "state": "verified"})
        return DomainImportVerifierEvidence(schema_version=1, operation_id=operation_id,
            snapshot_id=snapshot_id, plan_digest=plan_digest,
            snapshot_sha256=state["snapshot_sha256"], event_watermark=state["event_watermark"],
            registry_audit_watermark=state["registry_audit_watermark"],
            target_digest=actual_digest, domain_count=len(actual),
            history_counts=dict(manifest["history_counts"]),
            history_digests=dict(manifest["history_digests"]),
            writer_state=writer_state.get("state", "unknown"),
            plugin_version=plugin_version, verified=True)

    def rollback_import(self, plan_digest, *, operation_id):
        state = self._plan(plan_digest)
        self._require_operation(state, operation_id)
        self._require_frozen(operation_id)
        if state.get("state") == "rolled_back":
            return self._safe_status(state)
        if state.get("state") != "import_persisted":
            raise DomainImportError("domain_migration_import_not_persisted")
        if not callable(getattr(self.repo, "delete_domain_if_unreferenced", None)):
            raise DomainImportError("domain_migration_rollback_adapter_unavailable")
        with self.repo.transaction():
            self._require_frozen(operation_id)
            self.repo.set_state(IMPORT_ACTIVITY_KEY, {
                "operation_id": operation_id, "plan_digest": plan_digest,
                "state": "rollback_in_progress"})
            self.verify_import(operation_id, state["snapshot_id"], plan_digest)
            for candidate in state["candidates"]:
                domain_id, name = candidate["target_domain_id"], candidate["canonical_domain"]
                if not self.repo.delete_domain_if_unreferenced(domain_id):
                    raise DomainImportError("domain_migration_rollback_has_dependents")
                for key in ("challenge:" + name, "resource-domain:" + domain_id,
                            "domain-services:" + domain_id,
                            "domain-ownership-meta:" + domain_id,
                            "hosting-relation:" + domain_id):
                    self.repo.delete_state(key)
            for key in self._history_keys(operation_id, state["histories"]):
                self.repo.delete_state(key)
            self.repo.delete_state(IMPORT_PREFIX + operation_id)
            self.repo.delete_state(IMPORT_ACTIVITY_KEY)
            state.update(state="rolled_back", rolled_back_at=self.clock.now().isoformat())
            self.repo.set_state(PLAN_PREFIX + plan_digest, state)
        return self._safe_status(state)

    def _plan(self, plan_digest):
        if not isinstance(plan_digest, str) or len(plan_digest) != 64:
            raise DomainImportError("domain_migration_plan_digest_invalid")
        state = self.repo.get_state(PLAN_PREFIX + plan_digest)
        if not state or state.get("plan_digest") != plan_digest:
            raise DomainImportError("domain_migration_plan_not_found")
        immutable = {key: value for key, value in state.items() if key not in {
            "state", "plan_digest", "approved_by_hash", "approved_at", "import_result", "rolled_back_at"}}
        if digest(immutable) != plan_digest:
            raise DomainImportError("domain_migration_plan_integrity_failure")
        return state

    def _require_operation(self, state, operation_id):
        if state.get("operation_id") != operation_id:
            raise DomainImportError("domain_migration_operation_mismatch")

    def _require_frozen(self, operation_id):
        frozen = self.repo.get_state("domain-migration:writer-state") or {}
        if frozen.get("state") != "frozen" or frozen.get("operation_id") != operation_id:
            raise DomainImportError("domain_migration_writer_not_frozen")

    @staticmethod
    def _history_keys(operation_id, histories):
        keys = []
        for section, rows in histories.items():
            for index in range(0, len(rows), HISTORY_CHUNK_SIZE):
                keys.append(f"domain-migration:history:{operation_id}:{section}:{index // HISTORY_CHUNK_SIZE}")
        return keys

    @staticmethod
    def _safe_status(state):
        return {key: state.get(key) for key in ("operation_id", "snapshot_id", "plan_digest",
            "state", "expected_target_digest", "approved_at", "domain_count", "manual_review_count")
            if key in state}
