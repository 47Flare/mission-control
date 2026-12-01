"""Adapter for Atlas' candidate ``core.domain_migration`` port.

The adapter is read-only except for explicit writer-state acknowledgements or
crosswalk staging calls. It never imports into the live domain repository and
never reports cutover parity from a dry-run.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from typing import Mapping

from .consolidation import (
    CoreDomainSnapshot, CoreExportSnapshot,
    RegistryRelationSnapshot, RegistryResourceSnapshot, RegistrySnapshot,
    ServiceLinkSnapshot, VerificationChallengeSnapshot,
)


MIGRATION_PORT_KEY = "core.domain_migration"
SECTIONS = (
    "core_domains", "core_service_links", "core_ownership_events",
    "registry_resources", "registry_relations", "registry_audit",
)
MAX_SNAPSHOT_ROWS = 100_000
PAGE_SIZE = 100
CORE_CHALLENGE_ATTEMPT_LIMIT = 10


class DomainMigrationPortUnavailable(RuntimeError):
    pass


class SnapshotIntegrityError(ValueError):
    pass


def canonical_row_json(row: Mapping[str, object]) -> bytes:
    """Use exactly Core V1's ASCII JSON row encoding."""
    if not isinstance(row, Mapping):
        raise SnapshotIntegrityError("snapshot_row_not_object")
    try:
        encoded = json.dumps(dict(row), ensure_ascii=True, sort_keys=True,
                             separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise SnapshotIntegrityError("snapshot_row_not_canonical_json") from exc
    return encoded.encode("utf-8")


def checksum_section(rows) -> str:
    digest = hashlib.sha256()
    for row in rows:
        digest.update(canonical_row_json(row))
        digest.update(b"\n")
    return digest.hexdigest()


def checksum_snapshot(sections: Mapping[str, tuple[Mapping[str, object], ...]]) -> str:
    """Hash rows in Atlas' fixed section order, including empty sections."""
    if tuple(sections.keys()) != SECTIONS:
        raise SnapshotIntegrityError("snapshot_section_order_invalid")
    digest = hashlib.sha256()
    for section in SECTIONS:
        section_name = section.encode("ascii")
        for row in sections[section]:
            digest.update(section_name + b"\0")
            digest.update(canonical_row_json(row))
            digest.update(b"\n")
    return digest.hexdigest()


def _aware_timestamp(value, code):
    if not isinstance(value, str):
        raise SnapshotIntegrityError(code)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SnapshotIntegrityError(code) from exc
    if parsed.tzinfo is None:
        raise SnapshotIntegrityError(code)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class AtlasMigrationSnapshot:
    core: CoreExportSnapshot
    registry: RegistrySnapshot
    sections: Mapping[str, tuple[Mapping[str, object], ...]]


class AtlasDomainMigrationAdapter:
    """Consumes and verifies one immutable Atlas Domain Migration V1 snapshot."""

    def __init__(self, port, *, clock, page_size=PAGE_SIZE):
        required = ("report_writer_state", "report_parity", "snapshot_manifest",
                    "read_snapshot_page", "stage_crosswalk", "staged_crosswalk",
                    "approve_import_plan", "assert_import_plan_approved", "verify_import",
                    "record_import_rollback", "assert_writer_unfreeze_allowed")
        if port is None or any(not callable(getattr(port, name, None)) for name in required):
            raise DomainMigrationPortUnavailable("domain_migration_port_unavailable")
        if type(page_size) is not int or not 1 <= page_size <= PAGE_SIZE:
            raise ValueError("snapshot_page_size_invalid")
        if not callable(getattr(clock, "now", None)):
            raise ValueError("snapshot_clock_invalid")
        self.port, self.clock, self.page_size = port, clock, page_size

    def acknowledge_writer_state(self, *, operation_id, state):
        if state not in {"frozen", "unfrozen"}:
            raise ValueError("writer_state_invalid")
        return self.port.report_writer_state(operation_id=operation_id, state=state)

    def assert_writer_unfreeze_allowed(self, *, operation_id):
        return self.port.assert_writer_unfreeze_allowed(operation_id=operation_id)

    def stage_crosswalk_for_review(self, *, snapshot_id, proposals):
        """Explicit staging only. The normal dry-run never calls this method."""
        return self.port.stage_crosswalk(snapshot_id=snapshot_id, proposals=proposals)

    def load_snapshot(self, *, snapshot_id: str, operation_id: str) -> AtlasMigrationSnapshot:
        if re.fullmatch(r"dms_[a-f0-9]{32}", snapshot_id or "") is None:
            raise SnapshotIntegrityError("snapshot_id_invalid")
        if re.fullmatch(r"dmo_[a-f0-9]{32}", operation_id or "") is None:
            raise SnapshotIntegrityError("operation_id_invalid")
        manifest = self.port.snapshot_manifest(snapshot_id)
        if not isinstance(manifest, Mapping):
            raise SnapshotIntegrityError("snapshot_manifest_invalid")
        if (type(manifest.get("schema_version")) is not int or manifest.get("schema_version") != 1
                or manifest.get("snapshot_id") != snapshot_id
                or manifest.get("operation_id") != operation_id
                or manifest.get("complete") is not True):
            raise SnapshotIntegrityError("snapshot_manifest_mismatch")
        now = self.clock.now()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise SnapshotIntegrityError("snapshot_clock_not_utc")
        created_at = _aware_timestamp(manifest.get("created_at"), "snapshot_created_at_invalid")
        expires_at = _aware_timestamp(manifest.get("expires_at"), "snapshot_expiry_invalid")
        now = now.astimezone(timezone.utc)
        lifetime = expires_at - created_at
        if (created_at > now or expires_at <= now or lifetime < timedelta(minutes=5)
                or lifetime > timedelta(days=7)):
            raise SnapshotIntegrityError("snapshot_expired_or_future")
        event_watermark = manifest.get("event_watermark")
        registry_watermark = manifest.get("registry_audit_watermark")
        if any(type(value) is not int or value < 0
               for value in (event_watermark, registry_watermark)):
            raise SnapshotIntegrityError("snapshot_watermark_invalid")
        section_manifest = manifest.get("sections")
        if not isinstance(section_manifest, Mapping) or set(section_manifest) != set(SECTIONS):
            raise SnapshotIntegrityError("snapshot_sections_invalid")
        if re.fullmatch(r"[a-f0-9]{64}", str(manifest.get("sha256", ""))) is None:
            raise SnapshotIntegrityError("snapshot_checksum_invalid")
        expected = {}
        total_expected = 0
        for section in SECTIONS:
            entry = section_manifest[section]
            if (not isinstance(entry, Mapping) or type(entry.get("count")) is not int
                    or entry["count"] < 0
                    or re.fullmatch(r"[a-f0-9]{64}", str(entry.get("sha256", ""))) is None):
                raise SnapshotIntegrityError("snapshot_section_manifest_invalid")
            expected[section] = entry
            total_expected += entry["count"]
        if total_expected > MAX_SNAPSHOT_ROWS:
            raise SnapshotIntegrityError("snapshot_row_limit_exceeded")

        loaded = {}
        for section in SECTIONS:
            rows = []
            cursor = 0
            count = expected[section]["count"]
            while True:
                # The Core also refuses reads after expiry; check locally before each call.
                if self.clock.now().astimezone(timezone.utc) >= expires_at:
                    raise SnapshotIntegrityError("snapshot_expired_during_read")
                page = self.port.read_snapshot_page(snapshot_id=snapshot_id,
                    section=section, cursor=cursor, limit=self.page_size)
                if (not isinstance(page, Mapping) or type(page.get("schema_version")) is not int
                        or page.get("schema_version") != 1
                        or page.get("snapshot_id") != snapshot_id
                        or page.get("section") != section
                        or type(page.get("cursor")) is not int or page.get("cursor") != cursor
                        or page.get("complete") is not True
                        or page.get("section_manifest") != expected[section]):
                    raise SnapshotIntegrityError("snapshot_page_mismatch")
                page_rows = page.get("rows")
                if not isinstance(page_rows, (tuple, list)) or len(page_rows) > self.page_size:
                    raise SnapshotIntegrityError("snapshot_page_rows_invalid")
                if any(not isinstance(row, Mapping) for row in page_rows):
                    raise SnapshotIntegrityError("snapshot_page_row_invalid")
                rows.extend(dict(row) for row in page_rows)
                if len(rows) > count or len(rows) > MAX_SNAPSHOT_ROWS:
                    raise SnapshotIntegrityError("snapshot_page_count_exceeded")
                next_cursor = page.get("next_cursor")
                if next_cursor is None:
                    if len(rows) != count:
                        raise SnapshotIntegrityError("snapshot_pagination_incomplete")
                    break
                if (type(next_cursor) is not int or next_cursor != cursor + len(page_rows)
                        or not page_rows or next_cursor >= count):
                    raise SnapshotIntegrityError("snapshot_cursor_invalid")
                cursor = next_cursor
            if checksum_section(rows) != expected[section]["sha256"]:
                raise SnapshotIntegrityError("snapshot_section_checksum_mismatch")
            loaded[section] = tuple(rows)

        if checksum_snapshot(loaded) != manifest["sha256"]:
            raise SnapshotIntegrityError("snapshot_checksum_mismatch")
        event_ids = [row.get("event_id") for row in loaded["core_ownership_events"]]
        if (any(type(value) is not int or value < 1 for value in event_ids)
                or max(event_ids, default=0) != event_watermark):
            raise SnapshotIntegrityError("snapshot_event_watermark_mismatch")
        registry_audit_ids = [row.get("id") for row in loaded["registry_audit"]]
        if (any(type(value) is not int or value < 1 for value in registry_audit_ids)
                or max(registry_audit_ids, default=0) > registry_watermark):
            raise SnapshotIntegrityError("snapshot_registry_watermark_mismatch")
        if self.clock.now().astimezone(timezone.utc) >= expires_at:
            raise SnapshotIntegrityError("snapshot_expired_after_read")
        core = self._core_export(manifest, loaded, as_of=self.clock.now())
        registry = self._registry_snapshot(loaded)
        return AtlasMigrationSnapshot(core, registry, loaded)

    @staticmethod
    def _core_export(manifest, sections, *, as_of):
        if not isinstance(as_of, datetime) or as_of.tzinfo is None:
            raise SnapshotIntegrityError("snapshot_clock_not_utc")
        as_of = as_of.astimezone(timezone.utc)
        service_links = sections["core_service_links"]
        links_by_domain = {}
        for row in service_links:
            required = ("id", "domain_id", "account_id", "plugin_id", "service_id",
                        "resource_id", "resource_type", "state", "linked_at", "linked_by")
            if any(name not in row for name in required):
                raise SnapshotIntegrityError("core_service_link_schema_invalid")
            link = ServiceLinkSnapshot(row["plugin_id"], row["resource_type"],
                row["resource_id"], row["service_id"], row["state"], row["id"],
                row["domain_id"], row["account_id"], row["linked_at"], row["linked_by"])
            links_by_domain.setdefault(row["domain_id"], []).append(link)
        domains = []
        required = ("id", "canonical_domain", "account_id", "state", "created_at",
                    "updated_at", "verification_method", "verified_at",
                    "verification_expires_at", "verification_token_hash",
                    "verification_failures")
        for row in sections["core_domains"]:
            if any(name not in row for name in required):
                raise SnapshotIntegrityError("core_domain_schema_invalid")
            challenge = None
            state = row["state"]
            normalization_finding = None
            if row["state"] == "pending_verification":
                name = row["canonical_domain"]
                token_hash = row.get("verification_token_hash")
                expiry = row.get("verification_expires_at")
                if not token_hash or not expiry or not row.get("account_id"):
                    raise SnapshotIntegrityError("core_pending_challenge_incomplete")
                expires_at = _aware_timestamp(expiry, "core_pending_challenge_expiry_invalid")
                if (expires_at <= as_of or
                        row["verification_failures"] >= CORE_CHALLENGE_ATTEMPT_LIMIT):
                    # Preserve the raw Core row, but never plan an expired proof as pending.
                    state = "expired"
                    normalization_finding = "core_pending_challenge_expired"
                else:
                    challenge = VerificationChallengeSnapshot("core_domain_ownership",
                        row["account_id"], token_hash, expiry, "_47flare-verify." + name, "",
                        row["verification_failures"], CORE_CHALLENGE_ATTEMPT_LIMIT)
            domains.append(CoreDomainSnapshot(row["id"], row["canonical_domain"],
                row["account_id"], state, row["created_at"], row["updated_at"],
                row["verification_method"], row["verified_at"], challenge,
                tuple(links_by_domain.get(row["id"], ())), normalization_finding))
        historical = {name: sections[name] for name in
            ("core_service_links", "core_ownership_events", "registry_audit")}
        return CoreExportSnapshot(manifest["snapshot_id"], True, tuple(domains),
            manifest["created_at"], str(manifest["schema_version"]),
            operation_id=manifest["operation_id"], expires_at=manifest["expires_at"],
            event_watermark=manifest["event_watermark"],
            registry_audit_watermark=manifest["registry_audit_watermark"],
            historical_sections=historical)

    @staticmethod
    def _registry_snapshot(sections):
        resources = []
        for row in sections["registry_resources"]:
            required = ("id", "resource_type", "account_id", "provider_id", "service_id",
                        "provider_epoch", "external_ref", "incarnation", "status", "revision",
                        "provider_active", "current_epoch", "metadata", "created_at", "updated_at")
            if any(name not in row for name in required):
                raise SnapshotIntegrityError("registry_resource_schema_invalid")
            metadata = row.get("metadata")
            if ((row["provider_id"], row["resource_type"]) not in
                    {("domain-watcher", "domain"), ("maily", "maily.domain")}):
                raise SnapshotIntegrityError("registry_resource_provider_type_invalid")
            provider_key = "fqdn" if row["provider_id"] == "domain-watcher" else "domain"
            fqdn = metadata.get(provider_key) if isinstance(metadata, Mapping) else None
            if not isinstance(fqdn, str):
                raise SnapshotIntegrityError("registry_domain_metadata_invalid")
            resources.append(RegistryResourceSnapshot(row["id"], row["resource_type"],
                fqdn, row["account_id"], row["provider_id"], row["service_id"],
                row["status"], row["revision"], row["provider_epoch"], row["current_epoch"],
                row["incarnation"], row["provider_active"], row["created_at"], row["updated_at"]))
        relations = []
        for row in sections["registry_relations"]:
            required = ("id", "account_id", "source_id", "target_id", "relation_type",
                        "provider_id", "provider_epoch", "current_epoch", "status", "revision",
                        "provider_active", "source_type", "source_status", "target_type",
                        "target_status", "created_at", "updated_at")
            if any(name not in row for name in required):
                raise SnapshotIntegrityError("registry_relation_schema_invalid")
            relations.append(RegistryRelationSnapshot(row["id"], row["relation_type"],
                row["source_id"], row["target_id"], row["status"], row["account_id"],
                row["provider_id"], row["provider_epoch"], row["current_epoch"],
                row["provider_active"], row["revision"], row["source_type"],
                row["source_status"], row["target_type"], row["target_status"],
                row["created_at"], row["updated_at"]))
        return RegistrySnapshot(tuple(resources), tuple(relations), True,
                                sections["registry_audit"])
