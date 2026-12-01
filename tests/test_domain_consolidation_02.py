from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from domain_watcher.consolidation import (
    CoreDomainSnapshot, CoreExportSnapshot, CutoverReadiness, PluginRelationSnapshot,
    PluginSnapshot, RegistryRelationSnapshot, RegistryResourceSnapshot,
    RegistrySnapshot, ServiceLinkSnapshot, VerificationChallengeSnapshot,
    build_import_plan, cutover_blockers, reconcile_snapshots,
    rollback_staged_plan, stage_import_plan,
)
from domain_watcher.contracts import Domain, Monitor
from domain_watcher_fakes import Clock, DNS, Repository


NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
STAMP = NOW.isoformat()


def core_domain(ref, name, account="acct-a", state="active", **kwargs):
    verification_method = kwargs.pop(
        "verification_method", "dns_txt" if state == "active" else None)
    verified_at = kwargs.pop("verified_at", STAMP if state == "active" else None)
    return CoreDomainSnapshot(ref, name, account, state, STAMP, STAMP,
        verification_method=verification_method, verified_at=verified_at, **kwargs)


def domain(ref, name, account="acct-a", verified=True, archived=False):
    return Domain(ref, name, account, archived, verified, NOW, NOW)


def pending_challenge(source="core_domain_ownership", account="acct-a", **kwargs):
    domain_name = kwargs.pop("domain_name", "pending.example.test")
    record_name = ("_47flare-verify." if source == "core_domain_ownership"
                   else "_47flare-verification.") + domain_name
    return VerificationChallengeSnapshot(source, account,
        hashlib.sha256(b"synthetic-token").hexdigest(),
        (NOW + timedelta(hours=5)).isoformat(), record_name,
        "" if source == "core_domain_ownership" else "47flare-verification=",
        failures=2, attempt_limit=10, **kwargs)


class ConsolidationTests(unittest.TestCase):
    def setUp(self):
        self.key = b"r" * 32

    def test_report_matches_both_inventories_without_exposing_values(self):
        core = CoreExportSnapshot("snap-private", True,
            (core_domain("core-private", "both.example.test"),), STAMP, "1")
        plugin = PluginSnapshot((domain("plugin-private", "both.example.test"),))
        report = reconcile_snapshots(core, plugin, RegistrySnapshot(), fingerprint_key=self.key)
        safe = json.dumps(report.safe_dict())
        self.assertEqual(report.counts["matched"], 1)
        self.assertEqual(report.counts["association_matches"], 1)
        self.assertEqual(report.counts["state_matches"], 1)
        for value in ("both.example.test", "acct-a", "core-private", "plugin-private"):
            self.assertNotIn(value, safe)

    def test_account_conflict_is_reviewed_and_never_planned_as_transfer(self):
        core = CoreExportSnapshot("snap", True,
            (core_domain("core-ref", "conflict.example.test", "acct-a"),), STAMP, "1")
        plugin = PluginSnapshot((domain("watcher-ref", "conflict.example.test", "acct-b"),))
        report = reconcile_snapshots(core, plugin, RegistrySnapshot(), fingerprint_key=self.key)
        plan = build_import_plan(core, plugin, report, plan_key=self.key)
        self.assertEqual(report.counts["association_conflicts"], 1)
        self.assertEqual(plan.candidates, ())
        self.assertEqual(plan.blocked_reason_counts["association_conflict_no_transfer"], 1)

    def test_core_only_active_domain_produces_additive_insert_candidate(self):
        core = CoreExportSnapshot("snap", True,
            (core_domain("core-ref", "new.example.test"),), STAMP, "1")
        report = reconcile_snapshots(core, PluginSnapshot(()), RegistrySnapshot(),
                                     fingerprint_key=self.key)
        plan = build_import_plan(core, PluginSnapshot(()), report, plan_key=self.key)
        self.assertEqual(report.counts["core_only"], 1)
        self.assertEqual(len(plan.candidates), 1)
        self.assertEqual(plan.candidates[0].operation, "insert_active")
        self.assertEqual(plan.candidates[0].source_ref, "core-ref")

    def test_import_plan_preserves_existing_domain_id_via_registry_crosswalk(self):
        row = core_domain("core-ref", "linked.example.test",
            service_links=(ServiceLinkSnapshot("domain-watcher", "domain", "resource-ref"),))
        core = CoreExportSnapshot("snap", True, (row,), STAMP, "1")
        plugin = PluginSnapshot((), resource_links=(("original-domain-id", "resource-ref"),))
        report = reconcile_snapshots(core, plugin, RegistrySnapshot(), fingerprint_key=self.key)
        plan = build_import_plan(core, plugin, report, plan_key=self.key)
        self.assertEqual(plan.candidates[0].target_domain_id, "original-domain-id")

    def test_core_pending_challenge_candidate_preserves_hash_format_and_expiry(self):
        challenge = pending_challenge()
        row = CoreDomainSnapshot("core-ref", "pending.example.test", "acct-a",
            "pending_verification", STAMP, STAMP, challenge=challenge)
        core = CoreExportSnapshot("snap", True, (row,), STAMP, "1")
        report = reconcile_snapshots(core, PluginSnapshot(()), RegistrySnapshot(),
                                     fingerprint_key=self.key)
        plan = build_import_plan(core, PluginSnapshot(()), report, plan_key=self.key)
        candidate = plan.candidates[0]
        self.assertEqual(candidate.operation, "insert_pending_preserve_challenge")
        self.assertEqual(candidate.challenge.token_sha256, challenge.token_sha256)
        self.assertEqual(candidate.challenge.record_name, challenge.record_name)
        self.assertEqual(candidate.challenge.value_prefix, "")
        self.assertEqual(candidate.challenge.expires_at, challenge.expires_at)
        self.assertEqual(candidate.challenge.failures, 2)

    def test_expired_and_unlinked_core_rows_require_manual_review(self):
        rows = (core_domain("c1", "expired.example.test", state="expired",
                            verification_method=None, verified_at=None),
                core_domain("c2", "unlinked.example.test", None, "unlinked",
                            verification_method=None, verified_at=None))
        core = CoreExportSnapshot("snap", True, rows, STAMP, "1")
        plugin = PluginSnapshot(())
        report = reconcile_snapshots(core, plugin, RegistrySnapshot(), fingerprint_key=self.key)
        plan = build_import_plan(core, plugin, report, plan_key=self.key)
        self.assertEqual(plan.candidates, ())
        self.assertEqual(plan.blocked_reason_counts["state_requires_manual_review"], 1)
        self.assertEqual(plan.blocked_reason_counts["unassociated_manual_review"], 1)

    def test_registry_missing_duplicate_and_account_mismatch_are_distinct(self):
        plugin = PluginSnapshot((domain("d1", "missing.example.test"),
                                 domain("d2", "duplicate.example.test"),
                                 domain("d3", "wrong-account.example.test")))
        registry = RegistrySnapshot(resources=(
            RegistryResourceSnapshot("r1", "domain", "duplicate.example.test", "acct-a",
                                     "domain-watcher", "svc-a", "active", 1),
            RegistryResourceSnapshot("r2", "domain", "duplicate.example.test", "acct-a",
                                     "domain-watcher", "svc-a", "active", 1),
            RegistryResourceSnapshot("r3", "domain", "wrong-account.example.test", "acct-b",
                                     "domain-watcher", "svc-a", "active", 1),
        ))
        report = reconcile_snapshots(CoreExportSnapshot("s", True, (), STAMP, "1"),
            plugin, registry, fingerprint_key=self.key)
        self.assertEqual(report.counts["registry_missing"], 1)
        self.assertEqual(report.counts["registry_duplicates"], 1)
        self.assertEqual(report.counts["registry_account_conflicts"], 1)

    def test_orphan_monitors_and_resource_service_relations_are_reported(self):
        plugin = PluginSnapshot(domains=(domain("d1", "site.example.test"),),
            monitors=(Monitor("m-orphan", "missing-domain", "https://synthetic.invalid/"),),
            resource_links=(("d1", "missing-resource"),),
            hosting_relations=(PluginRelationSnapshot("d1", "domain-ref", "rel-missing",
                                                       "host-ref", "active"),))
        report = reconcile_snapshots(CoreExportSnapshot("s", True, (), STAMP, "1"),
            plugin, RegistrySnapshot(), fingerprint_key=self.key)
        self.assertEqual(report.counts["orphan_monitors"], 1)
        self.assertEqual(report.counts["service_relation_inconsistencies"], 1)
        self.assertTrue(any(f.code == "plugin_resource_link_missing" for f in report.findings))

    def test_untracked_registry_hosting_relation_is_reported(self):
        registry = RegistrySnapshot(relations=(RegistryRelationSnapshot(
            "rel-private", "domain-watcher.domain.hosted_on", "domain-ref", "host-ref", "active"),))
        report = reconcile_snapshots(CoreExportSnapshot("s", True, (), STAMP, "1"),
            PluginSnapshot(()), registry, fingerprint_key=self.key)
        self.assertEqual(report.counts["service_relation_inconsistencies"], 1)
        self.assertEqual(report.findings[0].code, "registry_relation_untracked")

    def test_duplicate_inventory_names_are_not_auto_imported(self):
        rows = (core_domain("c1", "dup.example.test"), core_domain("c2", "dup.example.test"))
        core = CoreExportSnapshot("s", True, rows, STAMP, "1")
        report = reconcile_snapshots(core, PluginSnapshot(()), RegistrySnapshot(),
                                     fingerprint_key=self.key)
        plan = build_import_plan(core, PluginSnapshot(()), report, plan_key=self.key)
        self.assertEqual(report.counts["duplicate_core_names"], 1)
        self.assertEqual(plan.candidates, ())

    def test_incomplete_export_fails_closed(self):
        core = CoreExportSnapshot("s", False, (), STAMP, "1")
        with self.assertRaisesRegex(ValueError, "core_snapshot_incomplete"):
            reconcile_snapshots(core, PluginSnapshot(()), RegistrySnapshot(),
                                 fingerprint_key=self.key)

    def test_import_plan_is_deterministic_for_same_snapshot(self):
        core = CoreExportSnapshot("s", True,
            (core_domain("core-ref", "same.example.test"),), STAMP, "1")
        plugin = PluginSnapshot(())
        report = reconcile_snapshots(core, plugin, RegistrySnapshot(), fingerprint_key=self.key)
        first = build_import_plan(core, plugin, report, plan_key=self.key)
        second = build_import_plan(core, plugin, report, plan_key=self.key)
        self.assertEqual(first.plan_ref, second.plan_ref)
        self.assertEqual(first.candidates, second.candidates)

    def test_cutover_gate_fails_closed_until_all_requirements_are_true(self):
        readiness = CutoverReadiness(*(False for _ in range(11)))
        self.assertEqual(len(cutover_blockers(readiness)), 11)
        ready = CutoverReadiness(*(True for _ in range(11)))
        self.assertEqual(cutover_blockers(ready), ())

    def test_staging_is_idempotent_and_rollback_removes_only_stage(self):
        core = CoreExportSnapshot("s", True,
            (core_domain("core-ref", "stage.example.test"),), STAMP, "1")
        plugin = PluginSnapshot(())
        report = reconcile_snapshots(core, plugin, RegistrySnapshot(), fingerprint_key=self.key)
        plan = build_import_plan(core, plugin, report, plan_key=self.key)

        class FakeStage:
            def __init__(self): self.rows = {}
            @contextmanager
            def transaction(self):
                original = dict(self.rows)
                try: yield
                except Exception:
                    self.rows = original
                    raise
            def read_plan(self, ref): return self.rows.get(ref)
            def write_plan(self, ref, snapshot, candidates):
                self.rows[ref] = tuple(candidates)
            def delete_plan(self, ref): self.rows.pop(ref, None)

        staging = FakeStage()
        self.assertEqual(stage_import_plan(plan, staging), "staged")
        self.assertEqual(stage_import_plan(plan, staging), "already_staged")
        self.assertEqual(len(staging.rows), 1)
        self.assertTrue(rollback_staged_plan(plan.plan_ref, staging))
        self.assertFalse(staging.rows)
        self.assertFalse(rollback_staged_plan(plan.plan_ref, staging))

    def test_staging_refuses_plans_with_unresolved_conflicts(self):
        core = CoreExportSnapshot("s", True,
            (core_domain("c", "conflict.example.test", "acct-a"),), STAMP, "1")
        plugin = PluginSnapshot((domain("d", "conflict.example.test", "acct-b"),))
        report = reconcile_snapshots(core, plugin, RegistrySnapshot(), fingerprint_key=self.key)
        plan = build_import_plan(core, plugin, report, plan_key=self.key)
        class FakeStage:
            @contextmanager
            def transaction(self): yield
            def read_plan(self, _ref): return None
            def write_plan(self, *_args): self.wrote = True
            def delete_plan(self, *_args): pass
        with self.assertRaisesRegex(ValueError, "manual_review_required"):
            stage_import_plan(plan, FakeStage())


class ImportedChallengeCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.clock, self.repository, self.dns = Clock(), Repository(), DNS()

    def test_imported_core_raw_txt_convention_verifies_without_plaintext_token(self):
        from domain_watcher.domains import DomainService

        name, account, token = "pending.example.test", "acct-a", "synthetic-core-token"
        record_name = "_47flare-verify." + name
        challenge = {"token_hash": hashlib.sha256(token.encode()).hexdigest(),
            "account_id": account, "expires_at": (self.clock.now() + timedelta(hours=3)).isoformat(),
            "used": False, "state": "pending_verification", "record_name": record_name,
            "record_value_prefix": "", "verification_failures": 2, "attempt_limit": 10,
            "verification_source": "core_domain_ownership"}
        self.repository.set_state("challenge:" + name, challenge)
        self.dns.txt[record_name] = [token]
        domain_result = DomainService(self.repository, self.dns, self.clock).confirm_verification(name, account)
        self.assertTrue(domain_result.verified)
        stored = self.repository.get_state("challenge:" + name)
        self.assertEqual(stored["state"], "completed")
        self.assertEqual(stored["token_hash"], "")
        self.assertNotIn(token, repr(stored))

    def test_imported_core_failed_attempts_preserve_limit_and_expire(self):
        from domain_watcher.domains import DomainService, VerificationError

        name, account = "pending.example.test", "acct-a"
        record_name = "_47flare-verify." + name
        self.repository.set_state("challenge:" + name, {
            "token_hash": hashlib.sha256(b"expected").hexdigest(), "account_id": account,
            "expires_at": (self.clock.now() + timedelta(hours=3)).isoformat(), "used": False,
            "state": "pending_verification", "record_name": record_name,
            "record_value_prefix": "", "verification_failures": 9, "attempt_limit": 10,
            "verification_source": "core_domain_ownership"})
        self.dns.txt[record_name] = ["wrong-value"]
        service = DomainService(self.repository, self.dns, self.clock)
        with self.assertRaises(VerificationError):
            service.confirm_verification(name, account)
        stored = self.repository.get_state("challenge:" + name)
        self.assertEqual(stored["state"], "expired")
        self.assertEqual(stored["verification_failures"], 10)
        self.assertEqual(stored["token_hash"], "")


class DomainClassificationMigrationTests(unittest.TestCase):
    def test_v1_store_upgrade_is_additive_preserves_ids_and_old_writes(self):
        from domain_watcher.sqlite_store import SQLiteDomainWatcherStore

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "plugin.sqlite3"
            connection = sqlite3.connect(path)
            connection.executescript("""
                CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
                INSERT INTO schema_migrations VALUES(1,'2026-01-01T00:00:00+00:00');
                CREATE TABLE domains (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, account_id TEXT,
                    archived INTEGER NOT NULL, verified INTEGER NOT NULL,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                INSERT INTO domains VALUES
                    ('existing-id','client.example.test','acct-a',0,1,
                     '2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00'),
                    ('unclassified-id','unassigned.example.test',NULL,0,0,
                     '2026-01-02T00:00:00+00:00','2026-01-02T00:00:00+00:00');
                PRAGMA user_version=1;
            """)
            connection.close()

            store = SQLiteDomainWatcherStore(path)
            self.assertEqual(store.SCHEMA_VERSION, 2)
            self.assertEqual(store.get_domain("existing-id").domain_kind, "customer_associated")
            self.assertEqual(store.get_domain("unclassified-id").domain_kind,
                             "legacy_unclassified")
            self.assertEqual(store.get_domain("existing-id").id, "existing-id")

            # The additive sidecar leaves the v1 domains table shape unchanged,
            # so the rollback wheel can still insert a legacy row.
            with store._connection() as db:
                db.execute("INSERT INTO domains VALUES(?,?,?,?,?,?,?)", (
                    "rollback-row", "rollback.example.test", None, 0, 0,
                    "2026-01-03T00:00:00+00:00", "2026-01-03T00:00:00+00:00"))
                version = db.execute("PRAGMA user_version").fetchone()[0]
            self.assertEqual(version, 2)
            self.assertEqual(store.get_domain("rollback-row").domain_kind,
                             "legacy_unclassified")
if __name__ == "__main__":
    unittest.main()
