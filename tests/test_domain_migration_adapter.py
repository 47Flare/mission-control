from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from domain_watcher.consolidation import (
    CoreDomainSnapshot, CoreExportSnapshot, PluginSnapshot,
    RegistrySnapshot, VerificationChallengeSnapshot, reconcile_snapshots,
)
from domain_watcher.domain_migration import build_crosswalk_proposals, run_dry_run
from domain_watcher.domain_migration_adapter import (
    AtlasDomainMigrationAdapter, SECTIONS, SnapshotIntegrityError,
    checksum_section, checksum_snapshot,
)
from domain_watcher.domains import DomainService
from domain_watcher.contracts import Domain
from domain_watcher.consolidation import RegistryResourceSnapshot
from domain_watcher.sqlite_store import SQLiteDomainWatcherStore
from domain_watcher.writer_gate import (
    DomainOwnershipFrozen, DomainOwnershipWriteGate, DomainWriterConflict,
)
from domain_watcher_fakes import Clock


NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
OPERATION_ID = "dmo_" + "a" * 32
SNAPSHOT_ID = "dms_" + "b" * 32


class FrozenClock:
    def __init__(self, value=NOW): self.value = value
    def now(self): return self.value


def manifest_for(sections, *, operation_id=OPERATION_ID, snapshot_id=SNAPSHOT_ID,
                 expires_at=None):
    event_watermark = max((row.get("event_id", 0)
        for row in sections["core_ownership_events"]), default=0)
    registry_watermark = max((row.get("id", 0)
        for row in sections["registry_audit"]), default=0)
    return {"schema_version": 1, "snapshot_id": snapshot_id,
        "operation_id": operation_id, "created_at": NOW.isoformat(),
        "expires_at": (expires_at or (NOW + timedelta(hours=24)).isoformat()),
        "complete": True, "event_watermark": event_watermark,
        "registry_audit_watermark": registry_watermark,
        "sections": {name: {"count": len(sections[name]),
            "sha256": checksum_section(sections[name])} for name in SECTIONS},
        "sha256": checksum_snapshot(sections)}


class FakeMigrationPort:
    def __init__(self, sections=None, *, clock=None):
        self.sections = sections or {name: () for name in SECTIONS}
        self.clock = clock or FrozenClock()
        self.manifest = manifest_for(self.sections)
        self.acknowledgements = []
        self.parity_calls = []
        self.page_calls = []
        self.page_mutator = None

    def report_writer_state(self, *, operation_id, state):
        self.acknowledgements.append((operation_id, state))
        return {"operation_id": operation_id, "plugin_writer_state": state}

    def report_parity(self, **kwargs):
        self.parity_calls.append(kwargs)

    def snapshot_manifest(self, snapshot_id): return dict(self.manifest)

    def read_snapshot_page(self, *, snapshot_id, section, cursor=0, limit=100):
        self.page_calls.append((section, cursor, limit))
        rows = self.sections[section][cursor:cursor + limit]
        end = cursor + len(rows)
        next_cursor = end if end < len(self.sections[section]) else None
        page = {"schema_version": 1, "snapshot_id": snapshot_id,
            "section": section, "cursor": cursor, "rows": tuple(rows),
            "next_cursor": next_cursor, "complete": True,
            "section_manifest": self.manifest["sections"][section]}
        return self.page_mutator(page) if self.page_mutator else page

    def stage_crosswalk(self, *, snapshot_id, proposals): return ()
    def staged_crosswalk(self, *, snapshot_id): return ()
    def approve_import_plan(self, **_kwargs): return {"state": "approved"}
    def assert_import_plan_approved(self, **_kwargs): return {"state": "approved"}
    def verify_import(self, **_kwargs): return {"state": "verified"}
    def record_import_rollback(self, **_kwargs): return {"state": "rolled_back"}
    def assert_writer_unfreeze_allowed(self, **_kwargs): return {"allowed": True}


def adapter(port, clock=None, page_size=100):
    return AtlasDomainMigrationAdapter(port, clock=clock or FrozenClock(), page_size=page_size)


class MigrationAdapterTests(unittest.TestCase):
    def test_core_v1_canonical_hash_encoding_is_stable(self):
        rows = ({"z": "é", "a": 1}, {"a": None, "b": True})
        expected = hashlib.sha256(
            b'{"a":1,"z":"\\u00e9"}\n{"a":null,"b":true}\n').hexdigest()
        self.assertEqual(checksum_section(rows), expected)
        sections = {name: () for name in SECTIONS}
        sections[SECTIONS[0]] = rows
        material = b"".join(SECTIONS[0].encode("ascii") + b"\0" +
            json.dumps(dict(row), ensure_ascii=True, sort_keys=True,
                       separators=(",", ":")).encode("utf-8") + b"\n" for row in rows)
        self.assertEqual(checksum_snapshot(sections), hashlib.sha256(material).hexdigest())

    def test_loads_all_six_sections_and_preserves_history(self):
        sections = {name: () for name in SECTIONS}
        sections["core_domains"] = ({"id": "dom_" + "1" * 32,
            "canonical_domain": "synthetic.example.test", "account_id": "acct-a",
            "state": "active", "associated_by": "a" * 24,
            "associated_at": NOW.isoformat(), "verification_method": "dns_txt",
            "verified_at": NOW.isoformat(), "verification_expires_at": None,
            "verification_token_hash": None, "verification_requested_by": "b" * 24,
            "verification_failures": 0, "created_at": NOW.isoformat(),
            "updated_at": NOW.isoformat()},)
        sections["core_ownership_events"] = ({"event_id": 7,
            "actor_hash": "f" * 24, "canonical_domain": "synthetic.example.test"},)
        sections["registry_audit"] = ({"id": 9, "actor_plugin": "domain-watcher"},)
        port = FakeMigrationPort(sections)
        result = adapter(port).load_snapshot(snapshot_id=SNAPSHOT_ID,
                                             operation_id=OPERATION_ID)
        self.assertEqual(tuple(result.sections), SECTIONS)
        self.assertEqual(result.core.records[0].source_ref, "dom_" + "1" * 32)
        self.assertEqual(result.core.historical_sections["core_ownership_events"],
                         sections["core_ownership_events"])
        self.assertEqual(result.registry.audit_rows, sections["registry_audit"])
        self.assertEqual([x[0] for x in port.page_calls], list(SECTIONS))

    def test_checks_page_boundaries_and_incomplete_cursor(self):
        rows = tuple({"event_id": n + 1} for n in range(3))
        sections = {name: () for name in SECTIONS}
        sections["core_ownership_events"] = rows
        port = FakeMigrationPort(sections)
        self.assertEqual(len(adapter(port, page_size=2).load_snapshot(
            snapshot_id=SNAPSHOT_ID, operation_id=OPERATION_ID).sections[
                "core_ownership_events"]), 3)
        port.page_mutator = lambda page: {**page, "next_cursor": None} if page["cursor"] == 0 else page
        with self.assertRaisesRegex(SnapshotIntegrityError, "snapshot_pagination_incomplete"):
            adapter(port, page_size=2).load_snapshot(snapshot_id=SNAPSHOT_ID,
                                                     operation_id=OPERATION_ID)

    def test_rejects_tampered_rows_manifest_and_operation_mismatch(self):
        sections = {name: () for name in SECTIONS}
        sections["core_ownership_events"] = ({"event": "created"},)
        port = FakeMigrationPort(sections)
        port.page_mutator = lambda page: ({**page, "rows": ({"event": "tampered"},)}
            if page["section"] == "core_ownership_events" else page)
        with self.assertRaisesRegex(SnapshotIntegrityError, "snapshot_section_checksum_mismatch"):
            adapter(port).load_snapshot(snapshot_id=SNAPSHOT_ID, operation_id=OPERATION_ID)
        port.page_mutator = None
        with self.assertRaisesRegex(SnapshotIntegrityError, "snapshot_manifest_mismatch"):
            adapter(port).load_snapshot(snapshot_id=SNAPSHOT_ID, operation_id="dmo_" + "c" * 32)

    def test_rejects_expired_snapshot(self):
        port = FakeMigrationPort()
        port.manifest = manifest_for(port.sections, expires_at=(NOW - timedelta(seconds=1)).isoformat())
        with self.assertRaisesRegex(SnapshotIntegrityError, "snapshot_expired_or_future"):
            adapter(port).load_snapshot(snapshot_id=SNAPSHOT_ID, operation_id=OPERATION_ID)

    def test_rejects_watermark_inconsistent_with_exported_history(self):
        sections = {name: () for name in SECTIONS}
        sections["core_ownership_events"] = ({"event_id": 4},)
        port = FakeMigrationPort(sections)
        port.manifest["event_watermark"] = 5
        with self.assertRaisesRegex(SnapshotIntegrityError,
                                   "snapshot_event_watermark_mismatch"):
            adapter(port).load_snapshot(snapshot_id=SNAPSHOT_ID, operation_id=OPERATION_ID)

    def test_core_pending_challenge_and_registry_rows_are_normalized(self):
        challenge_hash = hashlib.sha256(b"synthetic challenge").hexdigest()
        sections = {name: () for name in SECTIONS}
        sections["core_domains"] = ({"id": "dom_" + "2" * 32,
            "canonical_domain": "pending.example.test", "account_id": "acct-a",
            "state": "pending_verification", "associated_by": "a" * 24,
            "associated_at": NOW.isoformat(), "verification_method": "dns_txt",
            "verified_at": None, "verification_expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "verification_token_hash": challenge_hash, "verification_requested_by": "b" * 24,
            "verification_failures": 2, "created_at": NOW.isoformat(),
            "updated_at": NOW.isoformat()},)
        sections["registry_resources"] = ({"id": "res_" + "3" * 32,
            "resource_type": "domain", "account_id": "acct-a", "provider_id": "domain-watcher",
            "service_id": "svc-a", "provider_epoch": 2, "external_ref": "domain-id",
            "incarnation": 1, "status": "active", "revision": 4,
            "provider_active": True, "current_epoch": 2, "metadata": {"fqdn": "pending.example.test"},
            "created_at": NOW.isoformat(), "updated_at": NOW.isoformat()},)
        port = FakeMigrationPort(sections)
        result = adapter(port).load_snapshot(snapshot_id=SNAPSHOT_ID, operation_id=OPERATION_ID)
        challenge = result.core.records[0].challenge
        self.assertEqual(challenge.record_name, "_47flare-verify.pending.example.test")
        self.assertEqual(challenge.value_prefix, "")
        self.assertEqual(challenge.attempt_limit, 10)
        self.assertEqual(result.registry.resources[0].provider_epoch, 2)

    def test_expired_pending_core_challenge_is_not_planned_as_pending(self):
        sections = {name: () for name in SECTIONS}
        sections["core_domains"] = ({"id": "dom_" + "5" * 32,
            "canonical_domain": "expired.example.test", "account_id": "acct-a",
            "state": "pending_verification", "associated_by": None,
            "associated_at": NOW.isoformat(), "verification_method": "dns_txt",
            "verified_at": None, "verification_expires_at": (NOW - timedelta(seconds=1)).isoformat(),
            "verification_token_hash": hashlib.sha256(b"expired").hexdigest(),
            "verification_requested_by": None, "verification_failures": 1,
            "created_at": NOW.isoformat(), "updated_at": NOW.isoformat()},)
        snapshot = adapter(FakeMigrationPort(sections)).load_snapshot(
            snapshot_id=SNAPSHOT_ID, operation_id=OPERATION_ID)
        self.assertEqual(snapshot.core.records[0].state, "expired")
        self.assertIsNone(snapshot.core.records[0].challenge)
        report = reconcile_snapshots(snapshot.core, PluginSnapshot(()),
            snapshot.registry, fingerprint_key=b"k" * 32)
        self.assertIn("core_pending_challenge_expired", {f.code for f in report.findings})

    def test_dry_run_never_reports_cutover_parity(self):
        port = FakeMigrationPort()
        atlas = adapter(port).load_snapshot(snapshot_id=SNAPSHOT_ID, operation_id=OPERATION_ID)
        plugin = PluginSnapshot((), complete=True, frozen_operation_id=OPERATION_ID)
        result = run_dry_run(atlas, plugin, operation_id=OPERATION_ID)
        self.assertEqual(result.safe_dict()["parity"], "planned_only_not_reported")
        self.assertFalse(result.safe_dict()["cutover_authorized"])
        self.assertEqual(port.parity_calls, [])

    def test_crosswalk_proposals_require_unique_active_same_account_resource(self):
        core = CoreExportSnapshot(SNAPSHOT_ID, True, (
            CoreDomainSnapshot("dom_" + "1" * 32, "shared.example.test", "acct-a",
                "active", NOW.isoformat(), NOW.isoformat(), verified_at=NOW.isoformat()),),
            NOW.isoformat(), "1", operation_id=OPERATION_ID)
        local_domain = Domain("domain-a", "shared.example.test", "acct-a", False, True, NOW, NOW)
        plugin = PluginSnapshot((local_domain,))
        registry = RegistrySnapshot((RegistryResourceSnapshot(
            "res_" + "2" * 32, "domain", "shared.example.test", "acct-a",
            "domain-watcher", "service-a", "active", 2, provider_epoch=3,
            current_provider_epoch=3, provider_active=True),))
        proposals = build_crosswalk_proposals(core, plugin, registry)
        self.assertEqual(len(proposals), 1)
        self.assertEqual(proposals[0]["source_domain_id"], "dom_" + "1" * 32)
        self.assertEqual(proposals[0]["plugin_domain_id"], "domain-a")
        self.assertEqual(proposals[0]["account_id"], "acct-a")
        cross_account = RegistrySnapshot((RegistryResourceSnapshot(
            "res_" + "3" * 32, "domain", "shared.example.test", "acct-b",
            "domain-watcher", "service-b", "active", 1, provider_epoch=3,
            current_provider_epoch=3, provider_active=True),))
        self.assertEqual(build_crosswalk_proposals(core, plugin, cross_account), ())
        stale = RegistrySnapshot((RegistryResourceSnapshot(
            "res_" + "4" * 32, "domain", "shared.example.test", "acct-a",
            "domain-watcher", "service-a", "active", 2, provider_epoch=2,
            current_provider_epoch=3, provider_active=True),))
        self.assertEqual(build_crosswalk_proposals(core, plugin, stale), ())

    def test_actual_core_candidate_v1_compatibility(self):
        core_root = os.environ.get("DOMAIN_MIGRATION_CORE_ROOT")
        if not core_root:
            self.skipTest("set DOMAIN_MIGRATION_CORE_ROOT to Atlas candidate worktree")
        runner = Path(__file__).with_name("domain_migration_core_compat_runner.py")
        env = dict(os.environ)
        env["DOMAIN_MIGRATION_CORE_ROOT"] = core_root
        env["DOMAIN_WATCHER_ROOT"] = str(Path(__file__).resolve().parents[1])
        result = subprocess.run([sys.executable, str(runner)], env=env,
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class WriterGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "plugin.sqlite3"
        self.clock = Clock()
        self.store = SQLiteDomainWatcherStore(self.path)
        self.gate = DomainOwnershipWriteGate(self.store, self.clock)
        self.service = DomainService(self.store, None, self.clock, write_gate=self.gate)

    def tearDown(self): self.temp.cleanup()

    def test_freeze_is_durable_across_reopen_and_blocks_only_ownership_writes(self):
        domain = self.service.add_admin("initial.example.test", "acct-a")
        from domain_watcher.contracts import Monitor, ProbeResult
        monitor = Monitor("monitor-a", domain.id, "https://initial.example.test/",
                          60, 10, 200, 399, True)
        self.store.save_monitor(monitor)
        self.gate.freeze_local(OPERATION_ID)
        reopened = SQLiteDomainWatcherStore(self.path)
        restarted_gate = DomainOwnershipWriteGate(reopened, self.clock)
        self.assertEqual(restarted_gate.status(), {"state": "frozen", "operation_id": OPERATION_ID})
        with self.assertRaises(DomainOwnershipFrozen):
            DomainService(reopened, None, self.clock, write_gate=restarted_gate).add_admin(
                "blocked.example.test", "acct-a")
        reopened.append_result(ProbeResult("monitor-a", self.clock.now(), "ONLINE", 200, 5, None))
        self.assertEqual(len(reopened.results("monitor-a")), 1)
        self.assertEqual(len(reopened.list_domains()), 1)

    def test_freeze_drains_an_active_writer_before_returning(self):
        entered, release, frozen = (threading.Event(), threading.Event(), threading.Event())

        def existing_writer():
            with self.gate.writer():
                entered.set()
                release.wait(5)

        writer_thread = threading.Thread(target=existing_writer)
        writer_thread.start()
        self.assertTrue(entered.wait(2))
        freeze_thread = threading.Thread(target=lambda: (self.gate.freeze_local(OPERATION_ID), frozen.set()))
        freeze_thread.start()
        self.assertFalse(frozen.wait(0.1))
        release.set()
        writer_thread.join(2)
        freeze_thread.join(2)
        self.assertTrue(frozen.is_set())
        with self.assertRaises(DomainOwnershipFrozen):
            with self.gate.writer():
                pass

    def test_ack_retry_and_unfreeze_require_same_operation_and_confirmation(self):
        port = FakeMigrationPort()
        self.gate.freeze_local(OPERATION_ID)
        self.gate.acknowledge_freeze(adapter(port, self.clock), OPERATION_ID)
        self.gate.acknowledge_freeze(adapter(port, self.clock), OPERATION_ID)
        self.assertEqual(port.acknowledgements, [(OPERATION_ID, "frozen")] * 2)
        with self.assertRaisesRegex(Exception, "confirmation_required"):
            self.gate.unfreeze(adapter(port, self.clock), OPERATION_ID, confirmation="no")
        self.gate.unfreeze(adapter(port, self.clock), OPERATION_ID,
                           confirmation="UNFREEZE_DOMAIN_WRITER")
        self.assertEqual(self.gate.status()["state"], "unfrozen")
        with self.assertRaises(DomainWriterConflict):
            # The completed operation cannot be replayed as a new freeze.
            self.gate.freeze_local(OPERATION_ID)

    def test_ack_failure_keeps_writer_blocked_and_resume_is_retryable(self):
        class FailOncePort(FakeMigrationPort):
            fail = True
            def report_writer_state(inner, *, operation_id, state):
                if inner.fail:
                    inner.fail = False
                    raise RuntimeError("synthetic unavailable")
                return super(FailOncePort, inner).report_writer_state(
                    operation_id=operation_id, state=state)
        port = FailOncePort()
        self.gate.freeze_local(OPERATION_ID)
        with self.assertRaises(RuntimeError):
            self.gate.acknowledge_freeze(adapter(port, self.clock), OPERATION_ID)
        with self.assertRaises(DomainOwnershipFrozen):
            with self.gate.writer(): pass
        self.gate.acknowledge_freeze(adapter(port, self.clock), OPERATION_ID)

    def test_interruption_during_unfreeze_survives_restart_fail_closed(self):
        class FailUnfreezeOnce(FakeMigrationPort):
            def __init__(inner):
                super().__init__(); inner.fail_unfreeze = True
            def report_writer_state(inner, *, operation_id, state):
                if state == "unfrozen" and inner.fail_unfreeze:
                    inner.fail_unfreeze = False
                    raise RuntimeError("synthetic interruption")
                return super(FailUnfreezeOnce, inner).report_writer_state(
                    operation_id=operation_id, state=state)
        port = FailUnfreezeOnce()
        self.gate.freeze_local(OPERATION_ID)
        with self.assertRaises(RuntimeError):
            self.gate.unfreeze(adapter(port, self.clock), OPERATION_ID,
                               confirmation="UNFREEZE_DOMAIN_WRITER")
        self.assertEqual(self.gate.status()["state"], "unfreezing")
        reopened = SQLiteDomainWatcherStore(self.path)
        recovered_gate = DomainOwnershipWriteGate(reopened, self.clock)
        with self.assertRaises(DomainOwnershipFrozen):
            with recovered_gate.writer(): pass
        recovered_gate.unfreeze(adapter(port, self.clock), OPERATION_ID,
                                confirmation="UNFREEZE_DOMAIN_WRITER")
        self.assertEqual(recovered_gate.status()["state"], "unfrozen")


if __name__ == "__main__": unittest.main()
