from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest

from domain_watcher.consolidation import (CoreDomainSnapshot, CoreExportSnapshot,
    RegistryRelationSnapshot, RegistryResourceSnapshot, RegistrySnapshot, ServiceLinkSnapshot)
from domain_watcher.domain_importer import DomainImportError, DomainImportManager
from domain_watcher.domain_migration_adapter import AtlasMigrationSnapshot, SECTIONS, checksum_section, checksum_snapshot
from domain_watcher.domain_ownership_reader import (DomainOwnershipReadError,
    DomainOwnershipReadFacade, HostAuthorizedDomainContext)
from domain_watcher.sqlite_store import SQLiteDomainWatcherStore
from domain_watcher.writer_gate import DomainOwnershipWriteGate
from domain_watcher_fakes import Clock


NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
OP = "dmo_" + "a" * 32
SNAP = "dms_" + "b" * 32


def make_snapshot(*, service_id="svc-demo"):
    expires = (NOW + timedelta(hours=2)).isoformat()
    link = ServiceLinkSnapshot("domain-watcher", "domain", "res_" + "c" * 32,
        service_id, "active", "link-1", "dom_" + "d" * 32, "acct-a", NOW.isoformat(), "actor-hash")
    core_row = CoreDomainSnapshot("dom_" + "d" * 32, "import.example.test", "acct-a",
        "active", NOW.isoformat(), NOW.isoformat(), "dns_txt", NOW.isoformat(), None, (link,))
    resource = RegistryResourceSnapshot("res_" + "c" * 32, "domain", "import.example.test",
        "acct-a", "domain-watcher", service_id, "active", 1, 1, 1, 1, True,
        NOW.isoformat(), NOW.isoformat())
    relation = RegistryRelationSnapshot("rel_" + "e" * 32,
        "domain-watcher.domain.hosted_on", resource.resource_ref, "hosting-ref", "active",
        "acct-a", "domain-watcher", 1, 1, True, 1, "domain", "active", "hosting", "active",
        NOW.isoformat(), NOW.isoformat())
    rows = {name: () for name in SECTIONS}
    rows["core_domains"] = ({"id": core_row.source_ref},)
    rows["core_service_links"] = ({"id": "link-1", "domain_id": core_row.source_ref,
        "account_id": "acct-a", "plugin_id": "domain-watcher", "service_id": service_id,
        "resource_id": resource.resource_ref},)
    rows["core_ownership_events"] = ({"event_id": 1, "event": "created"},)
    rows["registry_resources"] = ({"id": resource.resource_ref},)
    rows["registry_relations"] = ({"id": relation.relation_ref},)
    rows["registry_audit"] = ({"id": 1, "operation": "registered"},)
    core = CoreExportSnapshot(SNAP, True, (core_row,), NOW.isoformat(), "1",
        operation_id=OP, expires_at=expires, event_watermark=1, registry_audit_watermark=1,
        historical_sections={"core_service_links": rows["core_service_links"],
            "core_ownership_events": rows["core_ownership_events"],
            "registry_audit": rows["registry_audit"]})
    registry = RegistrySnapshot((resource,), (), True, rows["registry_audit"])
    return AtlasMigrationSnapshot(core, registry, rows)


class DomainImporterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = SQLiteDomainWatcherStore(Path(self.tmp.name) / "domain.sqlite3")
        self.clock = Clock(); self.clock.value = NOW
        self.gate = DomainOwnershipWriteGate(self.store, self.clock)
        self.gate.freeze_local(OP)
        self.manager = DomainImportManager(self.store, self.clock)
        self.snapshot = make_snapshot()
        self.proposal = self.manager.propose(self.snapshot,
            __import__("domain_watcher.consolidation", fromlist=["PluginSnapshot"]).PluginSnapshot(
                (), frozen_operation_id=OP))

    def tearDown(self): self.tmp.cleanup()

    def test_persistent_import_readback_rollback_and_retry_idempotency(self):
        approved = self.manager.approve(self.proposal.plan_digest,
            operation_id=OP, actor_id="synthetic-superadmin")
        self.assertEqual(approved["state"], "approved")
        first = self.manager.import_approved(self.proposal.plan_digest, operation_id=OP)
        second = self.manager.import_approved(self.proposal.plan_digest, operation_id=OP)
        self.assertEqual(first["state"], "import_persisted")
        self.assertEqual(second["state"], "import_persisted")
        self.assertEqual(len(self.store.list_domains()), 1)
        reopened = SQLiteDomainWatcherStore(self.store.path)
        manager_after_restart = DomainImportManager(reopened, self.clock)
        evidence = manager_after_restart.verify_import(OP, SNAP, self.proposal.plan_digest)
        self.assertTrue(evidence.verified)
        self.assertEqual(evidence.domain_count, 1)
        self.assertEqual(dict(evidence.history_counts), {
            "core_service_links": 1, "core_ownership_events": 1, "registry_audit": 1})
        from domain_watcher.writer_gate import DomainWriterConflict
        class CoreGateError(RuntimeError):
            code = "domain_migration_import_rollback_required"
        class Adapter:
            def acknowledge_writer_state(self, **_kwargs): return {"ok": True}
            def assert_writer_unfreeze_allowed(self, **_kwargs):
                raise CoreGateError()
        with self.assertRaisesRegex(DomainWriterConflict, "rollback_required"):
            self.gate.unfreeze(Adapter(), OP, confirmation="UNFREEZE_DOMAIN_WRITER")
        rolled = self.manager.rollback_import(self.proposal.plan_digest, operation_id=OP)
        self.assertEqual(rolled["state"], "rolled_back")
        self.assertEqual(self.store.list_domains(), ())
        self.assertEqual(self.manager.rollback_import(self.proposal.plan_digest,
            operation_id=OP)["state"], "rolled_back")

    def test_import_preserves_existing_operational_records_and_preferences(self):
        from domain_watcher.contracts import Domain, Monitor, ProbeResult
        from domain_watcher.preferences import NotificationPreferences
        local_domain = Domain("local-domain", "local.example.test", "acct-local", False,
            True, NOW, NOW, "customer_associated")
        self.store.save_domain(local_domain)
        monitor = Monitor("local-monitor", local_domain.id, "https://local.example.test/",
                          interval_seconds=60, timeout_seconds=9, enabled=True)
        self.store.save_monitor(monitor)
        result = ProbeResult(monitor.id, NOW, "ONLINE", 200, 17, None)
        self.store.append_result(result)
        preferences = NotificationPreferences(self.store)
        preferences.set_user_enabled("synthetic-user", "local-domain", False)
        preferences.set_admin_suppressed("local-domain", True)
        self.store.set_state("incident:local-monitor", {"incident_id": "incident-local",
            "state": "open", "failure_count": 2})
        self.manager.approve(self.proposal.plan_digest, operation_id=OP,
                             actor_id="synthetic-superadmin")
        self.manager.import_approved(self.proposal.plan_digest, operation_id=OP)
        self.assertEqual(self.store.get_domain(local_domain.id), local_domain)
        self.assertEqual(self.store.get_monitor(monitor.id), monitor)
        self.assertEqual(self.store.results(monitor.id), (result,))
        self.assertEqual(preferences.should_notify("synthetic-user", "local-domain"), False)
        self.assertEqual(self.store.get_state("incident:local-monitor"), {
            "incident_id": "incident-local", "state": "open", "failure_count": 2})
        self.assertEqual(len(self.store.list_domains()), 2)

    def test_readback_detects_tampered_import_and_rollback_refuses(self):
        self.manager.approve(self.proposal.plan_digest, operation_id=OP,
                             actor_id="synthetic-superadmin")
        self.manager.import_approved(self.proposal.plan_digest, operation_id=OP)
        domain = self.store.list_domains()[0]
        from dataclasses import replace
        self.store.save_domain(replace(domain, account_id="acct-b"))
        with self.assertRaises(DomainImportError):
            self.manager.verify_import(OP, SNAP, self.proposal.plan_digest)
        with self.assertRaises(DomainImportError):
            self.manager.rollback_import(self.proposal.plan_digest, operation_id=OP)

    def test_recovery_requires_atomic_transaction_absence(self):
        self.manager.approve(self.proposal.plan_digest, operation_id=OP,
                             actor_id="synthetic-superadmin")
        original_save = self.store.save_domain
        def fail_after_domain_write(domain):
            original_save(domain)
            raise RuntimeError("synthetic interruption inside transaction")
        self.store.save_domain = fail_after_domain_write
        with self.assertRaisesRegex(RuntimeError, "synthetic interruption"):
            self.manager.import_approved(self.proposal.plan_digest, operation_id=OP)
        self.store.save_domain = original_save
        self.assertEqual(self.store.list_domains(), ())
        self.assertEqual(self.store.get_state("domain-migration:import-active")["state"],
                         "import_in_progress")
        recovered = self.manager.recover_interrupted(self.proposal.plan_digest, operation_id=OP)
        self.assertEqual(recovered["state"], "approved")

    def test_interrupted_import_with_partial_rows_fails_closed(self):
        self.manager.approve(self.proposal.plan_digest, operation_id=OP,
                             actor_id="synthetic-superadmin")
        state = self.store.get_state("domain-migration:import-plan:" + self.proposal.plan_digest)
        state["state"] = "import_in_progress"
        self.store.set_state("domain-migration:import-plan:" + self.proposal.plan_digest, state)
        from domain_watcher.domain_importer import digest
        immutable = {key: value for key, value in state.items() if key not in {
            "state", "plan_digest", "approved_by_hash", "approved_at", "import_result", "rolled_back_at"}}
        state["plan_digest"] = digest(immutable)
        self.store.delete_state("domain-migration:import-plan:" + self.proposal.plan_digest)
        self.store.set_state("domain-migration:import-plan:" + state["plan_digest"], state)
        from dataclasses import replace
        candidate = self.proposal.candidates[0]
        from domain_watcher.contracts import Domain
        self.store.save_domain(Domain(candidate["target_domain_id"], candidate["canonical_domain"],
            candidate["account_id"], False, True, NOW, NOW, "customer_associated"))
        with self.assertRaisesRegex(DomainImportError, "partial_import_detected"):
            self.manager.recover_interrupted(state["plan_digest"], operation_id=OP)

    def test_unresolved_conflicts_cannot_be_approved(self):
        # A manually persisted unresolved plan is rejected by the same approval gate.
        state = self.store.get_state("domain-migration:import-plan:" + self.proposal.plan_digest)
        state["manual_review_count"] = 1
        immutable = {key: value for key, value in state.items() if key not in {
            "state", "plan_digest", "approved_by_hash", "approved_at", "import_result", "rolled_back_at"}}
        from domain_watcher.domain_importer import digest
        state["plan_digest"] = digest(immutable)
        self.store.delete_state("domain-migration:import-plan:" + self.proposal.plan_digest)
        self.store.set_state("domain-migration:import-plan:" + state["plan_digest"], state)
        with self.assertRaisesRegex(DomainImportError, "manual_review_required"):
            self.manager.approve(state["plan_digest"], operation_id=OP, actor_id="synthetic-admin")


class DomainOwnershipReadFacadeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = SQLiteDomainWatcherStore(Path(self.tmp.name) / "reader.sqlite3")
        self.clock = Clock(); self.clock.value = NOW
        from domain_watcher.domains import DomainService
        from domain_watcher_fakes import DNS
        service = DomainService(self.store, DNS(), self.clock)
        self.domain = service.add_admin("read.example.test", "acct-a")
        self.store.set_state("domain-services:" + self.domain.id, {"links": [
            {"plugin_id": "domain-watcher", "resource_type": "domain",
             "resource_id": "res-a", "state": "active"},
            {"plugin_id": "maily", "resource_type": "maily.domain",
             "resource_id": "res-m", "state": "active"}]})
        self.reader = DomainOwnershipReadFacade(self.store)

    def tearDown(self): self.tmp.cleanup()

    def test_facade_scopes_client_and_plugin_and_admin(self):
        a = HostAuthorizedDomainContext("acct-a", "domain-watcher", "client", True, True, True)
        b = HostAuthorizedDomainContext("acct-b", "domain-watcher", "client", True, True, True)
        self.assertEqual(len(self.reader.list_domains(a)), 1)
        self.assertEqual(self.reader.list_domains(b), ())
        self.assertEqual(self.reader.list_domains(HostAuthorizedDomainContext(
            "acct-a", "maily", "client", True, True, True))[0]["services"][0]["plugin_id"], "maily")
        admin = HostAuthorizedDomainContext(None, "domain-watcher", "superadmin", True, True, True)
        self.assertEqual(len(self.reader.list_domains(admin)), 1)

    def test_facade_fails_closed_without_host_authorization(self):
        ctx = HostAuthorizedDomainContext("acct-a", "domain-watcher", "client", False, True, True)
        with self.assertRaises(DomainOwnershipReadError): self.reader.list_domains(ctx)


if __name__ == "__main__": unittest.main()
