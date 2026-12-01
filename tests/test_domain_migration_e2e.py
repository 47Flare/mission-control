"""Synthetic Core + Domainer importer integration (no DEV or real data)."""
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest

from core.contracts import (AuthorizationDecision, ClientContext, Identity)
from core.domain_migration import DomainOwnershipMigrationService
from core.domain_ownership import DomainOwnershipDirectory, DomainOwnershipStore
from core.plugin_registry import manifest_from_mapping
from core.resource_registry import SQLiteResourceRegistry
from domain_watcher.domain_importer import DomainImportManager
from domain_watcher.domain_migration import build_local_plugin_snapshot
from domain_watcher.domain_migration_adapter import AtlasDomainMigrationAdapter
from domain_watcher.domain_ownership_reader import DomainOwnershipReadFacade
from domain_watcher.sqlite_store import SQLiteDomainWatcherStore
from domain_watcher.writer_gate import DomainOwnershipWriteGate


NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


class _AdminIdentity:
    def current_identity(self):
        return Identity("synthetic-admin", None, "superadmin")


class _Authorization:
    def authorize(self, _request):
        return AuthorizationDecision(True, "allowed")


class _Audit:
    def emit(self, *_args, **_kwargs):
        return None


class _Clock:
    def now(self):
        return NOW


class _RegistryIdentity:
    account_id = "synthetic-a"

    def current_identity(self):
        return Identity("synthetic-provider", self.account_id, "client")


class _Run:
    def __init__(self, root):
        self.root = root
        self.registry_path = root / "registry.sqlite3"
        self.core = DomainOwnershipStore(root / "core-domains.sqlite3",
            account_is_active=lambda account: account in {"synthetic-a", "synthetic-b"},
            clock=lambda: NOW)
        self.core.initialize_schema()
        self.services = {("synthetic-a", "service-a"): True,
                         ("synthetic-b", "service-b"): True}
        self.registry = SQLiteResourceRegistry(self.registry_path,
            service_is_active=lambda account, service, plugin:
                plugin == "domain-watcher" and self.services.get((account, service), False),
            services_for_account=lambda _account: (),
            core_servers_for_account=lambda _account: ())
        self.registry.initialize_schema()
        self.registry.synchronize_lifecycle({"domain-watcher": True})
        manifest = manifest_from_mapping({
            "name": "domain-watcher", "version": "0.2.7",
            "entrypoint": "domain_watcher:create_plugin", "api_min": "1.1.0",
            "api_max": "1.1.0", "permissions": ["domain-watcher:view"],
            "services": ["domain-watcher.domains"],
            "resource_registry": {"version": 1, "types": [{"id": "domain",
                "version": "1.0.0", "metadata": {"fqdn": "string"}}], "relations": []}})
        self.registry_identity = _RegistryIdentity()
        self.registry_view = self.registry.for_plugin("domain-watcher", manifest,
            readable_types=("domain",), readable_relations=(),
            identity=self.registry_identity,
            client_context=lambda: ClientContext(self.registry_identity.account_id,
                self.registry_identity.account_id),
            authorization=_Authorization(),
            active_plugin=lambda plugin: plugin in {"core", "domain-watcher"})
        for account, service, name in (
                ("synthetic-a", "service-a", "alpha.example.test"),
                ("synthetic-b", "service-b", "beta.example.test")):
            self.registry_identity.account_id = account
            resource = self.registry_view.register(account, service, "domain", name,
                {"fqdn": name})
            owned = self.core.associate_admin(account, name, "synthetic-admin",
                "synthetic migration fixture", confirmed=True)
            self.core.link_service_resource(domain_id=owned["id"], account_id=account,
                actor_id="synthetic-admin", plugin_id="domain-watcher", service_id=service,
                resource_id=resource.id, resource_type="domain")

        self.plugin_store = SQLiteDomainWatcherStore(root / "domainer.sqlite3")
        self.clock = _Clock()
        self.writer = DomainOwnershipWriteGate(self.plugin_store, self.clock)
        self.importer = DomainImportManager(self.plugin_store, self.clock)
        self._active_plugin = True
        self.service = DomainOwnershipMigrationService(self.core,
            registry_path=self.registry_path, identity=_AdminIdentity(),
            authorization=_Authorization(),
            plugin_is_active=lambda plugin: plugin == "domain-watcher" and self._active_plugin,
            service_is_active=lambda account, service, plugin:
                plugin == "domain-watcher" and self.services.get((account, service), False),
            plugin_host_hook=self._plugin_hook, audit=_Audit())
        self.port = self.service.for_plugin("domain-watcher")
        self.adapter = AtlasDomainMigrationAdapter(self.port, clock=self.clock)

    def _plugin_hook(self, plugin_id, hook, *args):
        if plugin_id != "domain-watcher" or not self._active_plugin:
            raise RuntimeError("inactive plugin")
        if hook == "migration_import_plan":
            return self.importer.migration_import_plan(*args)
        if hook == "migration_import_state":
            return self.importer.import_state(*args)
        if hook == "verify_import":
            return self.importer.verify_import(*args)
        if hook == "migration_writer_state":
            return self.writer.status()
        raise RuntimeError("unapproved hook")

    def prepare_import(self):
        operation_id = self.service.freeze_core_writer(reason="synthetic migration operation")["operation_id"]
        self.writer.freeze_local(operation_id)
        self.writer.acknowledge_freeze(self.adapter, operation_id)
        snapshot_manifest = self.service.create_snapshot(operation_id=operation_id,
            reason="synthetic complete snapshot")
        snapshot = self.adapter.load_snapshot(snapshot_id=snapshot_manifest["snapshot_id"],
            operation_id=operation_id)
        local = build_local_plugin_snapshot(self.plugin_store, self.plugin_store,
            operation_id=operation_id)
        proposal = self.importer.propose(snapshot, local)
        self.service.approve_import_plan(operation_id=operation_id,
            snapshot_id=proposal.snapshot_id, plan_digest=proposal.plan_digest)
        self.importer.approve(proposal.plan_digest, operation_id=operation_id,
            actor_id="synthetic-admin")
        self.port.assert_import_plan_approved(operation_id=operation_id,
            snapshot_id=proposal.snapshot_id, plan_digest=proposal.plan_digest)
        self.importer.import_approved(proposal.plan_digest, operation_id=operation_id)
        self.service.verify_import(operation_id=operation_id,
            snapshot_id=proposal.snapshot_id, plan_digest=proposal.plan_digest)
        return operation_id, proposal


class DomainMigrationEndToEndTests(unittest.TestCase):
    def test_crosswalk_change_invalidates_an_approved_plan(self):
        with tempfile.TemporaryDirectory() as temp:
            run = _Run(Path(temp))
            operation_id, proposal = run.prepare_import()
            # A newly staged mapping changes the decision set after this plan
            # was approved and verified. Core must invalidate the old evidence.
            core_rows = run.service.read_snapshot_page(
                snapshot_id=proposal.snapshot_id, section="core_domains", limit=10)["rows"]
            resource_rows = run.service.read_snapshot_page(
                snapshot_id=proposal.snapshot_id, section="registry_resources", limit=10)["rows"]
            source = next(row for row in core_rows if row["account_id"] == "synthetic-a")
            target = next(row for row in resource_rows
                if row["account_id"] == "synthetic-a" and row["resource_type"] == "domain")
            staged = run.service.stage_crosswalk(snapshot_id=proposal.snapshot_id, proposals=[{
                "source_domain_id": source["id"], "plugin_domain_id": target["external_ref"],
                "account_id": "synthetic-a", "domain": "alpha.example.test",
                "resource_id": target["id"]}])
            self.assertEqual(staged[0]["state"], "pending_review")
            with self.assertRaisesRegex(Exception, "domain_migration_plan_crosswalk_stale"):
                run.port.assert_import_plan_approved(operation_id=operation_id,
                    snapshot_id=proposal.snapshot_id, plan_digest=proposal.plan_digest)

    def test_import_verification_cutover_reads_and_single_writer_activation(self):
        with tempfile.TemporaryDirectory() as temp:
            run = _Run(Path(temp))
            operation_id, proposal = run.prepare_import()
            self.assertEqual(proposal.manual_review_count, 0)
            self.assertEqual(run.core.migration_control()["plugin_import_verified"], 1)

            with self.assertRaisesRegex(Exception, "domain_migration_import_rollback_required"):
                run.writer.unfreeze(run.adapter, operation_id,
                    confirmation="UNFREEZE_DOMAIN_WRITER")
            run.service.retire_legacy_reads(operation_id=operation_id,
                snapshot_id=proposal.snapshot_id,
                confirmation="RETIRE_CORE_DOMAIN_SOURCE")
            run.writer.unfreeze(run.adapter, operation_id,
                confirmation="UNFREEZE_DOMAIN_WRITER")
            state = run.core.migration_control()
            self.assertTrue(state["legacy_read_retired"])
            self.assertTrue(state["domainer_writer_active"])
            self.assertEqual(run.writer.status()["state"], "unfrozen")
            with self.assertRaisesRegex(Exception, "domain_migration_cutover_requires_recovery"):
                run.service.unfreeze_core_writer(operation_id=operation_id,
                    reason="unsafe dual writer attempt")
            with self.assertRaisesRegex(Exception, "legacy_domain_source_retired"):
                run.core.list_for_account("synthetic-a")

            current_identity = {"identity": Identity("client-a", "synthetic-a", "client")}
            account_a = ClientContext("synthetic-a", "synthetic-a")
            class IdentityService:
                def current_identity(self):
                    return current_identity["identity"]
            directory = DomainOwnershipDirectory(run.core,
                identity=IdentityService(), authorization=_Authorization(),
                client_context=lambda: ClientContext(
                    current_identity["identity"].account_id,
                    current_identity["identity"].account_id),
                account_context_resolver=lambda account: {
                    "synthetic-a": account_a,
                    "synthetic-b": ClientContext("synthetic-b", "synthetic-b")
                }.get(account),
                service_id_resolver=lambda account, _key, _plugin:
                    {"synthetic-a": "service-a", "synthetic-b": "service-b"}.get(account),
                service_is_active=lambda account, service, plugin:
                    plugin == "domain-watcher" and run.services.get((account, service), False),
                plugin_is_active=lambda plugin: plugin == "domain-watcher",
                ownership_source_resolver=lambda _plugin: DomainOwnershipReadFacade(run.plugin_store),
                audit=_Audit())
            view = directory.for_plugin("domain-watcher")
            self.assertEqual([row["domain"] for row in view.list_domains(context=account_a)],
                ["alpha.example.test"])
            with self.assertRaisesRegex(Exception, "account_context_invalid"):
                view.list_domains(context=ClientContext("synthetic-b", "synthetic-b"))
            current_identity["identity"] = Identity("client-b", "synthetic-b", "client")
            account_b = ClientContext("synthetic-b", "synthetic-b")
            self.assertEqual([row["domain"] for row in view.list_domains(context=account_b)],
                ["beta.example.test"])

    def test_verified_import_can_be_rolled_back_before_cutover_then_unfrozen(self):
        with tempfile.TemporaryDirectory() as temp:
            run = _Run(Path(temp))
            operation_id, proposal = run.prepare_import()
            run.importer.rollback_import(proposal.plan_digest, operation_id=operation_id)
            run.port.record_import_rollback(operation_id=operation_id,
                snapshot_id=proposal.snapshot_id, plan_digest=proposal.plan_digest)
            self.assertEqual(run.core.migration_control()["plugin_import_verified"], 0)
            self.assertEqual(run.plugin_store.list_domains(), ())
            run.writer.unfreeze(run.adapter, operation_id,
                confirmation="UNFREEZE_DOMAIN_WRITER")
            run.service.unfreeze_core_writer(operation_id=operation_id,
                reason="synthetic verified rollback")
            self.assertFalse(run.core.migration_control()["core_frozen"])
            self.assertEqual(run.core.list_for_account("synthetic-a")["total"], 1)


if __name__ == "__main__":
    unittest.main()
