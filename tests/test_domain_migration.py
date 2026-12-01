from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest
from flask import Flask
import sqlite3
from contextlib import closing

from core.contracts import AuthorizationDecision, Identity, ClientContext
from core.domain_migration import DomainOwnershipMigrationService
from core.domain_ownership import DomainOwnershipError, DomainOwnershipStore
from core.plugin_registry import manifest_from_mapping
from core.resource_registry import SQLiteResourceRegistry
from core.domain_migration_routes import register_domain_migration_routes


class _Identity:
    def current_identity(self):
        return Identity("synthetic-admin", None, "superadmin")


class _Authorization:
    def authorize(self, _request):
        return AuthorizationDecision(True, "allowed")


class _Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, fields))


class _CSRF:
    def validate_current_request(self):
        return True


class _RouteManager:
    class Services:
        identity = _Identity()
        authorization = _Authorization()

    services = Services()


class _RegistryIdentity:
    account = "synthetic-a"

    def current_identity(self):
        return Identity("synthetic-provider", self.account, "client")


class _RegistryAuthorization:
    def authorize(self, _request):
        return AuthorizationDecision(True, "allowed")


class DomainMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.store_path = root / "domain-ownership.sqlite3"
        self.registry_path = root / "resource-registry.sqlite3"
        self.store = DomainOwnershipStore(self.store_path,
            account_is_active=lambda account: account in {"synthetic-a", "synthetic-b"},
            clock=lambda: self.now)
        self.now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        self.store.initialize_schema()
        self.active_services = {("synthetic-a", "svc-domain-a"): True,
                                ("synthetic-b", "svc-domain-b"): True}
        self.registry = SQLiteResourceRegistry(self.registry_path,
            service_is_active=lambda account, service, plugin:
                plugin == "domain-watcher" and self.active_services.get((account, service), False),
            services_for_account=lambda _account: (),
            core_servers_for_account=lambda _account: ())
        self.registry.initialize_schema()
        self.registry.synchronize_lifecycle({"domain-watcher": True})
        self.domain_manifest = manifest_from_mapping({
            "name": "domain-watcher", "version": "0.2.6",
            "entrypoint": "domain_watcher:create_plugin", "api_min": "1.1.0",
            "api_max": "1.1.0", "permissions": ["domain-watcher:view"],
            "services": ["domain-watcher.domains"],
            "resource_registry": {"version": 1, "types": [{"id": "domain",
                "version": "1.0.0", "metadata": {"fqdn": "string"}}], "relations": []}})
        self.registry_identity = _RegistryIdentity()
        self.registry_view = self.registry.for_plugin("domain-watcher", self.domain_manifest,
            readable_types=("domain",), readable_relations=(),
            identity=self.registry_identity,
            client_context=lambda: ClientContext(self.registry_identity.account,
                                                  self.registry_identity.account),
            authorization=_RegistryAuthorization(),
            active_plugin=lambda name: name in {"core", "domain-watcher"})
        self.audit = _Audit()
        self.service = DomainOwnershipMigrationService(self.store,
            registry_path=self.registry_path, identity=_Identity(),
            authorization=_Authorization(), plugin_is_active=lambda plugin: plugin == "domain-watcher",
            service_is_active=lambda *_: True,
            resource_is_active=lambda **values: self.registry.is_active_resource(
                **values, active_plugin=lambda plugin: plugin == "domain-watcher"),
            audit=self.audit)

    def tearDown(self):
        self.temp.cleanup()

    def test_freeze_is_durable_blocks_all_core_writes_but_preserves_reads(self):
        self.store.associate_admin("synthetic-a", "a.example.test", "operator-a",
                                   "synthetic setup reason", confirmed=True)
        frozen = self.service.freeze_core_writer(reason="synthetic migration freeze")
        operation_id = frozen["operation_id"]
        with self.assertRaisesRegex(DomainOwnershipError, "domain_ownership_frozen"):
            self.store.associate_admin("synthetic-b", "b.example.test", "operator-a",
                                       "synthetic write attempt", confirmed=True)
        reopened = DomainOwnershipStore(self.store_path,
            account_is_active=lambda account: account in {"synthetic-a", "synthetic-b"})
        self.assertTrue(reopened.migration_control()["core_frozen"])
        self.assertEqual(self.store.list_for_account("synthetic-a")["total"], 1)
        reopened.report_plugin_writer_state(operation_id=operation_id,
            actor_id="host-plugin:domain-watcher", state="frozen")
        snapshot = self.service.create_snapshot(operation_id=operation_id,
            reason="synthetic snapshot reason")
        page = self.service.read_snapshot_page(snapshot_id=snapshot["snapshot_id"],
            section="core_domains")
        item = page["rows"][0]
        self.assertEqual(item["canonical_domain"], "a.example.test")
        self.assertNotEqual(item["associated_by"], "operator-a")
        self.assertEqual(snapshot["sections"]["core_domains"]["count"], 1)
        self.assertTrue(self.audit.events)
        with self.assertRaisesRegex(DomainOwnershipError, "domain_migration_plugin_still_frozen"):
            self.service.unfreeze_core_writer(operation_id=operation_id,
                reason="synthetic rollback reason")
        reopened.report_plugin_writer_state(operation_id=operation_id,
            actor_id="host-plugin:domain-watcher", state="unfrozen")
        self.service.unfreeze_core_writer(operation_id=operation_id,
            reason="synthetic rollback reason")
        self.assertFalse(self.store.migration_control()["core_frozen"])

    def test_snapshot_requires_both_writers_frozen_and_is_paginated(self):
        frozen = self.service.freeze_core_writer(reason="synthetic migration freeze")
        operation_id = frozen["operation_id"]
        with self.assertRaisesRegex(DomainOwnershipError, "domain_migration_writers_not_frozen"):
            self.service.create_snapshot(operation_id=operation_id,
                reason="synthetic snapshot reason")
        port = self.service.for_plugin("domain-watcher")
        port.report_writer_state(operation_id=operation_id, state="frozen")
        snapshot = self.service.create_snapshot(operation_id=operation_id,
            reason="synthetic snapshot reason")
        self.assertEqual(snapshot["schema_version"], 1)
        self.assertTrue(snapshot["complete"])
        self.assertEqual(len(snapshot["sha256"]), 64)
        manifest = self.service.snapshot_manifest(snapshot["snapshot_id"])
        self.assertEqual(manifest["sha256"], snapshot["sha256"])
        self.assertEqual(self.service.read_snapshot_page(snapshot_id=snapshot["snapshot_id"],
            section="registry_resources")["rows"], ())
        port.report_writer_state(operation_id=operation_id, state="unfrozen")
        self.service.unfreeze_core_writer(operation_id=operation_id,
            reason="synthetic rollback reason")

    def test_port_is_only_bound_to_domain_watcher_and_audit_is_required(self):
        with self.assertRaisesRegex(ValueError, "domain_migration_plugin_not_approved"):
            self.service.for_plugin("maily")
        no_audit = DomainOwnershipMigrationService(self.store,
            registry_path=self.registry_path, identity=_Identity(),
            authorization=_Authorization(), plugin_is_active=lambda _plugin: True,
            service_is_active=lambda *_: True, audit=None)
        with self.assertRaisesRegex(DomainOwnershipError, "domain_migration_audit_unavailable"):
            no_audit.status()

    def test_crosswalk_stages_only_exact_active_same_account_registry_resources(self):
        self.registry_identity.account = "synthetic-a"
        a = self.registry_view.register("synthetic-a", "svc-domain-a", "domain",
            "a-domain", {"fqdn": "a.example.test"})
        self.registry_identity.account = "synthetic-b"
        b = self.registry_view.register("synthetic-b", "svc-domain-b", "domain",
            "b-domain", {"fqdn": "b.example.test"})
        core_a = self.store.associate_admin("synthetic-a", "a.example.test", "operator-a",
            "synthetic setup reason", confirmed=True)
        core_b = self.store.associate_admin("synthetic-b", "b.example.test", "operator-a",
            "synthetic setup reason", confirmed=True)
        frozen = self.service.freeze_core_writer(reason="synthetic migration freeze")
        operation_id = frozen["operation_id"]
        port = self.service.for_plugin("domain-watcher")
        port.report_writer_state(operation_id=operation_id, state="frozen")
        snapshot = self.service.create_snapshot(operation_id=operation_id,
            reason="synthetic snapshot reason")
        proposals = [
            {"source_domain_id": core_a["id"], "plugin_domain_id": "a-domain",
             "account_id": "synthetic-a", "domain": "a.example.test", "resource_id": a.id},
            {"source_domain_id": core_b["id"], "plugin_domain_id": "b-domain",
             "account_id": "synthetic-b", "domain": "b.example.test", "resource_id": a.id},
            {"source_domain_id": core_b["id"], "plugin_domain_id": "b-domain-other",
             "account_id": "synthetic-b", "domain": "b.example.test", "resource_id": b.id},
        ]
        first = self.service.stage_crosswalk(snapshot_id=snapshot["snapshot_id"], proposals=proposals)
        first_revision = port.crosswalk_resolutions(snapshot_id=snapshot["snapshot_id"])["revision"]
        self.assertEqual([item["state"] for item in first],
                         ["pending_review", "rejected", "rejected"])
        again = self.service.stage_crosswalk(snapshot_id=snapshot["snapshot_id"], proposals=[proposals[0]])
        self.assertEqual(first[0]["proposal_id"], again[0]["proposal_id"])
        self.assertEqual(first[0]["reason_code"], "candidate_validated")
        self.assertEqual(first[1]["reason_code"], "registry_resource_mismatch")
        self.assertEqual(first[2]["reason_code"], "registry_resource_mismatch")
        self.assertEqual(port.crosswalk_resolutions(
            snapshot_id=snapshot["snapshot_id"])["revision"], first_revision)
        port.report_writer_state(operation_id=operation_id, state="unfrozen")
        self.service.unfreeze_core_writer(operation_id=operation_id,
            reason="synthetic rollback reason")

    def test_crosswalk_resolution_is_live_same_account_append_only_and_audited(self):
        self.registry_identity.account = "synthetic-a"
        resource = self.registry_view.register("synthetic-a", "svc-domain-a", "domain",
            "resolve-domain", {"fqdn": "a.example.test"})
        core_domain = self.store.associate_admin("synthetic-a", "a.example.test", "operator-a",
            "synthetic setup reason", confirmed=True)
        frozen = self.service.freeze_core_writer(reason="synthetic migration freeze")
        operation_id = frozen["operation_id"]
        port = self.service.for_plugin("domain-watcher")
        port.report_writer_state(operation_id=operation_id, state="frozen")
        snapshot = self.service.create_snapshot(operation_id=operation_id,
            reason="synthetic snapshot reason")
        proposal = self.service.stage_crosswalk(snapshot_id=snapshot["snapshot_id"], proposals=[{
            "source_domain_id": core_domain["id"], "plugin_domain_id": "resolve-domain",
            "account_id": "synthetic-a", "domain": "a.example.test",
            "resource_id": resource.id}])[0]
        initial = port.crosswalk_resolutions(snapshot_id=snapshot["snapshot_id"])
        self.assertGreater(initial["revision"], 0)
        self.assertEqual(initial["resolutions"], ())
        with self.assertRaisesRegex(DomainOwnershipError, "domain_migration_registry_mismatch"):
            self.service.resolve_crosswalk(snapshot_id=snapshot["snapshot_id"],
                proposal_id=proposal["proposal_id"], source_domain_id=core_domain["id"],
                account_id="synthetic-b", resource_id=resource.id,
                reason="synthetic cross-account rejection")
        linked = self.service.resolve_crosswalk(snapshot_id=snapshot["snapshot_id"],
            proposal_id=proposal["proposal_id"], source_domain_id=core_domain["id"],
            account_id="synthetic-a", resource_id=resource.id,
            reason="synthetic explicit same-account mapping")
        self.assertEqual(linked["state"], "linked")
        updated = port.crosswalk_resolutions(snapshot_id=snapshot["snapshot_id"])
        self.assertEqual(updated["revision"], initial["revision"] + 1)
        self.assertEqual(updated["resolutions"][0]["resolution_id"], linked["resolution_id"])
        self.assertNotIn("reason", updated["resolutions"][0])
        with closing(sqlite3.connect(self.store_path)) as db:
            with self.assertRaisesRegex(sqlite3.IntegrityError, "append_only"):
                db.execute("UPDATE core_domain_migration_crosswalk_resolutions "
                    "SET state='linked' WHERE resolution_id=?", (linked["resolution_id"],))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "append_only"):
                db.execute("DELETE FROM core_domain_migration_crosswalk_resolutions "
                    "WHERE resolution_id=?", (linked["resolution_id"],))
        audit = [fields for event, fields in self.audit.events
            if event == "domain_ownership.migration_crosswalk_resolved"]
        self.assertTrue(audit)
        self.assertEqual(audit[-1]["result"], "accepted")
        self.registry.synchronize_lifecycle({"domain-watcher": False})
        with self.assertRaisesRegex(DomainOwnershipError, "domain_migration_registry_mismatch"):
            self.service.resolve_crosswalk(snapshot_id=snapshot["snapshot_id"],
                proposal_id=proposal["proposal_id"], source_domain_id=core_domain["id"],
                account_id="synthetic-a", resource_id=resource.id,
                reason="synthetic inactive provider rejection")
        port.report_writer_state(operation_id=operation_id, state="unfrozen")
        self.service.unfreeze_core_writer(operation_id=operation_id,
            reason="synthetic rollback reason")

    def test_admin_routes_require_superadmin_csrf_and_use_service_contract(self):
        app = Flask(__name__)
        app.extensions["47flare.plugin_manager"] = _RouteManager()
        app.extensions["47flare.csrf"] = _CSRF()
        register_domain_migration_routes(app, self.service)
        client = app.test_client()
        response = client.get("/dashboard/admin/core/domain-migration/status")
        self.assertEqual(response.status_code, 200)
        response = client.post("/dashboard/admin/core/domain-migration/freeze",
            json={"reason": "synthetic route test"})
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["core_frozen"])
        response = client.post(
            "/dashboard/admin/core/domain-migration/snapshots/"
            "dms_00000000000000000000000000000000/crosswalk/"
            "dwp_00000000000000000000000000000000/resolve", json={})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "request_invalid")

        class InvalidCSRF:
            def validate_current_request(self):
                return False
        app.extensions["47flare.csrf"] = InvalidCSRF()
        response = client.post(
            "/dashboard/admin/core/domain-migration/snapshots/"
            "dms_00000000000000000000000000000000/crosswalk/"
            "dwp_00000000000000000000000000000000/resolve",
            json={"source_domain_id": "dom_00000000000000000000000000000000",
                  "account_id": "synthetic-a",
                  "resource_id": "res_00000000000000000000000000000000",
                  "reason": "synthetic route check"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "csrf_invalid")

    def test_dry_run_checksum_cannot_attest_import_or_retire_legacy_source(self):
        resource = self.registry_view.register("synthetic-a", "svc-domain-a", "domain",
            "retire-domain", {"fqdn": "a.example.test"})
        frozen = self.service.freeze_core_writer(reason="synthetic migration freeze")
        operation_id = frozen["operation_id"]
        port = self.service.for_plugin("domain-watcher")
        port.report_writer_state(operation_id=operation_id, state="frozen")
        snapshot = self.service.create_snapshot(operation_id=operation_id,
            reason="synthetic snapshot reason")
        with self.assertRaisesRegex(DomainOwnershipError,
                                    "domain_migration_import_evidence_required"):
            self.service.retire_legacy_reads(operation_id=operation_id,
                snapshot_id=snapshot["snapshot_id"],
                confirmation="RETIRE_CORE_DOMAIN_SOURCE")
        with self.assertRaisesRegex(DomainOwnershipError,
                                    "domain_migration_import_evidence_required"):
            port.report_parity(operation_id=operation_id,
                snapshot_id=snapshot["snapshot_id"], checksum="a" * 64)
        parity_audit = [fields for event, fields in self.audit.events
                        if event == "domain_ownership.migration_parity_rejected"]
        self.assertTrue(parity_audit)
        self.assertEqual(parity_audit[-1]["result"], "rejected")
        self.assertEqual(parity_audit[-1]["metadata"]["reason_code"],
                         "domain_migration_import_evidence_required")
        self.service.stage_crosswalk(snapshot_id=snapshot["snapshot_id"], proposals=[{
            "source_domain_id": None, "plugin_domain_id": "retire-domain",
            "account_id": "synthetic-a", "domain": "a.example.test",
            "resource_id": resource.id}])
        with self.assertRaisesRegex(DomainOwnershipError,
                                    "domain_migration_import_evidence_required"):
            self.service.retire_legacy_reads(operation_id=operation_id,
                snapshot_id=snapshot["snapshot_id"],
                confirmation="RETIRE_CORE_DOMAIN_SOURCE")
        self.assertFalse(self.store.migration_control()["legacy_read_retired"])
        self.store.assert_legacy_read_source_available()
        port.report_writer_state(operation_id=operation_id, state="unfrozen")
        self.service.unfreeze_core_writer(operation_id=operation_id,
            reason="synthetic safe rollback before import")

    def test_existing_core_control_schema_is_upgraded_additively(self):
        legacy_path = Path(self.temp.name) / "legacy-domain-ownership.sqlite3"
        with closing(sqlite3.connect(legacy_path)) as db:
            db.execute("BEGIN")
            db.execute("""CREATE TABLE core_domain_migration_control (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                core_frozen INTEGER NOT NULL CHECK(core_frozen IN (0,1)),
                operation_id TEXT, actor_hash TEXT, reason TEXT NOT NULL DEFAULT '',
                frozen_at TEXT, plugin_writer_state TEXT NOT NULL DEFAULT 'unfrozen',
                plugin_ack_at TEXT, plugin_parity_snapshot_id TEXT,
                plugin_parity_checksum TEXT, plugin_parity_at TEXT,
                legacy_read_retired INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL)""")
            db.execute("""INSERT INTO core_domain_migration_control VALUES(
                1,1,'dmo_11111111111111111111111111111111',NULL,'',NULL,'frozen',
                '2026-01-01','dms_22222222222222222222222222222222',?,
                '2026-01-01',0,'2026-01-01')""", ("a" * 64,))
            db.commit()
        store = DomainOwnershipStore(legacy_path, account_is_active=lambda _account: True)
        store.initialize_schema()
        state = store.migration_control()
        self.assertIn("legacy_read_retired", state)
        self.assertFalse(state["legacy_read_retired"])
        self.assertIn("plugin_parity_checksum", state)
        self.assertIsNone(state["plugin_parity_checksum"])
        self.assertFalse(state["plugin_import_verified"])

    def test_retirement_refuses_registry_changes_and_missing_import_proof(self):
        self.registry_identity.account = "synthetic-a"
        self.registry_view.register("synthetic-a", "svc-domain-a", "domain",
            "snapshot-domain", {"fqdn": "a.example.test"})
        frozen = self.service.freeze_core_writer(reason="synthetic migration freeze")
        operation_id = frozen["operation_id"]
        port = self.service.for_plugin("domain-watcher")
        port.report_writer_state(operation_id=operation_id, state="frozen")
        snapshot = self.service.create_snapshot(operation_id=operation_id,
            reason="synthetic snapshot reason")
        with self.assertRaisesRegex(DomainOwnershipError,
                                    "domain_migration_import_evidence_required"):
            port.report_parity(operation_id=operation_id,
                snapshot_id=snapshot["snapshot_id"], checksum="c" * 64)
        self.registry_identity.account = "synthetic-b"
        self.registry_view.register("synthetic-b", "svc-domain-b", "domain",
            "post-snapshot-domain", {"fqdn": "b.example.test"})
        with self.assertRaisesRegex(DomainOwnershipError,
                                    "domain_migration_import_evidence_required"):
            self.service.retire_legacy_reads(operation_id=operation_id,
                snapshot_id=snapshot["snapshot_id"],
                confirmation="RETIRE_CORE_DOMAIN_SOURCE")
        port.report_writer_state(operation_id=operation_id, state="unfrozen")
        self.service.unfreeze_core_writer(operation_id=operation_id,
            reason="synthetic rollback reason")


if __name__ == "__main__":
    unittest.main()
