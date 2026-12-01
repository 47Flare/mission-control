"""Run the installed Atlas Core candidate against the Domainer V1 normalizer."""
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

core_root = Path(os.environ["DOMAIN_MIGRATION_CORE_ROOT"]).resolve()
plugin_root = Path(os.environ["DOMAIN_WATCHER_ROOT"]).resolve()
sys.path.insert(0, str(plugin_root))
sys.path.insert(0, str(core_root))

from core.domain_migration import DomainOwnershipMigrationService
from core.domain_ownership import DomainOwnershipStore
from core.resource_registry import SQLiteResourceRegistry
from domain_watcher.domain_migration_adapter import AtlasDomainMigrationAdapter


NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
OPERATION_ID = "dmo_" + "1" * 32


class Identity:
    def current_identity(self):
        from core.contracts import Identity as CoreIdentity
        return CoreIdentity("synthetic-admin", None, "superadmin")


class Authorization:
    def authorize(self, _request):
        from core.contracts import AuthorizationDecision
        return AuthorizationDecision(True, "allowed")


class Audit:
    def emit(self, *_args, **_kwargs): return None


class Clock:
    def now(self): return NOW


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        store = DomainOwnershipStore(root / "ownership.sqlite3",
            account_is_active=lambda account: account == "synthetic-account",
            clock=lambda: NOW)
        store.initialize_schema()
        registry = SQLiteResourceRegistry(root / "registry.sqlite3",
            service_is_active=lambda *_: True, services_for_account=lambda _account: (),
            core_servers_for_account=lambda _account: ())
        registry.initialize_schema()
        registry.synchronize_lifecycle({"domain-watcher": True})
        store.associate_admin("synthetic-account", "compat.example.test", "operator",
            "synthetic fixture", confirmed=True)
        service = DomainOwnershipMigrationService(store,
            registry_path=root / "registry.sqlite3", identity=Identity(),
            authorization=Authorization(), plugin_is_active=lambda _plugin: True,
            service_is_active=lambda *_: True, audit=Audit())
        frozen = service.freeze_core_writer(reason="synthetic compatibility test")
        operation_id = frozen["operation_id"]
        assert operation_id.startswith("dmo_")
        port = service.for_plugin("domain-watcher")
        port.report_writer_state(operation_id=operation_id, state="frozen")
        snapshot_manifest = service.create_snapshot(operation_id=operation_id,
            reason="synthetic compatibility test")
        adapter = AtlasDomainMigrationAdapter(port, clock=Clock(), page_size=1)
        snapshot = adapter.load_snapshot(snapshot_id=snapshot_manifest["snapshot_id"],
                                         operation_id=operation_id)
        assert snapshot.core.snapshot_ref == snapshot_manifest["snapshot_id"]
        assert snapshot.core.operation_id == operation_id
        assert snapshot.core.records[0].domain == "compat.example.test"
        assert snapshot.sections["core_ownership_events"]
        assert snapshot.core.event_watermark == snapshot_manifest["event_watermark"]
        assert snapshot.core.registry_audit_watermark == snapshot_manifest[
            "registry_audit_watermark"]
        print("Atlas Core candidate snapshot validated by Domainer V1 adapter")


if __name__ == "__main__":
    main()
