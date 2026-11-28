"""Synthetic Atlas v1 capabilities for isolated Maily lifecycle tests."""
from contextlib import contextmanager
import sqlite3
from types import SimpleNamespace

from core.contracts import ClientContext


class MemoryPluginStorage:
    def __init__(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None,
                                  check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")

    def migrate(self, migrations):
        current = self.db.execute("PRAGMA user_version").fetchone()[0]
        self.db.execute("BEGIN EXCLUSIVE")
        try:
            for version in range(current + 1, max(migrations, default=0) + 1):
                migrations[version](self.db)
                self.db.execute(f"PRAGMA user_version={version}")
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return max(migrations, default=0)

    @contextmanager
    def transaction(self, mode="IMMEDIATE"):
        self.db.execute(f"BEGIN {mode}")
        try:
            yield self.db
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise


class StorageProvider:
    def __init__(self):
        self.storage = MemoryPluginStorage()

    def for_plugin(self, _plugin_id):
        return self.storage


class AccountDirectoryProvider:
    def for_plugin(self, _plugin_id, _permissions=()):
        return SimpleNamespace(list_active=lambda: ())


class EntitlementsProvider:
    def for_plugin(self, _plugin_id, _permissions=()):
        return SimpleNamespace(limits_for_service=lambda *_args, **_kwargs: {
            "mailboxes": {"value": 10, "unit": "count"},
            "storage": {"value": 20 * 1024**3, "unit": "bytes"},
        })


class CustomerStoragePort:
    def record(self, **_values):
        return {"status": "recorded"}


class ResourceView:
    def own_services(self, *, permission=None, context=None):
        return ()

    def resolve_service_id(self, *_args, **_kwargs):
        return None

    def register(self, *_args, **_kwargs):
        return SimpleNamespace(id="synthetic-resource")

    def discover(self, *_args, **_kwargs):
        return ()


class ResourceRegistryProvider:
    def synchronize_lifecycle(self, _catalog_states):
        return None

    def for_plugin(self, *_args, **_kwargs):
        return ResourceView()


def plugin_ports():
    return {
        "core.plugin_storage": StorageProvider(),
        "core.account_context": lambda account_id: ClientContext(
            account_id, account_id, False),
        "core.account_directory": AccountDirectoryProvider(),
        "core.service_entitlements": EntitlementsProvider(),
        "core.customer_storage": CustomerStoragePort(),
    }
