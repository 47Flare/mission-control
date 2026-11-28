from datetime import datetime, timezone
import json
import shutil
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from core.hosting_storage import (HostingStorageError,
                                  HostingStorageMeasurementResolver,
                                  load_hosting_storage_configuration)
from core.resource_registry import SQLiteResourceRegistry


ACCOUNT_A = "a" * 32
ACCOUNT_B = "b" * 32
AGENT_HOSTING = "c" * 32


class HostingStorageConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hosting-storage-")
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def write_config(self, *, endpoint="https://10.50.0.20:9443/v1/files",
                     host_ids=None, bindings=None):
        ca = self.root / "agent-ca.pem"
        ca.write_text("synthetic CA reference", encoding="ascii")
        key = self.root / "agent.key"
        key.write_bytes(b"a" * 32)
        value = {
            "format": 1,
            "agents": {"synthetic-agent": {
                "endpoint": endpoint, "ca_bundle": str(ca),
                "key_file": str(key), "hosting_ids": host_ids or [AGENT_HOSTING]}},
            "bindings": bindings or [{
                "account_id": ACCOUNT_A, "resource_id": "hosting-a",
                "server_resource_id": "server-a", "agent_id": "synthetic-agent",
                "agent_hosting_id": AGENT_HOSTING, "status": "active"}],
        }
        (self.root / "hosting-storage-agents.json").write_text(
            json.dumps(value), encoding="utf-8")

    def test_absent_configuration_disables_measurement(self):
        self.assertIsNone(load_hosting_storage_configuration(self.root))

    def test_private_binding_accepts_only_pinned_private_agent_and_root_ids(self):
        self.write_config()
        result = load_hosting_storage_configuration(self.root)
        self.assertEqual(set(result["agents"]), {"synthetic-agent"})
        self.assertEqual(result["bindings"][(ACCOUNT_A, "hosting-a", "server-a")]["agent_hosting_id"],
                         AGENT_HOSTING)

    def test_public_or_non_https_endpoint_is_rejected(self):
        for endpoint in ("http://10.50.0.20:9443/v1/files",
                         "https://example.com/v1/files",
                         "https://10.50.0.20:9443/v1/files?path=/etc"):
            with self.subTest(endpoint=endpoint):
                self.write_config(endpoint=endpoint)
                with self.assertRaises(HostingStorageError):
                    load_hosting_storage_configuration(self.root)

    def test_binding_cannot_select_an_unconfigured_agent_hosting_root(self):
        self.write_config(host_ids=["d" * 32])
        with self.assertRaises(HostingStorageError) as error:
            load_hosting_storage_configuration(self.root)
        self.assertEqual(error.exception.code, "hosting_storage_binding_invalid")

    def test_one_filer_root_cannot_be_reused_for_multiple_registry_resources(self):
        binding = {"account_id": ACCOUNT_A, "resource_id": "hosting-a",
            "server_resource_id": "server-a", "agent_id": "synthetic-agent",
            "agent_hosting_id": AGENT_HOSTING, "status": "active"}
        second = dict(binding, resource_id="hosting-b", server_resource_id="server-b")
        self.write_config(bindings=[binding, second])
        with self.assertRaises(HostingStorageError) as error:
            load_hosting_storage_configuration(self.root)
        self.assertEqual(error.exception.code, "hosting_storage_binding_duplicate")


class HostingStorageResolverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hosting-storage-registry-")
        self.root = Path(self.temp.name)
        self.registry_path = self.root / "registry.sqlite3"
        self.registry = SQLiteResourceRegistry(
            self.registry_path,
            service_is_active=lambda account, service, provider: True,
            services_for_account=lambda account: (),
            core_servers_for_account=lambda account: ())
        self.registry.initialize_schema()
        self.registry.synchronize_lifecycle({"servers-manager": True})
        db = self.registry._connect()
        try:
            manager_epoch = db.execute(
                "SELECT epoch FROM resource_registry_providers WHERE plugin_id='servers-manager'").fetchone()[0]
            core_epoch = db.execute(
                "SELECT epoch FROM resource_registry_providers WHERE plugin_id='core'").fetchone()[0]
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            self._resource(db, "hosting-a", "hosting", ACCOUNT_A,
                           "servers-manager", "servers-manager.hosting", manager_epoch, now)
            self._resource(db, "server-a", "server", ACCOUNT_A,
                           "core", "core.server_inventory", core_epoch, now)
            self._resource(db, "hosting-b", "hosting", ACCOUNT_B,
                           "servers-manager", "servers-manager.hosting", manager_epoch, now)
            self._resource(db, "server-b", "server", ACCOUNT_B,
                           "core", "core.server_inventory", core_epoch, now)
            db.execute("""INSERT INTO core_resource_relations VALUES
                ('rel-a',?,?,?,'servers-manager.server.hosts_hosting',?,?,'active',1,?,?)""",
                       (ACCOUNT_A, "server-a", "hosting-a", "servers-manager", manager_epoch, now, now))
            db.execute("""INSERT INTO core_resource_relations VALUES
                ('rel-b',?,?,?,'servers-manager.server.hosts_hosting',?,?,'active',1,?,?)""",
                       (ACCOUNT_B, "server-b", "hosting-b", "servers-manager", manager_epoch, now, now))
        finally:
            db.close()
        self.ca = self.root / "agent-ca.pem"
        self.ca.write_text("synthetic CA", encoding="ascii")
        self.key = self.root / "agent.key"
        self.key.write_bytes(b"k" * 32)
        self.write_config()
        self.active = True
        self.resolver = HostingStorageMeasurementResolver(
            registry_path=self.registry_path, instance_root=self.root,
            plugin_is_active=lambda plugin: self.active if plugin == "servers-manager" else False,
            service_is_active=lambda account, service, provider: True,
            account_is_active=lambda account: account in {ACCOUNT_A, ACCOUNT_B})

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def _resource(db, ident, kind, account, provider, service, epoch, now):
        db.execute("""INSERT INTO core_resources
            (id,resource_type,account_id,provider_id,service_id,provider_epoch,
             external_ref,incarnation,status,metadata_json,revision,last_validated_at,
             created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,1,'active','{}',1,?,?,?)""",
                   (ident, kind, account, provider, service, epoch, ident, now, now, now))

    def write_config(self, *, server_id="server-a"):
        (self.root / "hosting-storage-agents.json").write_text(json.dumps({
            "format": 1,
            "agents": {"synthetic-agent": {
                "endpoint": "https://10.50.0.20:9443/v1/files",
                "ca_bundle": str(self.ca), "key_file": str(self.key),
                "hosting_ids": [AGENT_HOSTING]}},
            "bindings": [{"account_id": ACCOUNT_A, "resource_id": "hosting-a",
                "server_resource_id": server_id, "agent_id": "synthetic-agent",
                "agent_hosting_id": AGENT_HOSTING, "status": "active"}],
        }), encoding="utf-8")

    def test_measure_resolves_canonical_registry_tuple_and_uses_core_signed_service_claim(self):
        calls = []
        class FakeTransport:
            def __init__(self, endpoint, key, **kwargs):
                self.endpoint, self.key, self.kwargs = endpoint, key, kwargs
            def __call__(self, *args, **kwargs):
                calls.append((args, kwargs))
                return {"usage_bytes": 2048,
                        "measured_at": "2026-11-28T12:00:00+00:00",
                        "completeness": "complete", "error_code": None}
        with patch("file_transport.SignedHTTPTransport", FakeTransport):
            result = self.resolver.measure(ACCOUNT_A, "hosting-a")
        args, kwargs = calls[0]
        self.assertEqual(args[:4], (AGENT_HOSTING, "plugin:servers-manager", "measure", ""))
        self.assertEqual(kwargs["authorization_context"]["resource_id"], "hosting-a")
        self.assertEqual(result["usage_bytes"], 2048)

    def test_cross_account_wrong_server_and_inactive_plugin_are_denied(self):
        with self.assertRaises(HostingStorageError) as cross:
            self.resolver.measure(ACCOUNT_B, "hosting-a")
        self.assertEqual(cross.exception.code, "hosting_storage_resource_unavailable")
        self.write_config(server_id="server-b")
        with self.assertRaises(HostingStorageError) as mismatch:
            self.resolver.measure(ACCOUNT_A, "hosting-a")
        self.assertEqual(mismatch.exception.code, "hosting_storage_binding_unavailable")
        self.active = False
        with self.assertRaises(HostingStorageError):
            self.resolver.measure(ACCOUNT_A, "hosting-a")


if __name__ == "__main__":
    unittest.main()
