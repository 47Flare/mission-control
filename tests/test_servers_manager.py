import json
import tempfile
import unittest
from pathlib import Path

from core import create_core_app
from core.contracts import (AuthorizationDecision, CoreConfig, Identity,
                            PluginManifest)
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginSource
from core.resource_registry import (ResourceRegistryDenied,
                                    SQLiteResourceRegistry)
from servers_manager import create_plugin
from servers_manager.store import InventoryStore, InventoryValidationError


def form(name="edge-01", **changes):
    data = {
        "name": name, "description": "Inventory only", "server_type": "vps",
        "status": "active", "environment": "production", "hostname": "edge.example.test",
        "ip_address": "192.0.2.10", "management_port": "22",
        "management_protocol": "ssh", "operating_system": "Linux",
        "ssh_fingerprint": "SHA256:synthetic", "ownership": "internal",
    }
    data.update(changes)
    return data


class FakeRegistry:
    def __init__(self):
        self.items = {}
        self.fail = False
        self.calls = []

    def register(self, account_id, service_id, resource_type, external_ref, metadata):
        if self.fail:
            raise RuntimeError("registry offline")
        self.calls.append(("register", account_id, service_id, resource_type, external_ref, dict(metadata)))
        key = (account_id, external_ref)
        item = self.items.get(key)
        if item is None or item["status"] == "revoked":
            item = {"id": "res_" + str(len(self.items) + 1), "revision": 1,
                    "status": "active", "metadata": dict(metadata)}
        else:
            item["revision"] += int(item["metadata"] != dict(metadata) or item["status"] != "active")
            item.update(status="active", metadata=dict(metadata))
        self.items[key] = item
        return item

    def update(self, resource_id, *, expected_revision, metadata=None, status=None, service_id=None):
        for item in self.items.values():
            if item["id"] == resource_id:
                if item["revision"] != expected_revision:
                    raise RuntimeError("revision conflict")
                item["revision"] += 1
                if metadata is not None:
                    item["metadata"] = dict(metadata)
                if status:
                    item["status"] = status
                return item
        raise KeyError(resource_id)

    def invalidate(self, resource_id, *, expected_revision):
        self.calls.append(("invalidate", resource_id, expected_revision))
        return self.update(resource_id, expected_revision=expected_revision, status="revoked")


class InventoryStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = InventoryStore(str(Path(self.temp.name) / "store" / "inventory.sqlite3"))
        self.registry = FakeRegistry()

    def test_create_has_stable_id_and_own_timestamps(self):
        item = self.store.create(form(), "acct_a")
        self.assertRegex(item["id"], r"^[a-f0-9]{32}$")
        self.assertTrue(item["created_at"])
        self.assertEqual(self.store.get(item["id"])["id"], item["id"])

    def test_account_associations_are_recorded_in_retryable_core_audit_outbox(self):
        item = self.store.create(form(), "acct_a\nacct_b")
        class Audit:
            fail = True
            events = []
            def emit(self, event, fields):
                if self.fail:
                    raise RuntimeError("audit unavailable")
                self.events.append((event, fields))
        sink = Audit()
        with self.assertRaises(RuntimeError):
            self.store.flush_audit(sink)
        self.assertEqual(self.store.pending_audit_count(), 1)
        sink.fail = False
        self.store.flush_audit(sink)
        self.assertEqual(sink.events[0][0], "servers_manager_server_created")
        self.assertEqual(sink.events[0][1]["account_ids"], ["acct_a", "acct_b"])
        self.assertEqual(sink.events[0][1]["server_id"], item["id"])
        self.assertEqual(self.store.pending_audit_count(), 0)

    def test_server_can_have_multiple_accounts_and_account_multiple_servers(self):
        first = self.store.create(form("one"), "acct_a\nacct_b")
        second = self.store.create(form("two"), "acct_a")
        self.assertEqual(self.store.accounts(first["id"]), ["acct_a", "acct_b"])
        self.assertEqual(self.store.accounts(second["id"]), ["acct_a"])

    def test_unassociated_internal_server_is_supported(self):
        item = self.store.create(form(), "")
        self.assertEqual(self.store.accounts(item["id"]), [])
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "synced")

    def test_account_associations_are_deduplicated_and_ids_validated(self):
        item = self.store.create(form(), "acct_a\nacct_a, acct_b")
        self.assertEqual(self.store.accounts(item["id"]), ["acct_a", "acct_b"])
        with self.assertRaises(InventoryValidationError):
            self.store.create(form(), "bad account")

    def test_validates_ip_port_type_and_required_name(self):
        with self.assertRaises(InventoryValidationError):
            self.store.create(form(ip_address="localhost"), "")
        with self.assertRaises(InventoryValidationError):
            self.store.create(form(management_port="70000"), "")
        with self.assertRaises(InventoryValidationError):
            self.store.create(form(name=" "), "")

    def test_update_persists_metadata_and_account_changes(self):
        item = self.store.create(form(), "acct_a")
        updated = self.store.update(item["id"], form("renamed", environment="staging"), "acct_b")
        self.assertEqual(updated["name"], "renamed")
        self.assertEqual(self.store.accounts(item["id"]), ["acct_b"])

    def test_archive_is_logical_and_keeps_record_and_associations(self):
        item = self.store.create(form(), "acct_a")
        self.store.archive(item["id"])
        self.assertEqual(self.store.get(item["id"])["status"], "archived")
        self.assertEqual(self.store.accounts(item["id"]), ["acct_a"])

    def test_registry_publication_uses_allowlisted_non_sensitive_metadata(self):
        item = self.store.create(form(), "acct_a")
        self.store.sync_server(item["id"], self.registry)
        call = self.registry.calls[0]
        self.assertEqual(call[:5], ("register", "acct_a", "servers-manager.inventory", "server", item["id"]))
        self.assertEqual(set(call[5]), {"name", "server_type", "environment"})
        self.assertNotIn("ip_address", call[5])
        self.assertNotIn("management_port", call[5])
        self.assertNotIn("ssh_fingerprint", call[5])
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "synced")

    def test_updates_reconcile_through_idempotent_registry_registration(self):
        item = self.store.create(form(), "acct_a")
        self.store.sync_server(item["id"], self.registry)
        original_id = self.registry.items[("acct_a", item["id"])]["id"]
        self.store.update(item["id"], form("changed"), "acct_a")
        self.store.sync_server(item["id"], self.registry)
        updated = self.registry.items[("acct_a", item["id"])]
        self.assertEqual(updated["id"], original_id)
        self.assertEqual(updated["metadata"]["name"], "changed")

    def test_failed_publication_is_durable_and_retried(self):
        item = self.store.create(form(), "acct_a")
        self.registry.fail = True
        with self.assertRaises(RuntimeError):
            self.store.sync_server(item["id"], self.registry)
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "pending")
        self.registry.fail = False
        self.store.retry_pending(self.registry)
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "synced")

    def test_older_sync_cannot_clear_a_newer_deactivation_intent(self):
        item = self.store.create(form(), "acct_a")
        parent = self
        class RacingRegistry(FakeRegistry):
            changed = False
            def register(self, *args, **kwargs):
                result = super().register(*args, **kwargs)
                if not self.changed:
                    self.changed = True
                    parent.store.update(item["id"], form(status="inactive"), "acct_a")
                return result
        registry = RacingRegistry()
        self.store.sync_server(item["id"], registry)
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "pending")
        self.store.sync_server(item["id"], registry)
        self.assertEqual(registry.items[("acct_a", item["id"])]["status"], "revoked")
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "synced")

    def test_revocation_committed_before_lost_response_is_reconciled(self):
        item = self.store.create(form(), "acct_a")
        self.store.sync_server(item["id"], self.registry)
        class ResourceRegistryConflict(RuntimeError):
            pass
        class LostResponseRegistry(FakeRegistry):
            def invalidate(self, resource_id, *, expected_revision):
                super().invalidate(resource_id, expected_revision=expected_revision)
                raise ResourceRegistryConflict("resource_revision_conflict")
        registry = LostResponseRegistry()
        registry.items = self.registry.items
        self.store.archive(item["id"])
        self.store.sync_server(item["id"], registry)
        self.assertEqual(registry.items[("acct_a", item["id"])]["status"], "revoked")
        self.assertEqual(self.store.list_servers()[0]["registry_sync"], "synced")

    def test_detached_account_and_inactive_server_revoke_registry_resource(self):
        item = self.store.create(form(), "acct_a")
        self.store.sync_server(item["id"], self.registry)
        resource = self.registry.items[("acct_a", item["id"])]["id"]
        self.store.update(item["id"], form(status="inactive"), "")
        self.store.sync_server(item["id"], self.registry)
        self.assertEqual(self.registry.items[("acct_a", item["id"])]["status"], "revoked")
        self.assertTrue(any(call[0] == "invalidate" and call[1] == resource for call in self.registry.calls))

    def test_archiving_revokes_published_resource_without_deleting_inventory(self):
        item = self.store.create(form(), "acct_a")
        self.store.sync_server(item["id"], self.registry)
        self.store.archive(item["id"])
        self.store.sync_server(item["id"], self.registry)
        self.assertEqual(self.registry.items[("acct_a", item["id"])]["status"], "revoked")
        self.assertIsNotNone(self.store.get(item["id"]))


class PluginIntegrationTests(unittest.TestCase):
    def test_manifest_is_v1_compatible_and_package_has_independent_factory(self):
        raw = json.loads((Path(__file__).parents[1] / "servers_manager" / "manifest.json").read_text(encoding="utf-8"))
        manifest = manifest_from_mapping(raw)
        self.assertEqual((manifest.name, manifest.resource_registry_version), ("servers-manager", 1))
        self.assertEqual(manifest.resource_types[0]["id"], "server")
        self.assertEqual(create_plugin().__class__.__name__, "ServersManagerPlugin")

    def test_real_registry_requires_host_owned_account_service_association(self):
        raw = json.loads((Path(__file__).parents[1] / "servers_manager" / "manifest.json").read_text(encoding="utf-8"))
        manifest = manifest_from_mapping(raw)
        with tempfile.TemporaryDirectory() as tmp:
            active = {"servers-manager": True}
            services = {"acct_a"}
            registry = SQLiteResourceRegistry(Path(tmp) / "registry.sqlite3",
                service_is_active=lambda account, service, plugin:
                    account in services and service == "servers-manager.inventory" and plugin == "servers-manager",
                services_for_account=lambda account: ("servers-manager.inventory",) if account in services else ())
            registry.initialize_schema()
            registry.synchronize_lifecycle(active)
            identity = lambda: Identity("synthetic-admin", None, "superadmin", True)
            auth = type("Auth", (), {"authorize": lambda *_a: AuthorizationDecision(True)})()
            view = registry.for_plugin("servers-manager", manifest, readable_types=(),
                readable_relations=(), identity=identity,
                client_context=lambda: None, authorization=auth,
                active_plugin=lambda plugin: active.get(plugin) is True)
            published = view.register("acct_a", "servers-manager.inventory", "server", "server_stable_id",
                                       {"name": "edge", "server_type": "physical", "environment": "production"})
            self.assertEqual((published.account_id, published.provider_id, published.service_id),
                             ("acct_a", "servers-manager", "servers-manager.inventory"))
            refreshed = view.register("acct_a", "servers-manager.inventory", "server", "server_stable_id",
                                      {"name": "edge-new", "server_type": "physical", "environment": "production"})
            self.assertEqual(refreshed.id, published.id)
            self.assertEqual(refreshed.revision, published.revision + 1)
            self.assertEqual(refreshed.metadata["name"], "edge-new")
            with self.assertRaises(ResourceRegistryDenied):
                view.register("acct_b", "servers-manager.inventory", "server", "server_stable_id",
                              {"name": "edge", "server_type": "physical", "environment": "production"})
            self.assertEqual(len(registry.audit_rows()), 2)

    def test_reactivation_republishes_resources_in_new_registry_epoch(self):
        raw = json.loads((Path(__file__).parents[1] / "servers_manager" / "manifest.json").read_text(encoding="utf-8"))
        manifest = manifest_from_mapping(raw)
        with tempfile.TemporaryDirectory() as tmp:
            service_active = {"acct_a"}
            active = {"servers-manager": True}
            registry = SQLiteResourceRegistry(Path(tmp) / "registry.sqlite3",
                service_is_active=lambda account, service, plugin:
                    account in service_active and service == "servers-manager.inventory" and plugin == "servers-manager",
                services_for_account=lambda account: ("servers-manager.inventory",) if account in service_active else ())
            registry.initialize_schema()
            registry.synchronize_lifecycle(active)
            identity = lambda: Identity("synthetic-admin", None, "superadmin", True)
            auth = type("Auth", (), {"authorize": lambda *_a: AuthorizationDecision(True)})()
            view = registry.for_plugin("servers-manager", manifest, readable_types=(), readable_relations=(),
                identity=identity, client_context=lambda: None, authorization=auth,
                active_plugin=lambda plugin: active.get(plugin) is True)
            store = InventoryStore(str(Path(tmp) / "inventory.sqlite3"))
            server = store.create(form(), "acct_a")
            store.retry_pending(view)
            first = store._ref(server["id"], "acct_a")["resource_id"]
            registry.synchronize_lifecycle({"servers-manager": False})
            registry.synchronize_lifecycle({"servers-manager": True})
            active["servers-manager"] = True
            store.reconcile_all()
            store.retry_pending(view)
            second = store._ref(server["id"], "acct_a")["resource_id"]
            self.assertNotEqual(first, second)
            self.assertEqual(store.list_servers()[0]["registry_sync"], "synced")

    def _app(self, tmpdir):
        state = {"identity": Identity("synthetic-admin", None, "superadmin", True)}
        registry = FakeRegistry()
        class Host:
            identity = authorization = audit = None
            client_context = None
            hosting_context = None
            plugin_ports = {}
            def current_identity(self):
                return state["identity"]
            def authorize(self, request):
                return AuthorizationDecision(True)
            def emit(self, *_args):
                pass
        host = Host()
        host.identity = host.authorization = host.audit = host
        class RegistryHub:
            def for_plugin(self, *_args, **_kwargs):
                return registry
            def synchronize_lifecycle(self, _states):
                return None
        class ConfigView:
            def get(self, key, default=None):
                return str(Path(tmpdir) / "inventory.sqlite3") if key.endswith("database_path") else default
        class ConfigProvider:
            def for_plugin(self, *_args):
                return ConfigView()
        host.resource_registry = RegistryHub()
        host.plugin_configuration = ConfigProvider()
        raw = json.loads((Path(__file__).parents[1] / "servers_manager" / "manifest.json").read_text(encoding="utf-8"))
        manifest = manifest_from_mapping(raw)
        source = PluginSource(manifest, create_plugin)
        app = create_core_app(secret_key="synthetic-session-key-for-tests-only",
                              services=host, sources=(source,), enabled_plugins=(manifest.name,),
                              trusted_plugins=(manifest.name,), config=CoreConfig())
        app.testing = True
        return app, state, registry

    def test_route_requires_superadmin_even_if_policy_would_be_granted(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, state, _ = self._app(tmp)
            client = app.test_client()
            self.assertEqual(client.get("/servers-manager").status_code, 200)
            state["identity"] = Identity("synthetic-client", "acct_a", "client", True)
            self.assertEqual(client.get("/servers-manager").status_code, 403)

    def test_writes_require_core_csrf_and_validated_server_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, _, registry = self._app(tmp)
            client = app.test_client()
            self.assertEqual(client.post("/servers-manager", data=form()).status_code, 400)
            response = client.get("/servers-manager/new")
            import re
            token = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)).group(1)
            data = form()
            data.update(csrf_token=token, account_ids="")
            response = client.post("/servers-manager", data=data, follow_redirects=True)
            self.assertEqual(response.status_code, 200)
            self.assertIn("edge-01", response.get_data(as_text=True))
            self.assertEqual(len(registry.calls), 0)

    def test_core_inactive_and_active_composition_route_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, _, _ = self._app(tmp)
            self.assertEqual(app.test_client().get("/servers-manager").status_code, 200)
            absent = create_core_app(secret_key="synthetic-session-key-for-tests-only",
                                     services=type("Services", (), {
                                         "identity": type("I", (), {"current_identity": lambda _s: None})(),
                                         "authorization": type("A", (), {"authorize": lambda *_a: AuthorizationDecision(False)})(),
                                         "audit": type("U", (), {"emit": lambda *_a: None})()})(),
                                     trusted_plugins=("servers-manager",))
            self.assertEqual(absent.test_client().get("/servers-manager").status_code, 404)


if __name__ == "__main__":
    unittest.main()
