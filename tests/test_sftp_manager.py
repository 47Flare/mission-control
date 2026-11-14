from __future__ import annotations

import base64
import json
import struct
import tempfile
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from flask import Flask
from flask import session

from sftp_manager.contracts import AgentResult, SftpAccess, SftpHosting
from sftp_manager import create_plugin as public_factory
from sftp_manager import plugin as plugin_module
from sftp_manager.keys import InvalidPublicKey, validate_ed25519_public_key
from sftp_manager.plugin import SftpManagerPlugin
from sftp_manager.dev_demo6 import Demo6HostingResolver
from sftp_manager.repository import SQLiteAccessRepository
from sftp_manager.service import (SftpHostingUnavailable, SftpManager,
                                  SftpOperationUncertain)
from core.contracts import (CORE_API_VERSION, AuthorizationDecision, ClientContext,
                            CoreServices, HostingContext, Identity as CoreIdentity,
                            PluginManifest)
from core.csrf import SessionCSRF
from core.plugins import PluginManager, PluginSource


def public_key(byte=7):
    algorithm = b"ssh-ed25519"
    blob = struct.pack(">I", len(algorithm)) + algorithm + struct.pack(">I", 32) + bytes([byte]) * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + " laptop"


HOSTING = SftpHosting(
    hosting_id="hosting-1", client_id="client-1", name="Site A",
    primary_domain="a.example.test", server_id="server-1", server_name="Lab server",
    endpoint="sftp7.example.test", port=2222,
    host_key_fingerprint="SHA256:" + "A" * 43,
    state="ACTIVE", management_state="ready",
    capabilities=frozenset({"sftp", "public_key_auth", "restricted_account"}),
    administrative_ref="hostref-1",
)


class Clock:
    def now(self):
        return datetime(2026, 11, 13, tzinfo=timezone.utc)


class Repository:
    def __init__(self):
        self.rows = {}
        self.operations = {}

    def list_accesses(self, client_id, hosting_id, limit=100):
        return tuple(row for row in self.rows.values()
                     if row.client_id == client_id and row.hosting_id == hosting_id)[:limit]

    def get_access(self, access_id):
        return self.rows.get(access_id)

    def begin_create(self, access, idempotency_key):
        if idempotency_key in self.operations:
            return self.rows[self.operations[idempotency_key]]
        self.rows[access.access_id] = access
        self.operations[idempotency_key] = access.access_id
        return access

    def finish_create(self, access_id, result):
        self.rows[access_id] = replace(self.rows[access_id], status="active", username=result.username)
        return self.rows[access_id]

    def begin_revoke(self, access_id, idempotency_key):
        self.operations[idempotency_key] = access_id
        self.rows[access_id] = replace(self.rows[access_id], status="revoking")
        return self.rows[access_id]

    def finish_revoke(self, access_id, _result):
        self.rows[access_id] = replace(self.rows[access_id], status="revoked", revoked_at=Clock().now().isoformat())
        return self.rows[access_id]

    def begin_replace(self, access_id, public_key, fingerprint, idempotency_key):
        self.operations[idempotency_key] = access_id
        self._replacement = (public_key, fingerprint)
        return self.rows[access_id]

    def finish_replace(self, access_id, public_key, fingerprint, _result):
        self.rows[access_id] = replace(self.rows[access_id], public_key=public_key,
                                       fingerprint=fingerprint)
        return self.rows[access_id]

    def set_registry_reference(self, access_id, resource_id, revision):
        self.rows[access_id] = replace(self.rows[access_id],
            registry_resource_id=resource_id, registry_revision=revision)
        return self.rows[access_id]


class Agent:
    def __init__(self):
        self.calls = []
        self.results = {}
        self.fail_next = False

    def create_access(self, server_id, administrative_ref, access_id, operation_id, key):
        self.calls.append(("create", server_id, administrative_ref, access_id, operation_id, key))
        if self.fail_next:
            self.fail_next = False
            raise TimeoutError("private adapter error")
        return self.results.setdefault(operation_id,
            AgentResult(operation_id, "applied", username="sftp_a1"))

    def revoke_access(self, server_id, access_id, operation_id):
        self.calls.append(("revoke", server_id, access_id, operation_id))
        if self.fail_next:
            self.fail_next = False
            raise TimeoutError("private adapter error")
        return AgentResult(operation_id, "applied")

    def replace_key(self, server_id, access_id, operation_id, key):
        self.calls.append(("replace", server_id, access_id, operation_id, key))
        return AgentResult(operation_id, "applied")

    def capabilities(self, _server_id):
        return {"public_key_auth_only": True, "restricted_sftp": True,
            "internal_sftp": True, "chroot": True, "force_command": True,
            "shell": False, "password_auth": False, "port_forwarding": False,
            "operations": ["create_access", "revoke_access", "replace_key"]}

    def status(self, _server_id):
        return {"reachable": True, "version": "lab"}

    def list_accesses(self, _server_id, _administrative_ref):
        return []


class ResourceRegistry:
    def __init__(self):
        self.resources = {}
        self.calls = []

    def register(self, account_id, service_id, resource_type, external_ref, metadata):
        self.calls.append(("register", account_id, service_id, resource_type,
                           external_ref, dict(metadata)))
        resource = self.resources.setdefault(external_ref,
            SimpleNamespace(id="resource-" + external_ref, revision=1,
                metadata=dict(metadata)))
        return resource

    def update(self, resource_id, *, expected_revision, metadata=None,
               status=None, service_id=None):
        self.calls.append(("update", resource_id, expected_revision, dict(metadata or {})))
        resource = next(item for item in self.resources.values() if item.id == resource_id)
        if resource.revision != expected_revision:
            raise ValueError("revision conflict")
        resource.revision += 1
        resource.metadata = dict(metadata or resource.metadata)
        return resource

    def invalidate(self, resource_id, *, expected_revision):
        self.calls.append(("invalidate", resource_id, expected_revision))
        resource = next(item for item in self.resources.values() if item.id == resource_id)
        if resource.revision != expected_revision:
            raise ValueError("revision conflict")
        del self.resources[next(key for key, value in self.resources.items()
                                if value.id == resource_id)]

    def get(self, resource_id, *, permission):
        return next((item for item in self.resources.values() if item.id == resource_id), None)


class SftpManagerServiceTests(unittest.TestCase):
    def setUp(self):
        self.repository = Repository()
        self.agent = Agent()
        self.manager = SftpManager(self.repository, self.agent, Clock())

    def test_ed25519_key_fingerprint_and_comment(self):
        canonical, fingerprint = validate_ed25519_public_key(public_key())
        self.assertTrue(canonical.startswith("ssh-ed25519 "))
        self.assertTrue(fingerprint.startswith("SHA256:"))

    def test_manifest_factory_resolves_from_public_package_entrypoint(self):
        self.assertEqual(type(public_factory()).__name__, "SftpManagerPlugin")

    def test_manifest_declares_sftp_access_resource_registry_v1(self):
        manifest = json.loads((Path(__file__).parents[1] / "sftp_manager" / "manifest.json").read_text())
        self.assertEqual(manifest["resource_registry"]["version"], 1)
        self.assertIn(manifest["navigation"][0]["permission"], manifest["permissions"])
        resource = manifest["resource_registry"]["types"][0]
        self.assertEqual(resource["id"], "sftp_access")
        self.assertEqual(set(resource["metadata"]),
            {"label", "username", "fingerprint", "status", "hosting_id"})
        self.assertEqual(manifest["services"], ["sftp-manager"])

    def test_reject_password_rsa_malformed_and_invalid_length_keys(self):
        for invalid in ("password", "ssh-rsa AAAA", "ssh-ed25519 !!!", "ssh-ed25519 " + base64.b64encode(b"bad").decode()):
            with self.subTest(invalid=invalid):
                with self.assertRaises(InvalidPublicKey):
                    validate_ed25519_public_key(invalid)

    def test_create_sends_public_key_and_inventory_reference_only(self):
        operation_id = str(uuid.uuid4())
        access = self.manager.create_access(HOSTING, "Personal laptop", public_key(), operation_id)
        self.assertEqual(access.status, "active")
        self.assertEqual(access.username, "sftp_a1")
        self.assertEqual(self.agent.calls[0][1:5],
            ("server-1", "hostref-1", access.access_id, operation_id))
        self.assertNotIn("path", repr(self.agent.calls[0]).lower())
        self.assertNotIn("private", repr(self.agent.calls[0]).lower())

    def test_resource_registry_publishes_and_tracks_access_lifecycle(self):
        registry = ResourceRegistry()
        manager = SftpManager(self.repository, self.agent, Clock(), resources=registry)
        created = manager.create_access(HOSTING, "Personal laptop", public_key(), str(uuid.uuid4()))
        self.assertEqual(registry.calls[0][0:4],
            ("register", "client-1", "sftp-manager", "sftp_access"))
        metadata = registry.calls[0][-1]
        self.assertEqual(metadata["fingerprint"], created.fingerprint)
        self.assertNotIn("public_key", metadata)
        self.assertNotIn("private_key", metadata)
        replaced = manager.replace_key(HOSTING, created, public_key(8), str(uuid.uuid4()))
        self.assertEqual(registry.calls[-1][0], "update")
        self.assertEqual(registry.calls[-1][-1]["fingerprint"], replaced.fingerprint)
        manager.revoke_access(HOSTING, replaced, str(uuid.uuid4()))
        self.assertEqual(registry.calls[-1][0], "invalidate")

    def test_resource_registry_publish_retry_reuses_applied_agent_operation(self):
        class FailOnceRegistry(ResourceRegistry):
            def __init__(self):
                super().__init__()
                self.fail = True

            def register(self, *args, **kwargs):
                if self.fail:
                    self.fail = False
                    raise RuntimeError("synthetic registry outage")
                return super().register(*args, **kwargs)

        registry = FailOnceRegistry()
        manager = SftpManager(self.repository, self.agent, Clock(), resources=registry)
        operation_id = str(uuid.uuid4())
        with self.assertRaises(SftpOperationUncertain):
            manager.create_access(HOSTING, "retry", public_key(), operation_id)
        self.assertEqual(len(self.agent.calls), 1)
        reconciled = manager.create_access(HOSTING, "retry", public_key(), operation_id)
        self.assertEqual(reconciled.status, "active")
        self.assertTrue(reconciled.registry_resource_id)
        self.assertEqual(len(self.agent.calls), 1)

    def test_reject_arbitrary_endpoint_or_unmanaged_hosting(self):
        for hosting in (replace(HOSTING, endpoint="../etc"),
                        replace(HOSTING, management_state="not_configured"),
                        replace(HOSTING, capabilities=frozenset({"sftp"}))):
            with self.subTest(hosting=hosting):
                with self.assertRaises(SftpHostingUnavailable):
                    self.manager.create_access(hosting, "test", public_key(), str(uuid.uuid4()))
        self.assertEqual(self.agent.calls, [])

    def test_agent_must_confirm_no_shell_password_or_forwarding(self):
        self.agent.capabilities = lambda _server: {"public_key_auth_only": True,
            "restricted_sftp": True, "internal_sftp": True, "chroot": True,
            "force_command": True, "shell": True, "password_auth": False,
            "port_forwarding": False, "operations": ["create_access"]}
        with self.assertRaises(SftpHostingUnavailable):
            self.manager.create_access(HOSTING, "test", public_key(), str(uuid.uuid4()))
        self.assertEqual(self.agent.calls, [])

    def test_unpinned_server_host_key_blocks_access_creation(self):
        with self.assertRaises(SftpHostingUnavailable):
            self.manager.create_access(replace(HOSTING, host_key_fingerprint=None),
                "test", public_key(), str(uuid.uuid4()))
        self.assertEqual(self.agent.calls, [])

    def test_timeout_leaves_pending_and_requires_reconciliation(self):
        self.agent.fail_next = True
        op = str(uuid.uuid4())
        with self.assertRaises(SftpOperationUncertain):
            self.manager.create_access(HOSTING, "test", public_key(), op)
        self.assertEqual(next(iter(self.repository.rows.values())).status, "pending")

    def test_idempotent_retry_uses_same_operation_id(self):
        op = str(uuid.uuid4())
        first = self.manager.create_access(HOSTING, "test", public_key(), op)
        second = self.manager.create_access(HOSTING, "test", public_key(), op)
        self.assertEqual(first.access_id, second.access_id)
        self.assertEqual(len(self.agent.calls), 1)

    def test_concurrent_idempotent_create_converges_on_one_access(self):
        op = str(uuid.uuid4())
        with ThreadPoolExecutor(max_workers=6) as pool:
            records = list(pool.map(lambda _: self.manager.create_access(
                HOSTING, "test", public_key(), op), range(6)))
        self.assertEqual(len({item.access_id for item in records}), 1)
        self.assertEqual(len(self.repository.rows), 1)

    def test_access_from_other_tenant_cannot_be_revoked(self):
        access = self.manager.create_access(HOSTING, "test", public_key(), str(uuid.uuid4()))
        foreign = replace(HOSTING, client_id="client-2")
        with self.assertRaises(SftpHostingUnavailable):
            self.manager.revoke_access(foreign, access, str(uuid.uuid4()))
        self.assertEqual(len(self.agent.calls), 1)

    def test_revoke_and_replace_are_agent_operations_without_shell_api(self):
        access = self.manager.create_access(HOSTING, "test", public_key(), str(uuid.uuid4()))
        replaced = self.manager.replace_key(HOSTING, access, public_key(8), str(uuid.uuid4()))
        self.assertNotEqual(replaced.fingerprint, access.fingerprint)
        revoked = self.manager.revoke_access(HOSTING, replaced, str(uuid.uuid4()))
        self.assertEqual(revoked.status, "revoked")
        self.assertFalse(hasattr(self.agent, "execute_command"))
        self.assertFalse(hasattr(self.agent, "shell"))


class SQLiteRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sftp-manager-", dir=Path(__file__).parent)
        self.path = Path(self.temp.name) / "sftp-access.sqlite3"
        self.repository = SQLiteAccessRepository(self.path)
        self.repository.initialize_schema()

    def tearDown(self):
        self.temp.cleanup()

    def test_durable_create_and_idempotency_key_payload_binding(self):
        manager = SftpManager(self.repository, Agent(), Clock())
        operation_id = str(uuid.uuid4())
        created = manager.create_access(HOSTING, "desktop", public_key(), operation_id)
        reopened = SQLiteAccessRepository(self.path)
        self.assertEqual(reopened.get_access(created.access_id).status, "active")
        duplicate = reopened.begin_create(replace(created, access_id="different"), operation_id)
        self.assertEqual(duplicate.access_id, created.access_id)
        with self.assertRaises(ValueError):
            reopened.begin_create(replace(created, label="other", access_id="different"), operation_id)

    def test_schema_v1_database_migrates_registry_reference_columns(self):
        existing = SftpManager(self.repository, Agent(), Clock()).create_access(
            HOSTING, "pre-upgrade", public_key(), str(uuid.uuid4()))
        with SQLiteAccessRepository(self.path)._connection() as connection:
            connection.execute("ALTER TABLE sftp_accesses DROP COLUMN registry_resource_id")
            connection.execute("ALTER TABLE sftp_accesses DROP COLUMN registry_revision")
            connection.execute("DELETE FROM sftp_schema")
            connection.execute("INSERT INTO sftp_schema(version) VALUES (1)")
        SQLiteAccessRepository(self.path).initialize_schema()
        with SQLiteAccessRepository(self.path)._connection() as connection:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(sftp_accesses)")}
            version = connection.execute("SELECT MAX(version) FROM sftp_schema").fetchone()[0]
        self.assertIn("registry_resource_id", columns)
        self.assertIn("registry_revision", columns)
        self.assertEqual(version, 2)
        self.assertEqual(SQLiteAccessRepository(self.path).get_access(existing.access_id).status,
                         "active")

    def test_revocation_and_key_replacement_persist_state(self):
        agent = Agent()
        manager = SftpManager(self.repository, agent, Clock())
        record = manager.create_access(HOSTING, "desktop", public_key(), str(uuid.uuid4()))
        replaced = manager.replace_key(HOSTING, record, public_key(8), str(uuid.uuid4()))
        self.assertEqual(replaced.status, "active")
        self.assertNotEqual(replaced.fingerprint, record.fingerprint)
        revoked = manager.revoke_access(HOSTING, replaced, str(uuid.uuid4()))
        self.assertEqual(revoked.status, "revoked")
        self.assertEqual(SQLiteAccessRepository(self.path).get_access(record.access_id).status, "revoked")

    def test_one_unresolved_remote_operation_per_hosting_is_enforced(self):
        first = SftpAccess("access-1", "client-1", "hosting-1", "first", "",
            public_key(), "SHA256:one", "pending", Clock().now().isoformat(),
            operation_id=str(uuid.uuid4()))
        self.repository.begin_create(first, first.operation_id)
        second = replace(first, access_id="access-2", label="second",
            public_key=public_key(8), fingerprint="SHA256:two", operation_id=str(uuid.uuid4()))
        with self.assertRaises(Exception):
            self.repository.begin_create(second, second.operation_id)

    def test_revocation_retry_keeps_same_pending_operation(self):
        manager = SftpManager(self.repository, Agent(), Clock())
        created = manager.create_access(HOSTING, "desktop", public_key(), str(uuid.uuid4()))
        operation_id = str(uuid.uuid4())
        first = self.repository.begin_revoke(created.access_id, operation_id)
        retry = self.repository.begin_revoke(created.access_id, operation_id)
        self.assertEqual(first.status, "revoking")
        self.assertEqual(retry.status, "revoking")


class Identity:
    def current_identity(self):
        return SimpleNamespace(subject_id="user-1", account_id="client-1",
                               role="user", authenticated=True)


class Authorization:
    def __init__(self):
        self.decisions = []
        self.allow = True

    def authorize(self, request):
        self.decisions.append(request)
        return AuthorizationDecision(self.allow, delegation_id="delegation-1")


class Delegation:
    def __init__(self):
        self.valid = True
        self.checked = []

    def revalidate(self, delegation_id):
        self.checked.append(delegation_id)
        return self.valid


class Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, fields))


class Resolver:
    def list_authorized(self, _identity, _client_id, _permission):
        return [HOSTING]

    def list_for_admin(self):
        return [HOSTING]

    def resolve(self, client_id, hosting_id):
        if client_id == HOSTING.client_id and hosting_id == HOSTING.hosting_id:
            return HOSTING
        return None


class PluginContext:
    def __init__(self, app, services, ports):
        self.name = "sftp-manager"
        self.services = services
        self.resources = getattr(services, "resources", None)
        self.services.plugin_ports = ports
        self.app = app
        self.permissions = set()
        self.menu = []

    def add_permission(self, permission):
        self.permissions.add(permission)

    def add_menu_item(self, item):
        self.menu.append(item)

    def add_blueprint(self, blueprint, **options):
        self.app.register_blueprint(blueprint, **options)


class PluginHTTPTests(unittest.TestCase):
    def setUp(self):
        self.repo, self.agent = Repository(), Agent()
        self.auth, self.delegation, self.audit = Authorization(), Delegation(), Audit()
        self.services = SimpleNamespace(
            identity=Identity(), authorization=self.auth, audit=self.audit,
            client_context=lambda: SimpleNamespace(owner_account_id="client-1",
                access_account_id="client-1", delegated=True, delegation_id="delegation-1"),
            hosting_context=lambda hosting_id: (SimpleNamespace(hosting_id=hosting_id,
                owner_account_id="client-1") if hosting_id == "hosting-1" else None),
            delegation=self.delegation,
        )
        self.app = Flask(__name__)
        self.app.secret_key = "test-only-secret"
        context = PluginContext(self.app, self.services, {"sftp-manager": {
            "hosting_resolver": Resolver(), "repository": self.repo,
            "agent": self.agent, "clock": Clock()}})
        self.plugin = SftpManagerPlugin()
        self.plugin.register(context)
        self.client = self.app.test_client()

    def test_create_revalidates_scope_and_delegation_before_agent_call(self):
        response = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
            "label": "editor", "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 201, response.get_json())
        self.assertEqual(self.auth.decisions[-1].permission, "sftp-manager:create")
        self.assertEqual(self.auth.decisions[-1].hosting.hosting_id, "hosting-1")
        self.assertEqual(self.delegation.checked,
            ["delegation-1", "delegation-1", "delegation-1", "delegation-1"])
        body = response.get_json()
        self.assertNotIn("public_key", body["access"])
        self.assertNotIn("private_key", repr(body).lower())

    def test_plugin_uses_context_resources_to_register_access_reference(self):
        registry = ResourceRegistry()
        self.services.resources = registry
        app = Flask("resource-registry")
        app.secret_key = "test-only-secret"
        context = PluginContext(app, self.services, {"sftp-manager": {
            "hosting_resolver": Resolver(), "repository": self.repo,
            "agent": self.agent, "clock": Clock()}})
        plugin = SftpManagerPlugin()
        plugin.register(context)
        response = app.test_client().post("/sftp-manager/hostings/hosting-1/accesses",
            json={"label": "registry test", "public_key": public_key(),
                  "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        self.assertEqual(registry.calls[0][0:4],
            ("register", "client-1", "sftp-manager", "sftp_access"))

    def test_revoked_delegation_blocks_remote_side_effect(self):
        self.delegation.valid = False
        response = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
            "label": "editor", "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.agent.calls, [])

    def test_access_id_from_another_host_is_not_resolved_under_this_account(self):
        response = self.client.post("/sftp-manager/hostings/foreign/accesses", json={
            "label": "editor", "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.agent.calls, [])

    def test_missing_integration_fails_closed_without_breaking_plugin_registration(self):
        app = Flask("unconfigured")
        context = PluginContext(app, self.services, {})
        plugin = SftpManagerPlugin()
        plugin.register(context)
        response = app.test_client().get("/sftp-manager/")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["error"], "integration_not_configured")

    def test_missing_agent_still_shows_existing_access_and_disables_mutation(self):
        repo = Repository()
        SftpManager(repo, Agent(), Clock()).create_access(
            HOSTING, "existing key", public_key(), str(uuid.uuid4()))
        app = Flask("agent-unavailable")
        app.jinja_env.globals["core_csrf_token"] = lambda: "x" * 44
        context = PluginContext(self.app, self.services, {})
        context.app = app
        context.services.plugin_ports = {"sftp-manager": {
            "hosting_resolver": Resolver(), "repository": repo}}
        plugin = SftpManagerPlugin()
        plugin.register(context)
        response = app.test_client().get("/sftp-manager/hostings/hosting-1")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Site A", response.data)
        self.assertIn(b"existing key", response.data)
        self.assertNotIn(b"Criar acesso SFTP", response.data)

    def test_demo6_dev_adapter_is_fixed_and_superadmin_only(self):
        account = "demo6-test-account"
        settings = {
            "sftp-manager.dev_demo6_enabled": True,
            "sftp-manager.dev_demo6_account_id": account,
            "sftp-manager.dev_demo6_host_key_fingerprint": "SHA256:" + "B" * 43,
        }
        identity = SimpleNamespace(subject_id="admin-1", role="superadmin",
                                   authenticated=True)
        self.services.identity.current_identity = lambda: identity
        app = Flask("demo6-dev-adapter")
        app.secret_key = "test-only-secret"
        context = PluginContext(app, self.services, {})
        context.settings = SimpleNamespace(get=settings.get)
        bundle = {"repository": self.repo, "agent": self.agent,
                  "hosting_resolver": Demo6HostingResolver(account,
                      "SHA256:" + "B" * 43), "clock": Clock()}
        with patch("sftp_manager.dev_demo6.build_demo6_bundle", return_value=bundle):
            plugin = SftpManagerPlugin()
            plugin.register(context)
            client = app.test_client()
            index = client.get("/sftp-manager/")
            self.assertEqual(index.status_code, 200)
            self.assertIn(b"demo6.47flare.com", index.data)
            created = client.post("/sftp-manager/hostings/demo6/accesses", json={
                "label": "demo6 test", "public_key": public_key(),
                "operation_id": str(uuid.uuid4())})
            self.assertEqual(created.status_code, 201, created.get_data(as_text=True))
            self.assertEqual(self.agent.calls[-1][1:3],
                ("sharedhost-demo6-dev", "demo6-dev"))
            self.assertEqual(created.get_json()["connection"]["host"], "192.168.1.101")
            identity.role = "user"
            denied = client.post("/sftp-manager/hostings/demo6/accesses", json={
                "label": "denied", "public_key": public_key(8),
                "operation_id": str(uuid.uuid4())})
            self.assertEqual(denied.status_code, 403)
            arbitrary = client.get("/sftp-manager/hostings/demo5")
            self.assertEqual(arbitrary.status_code, 403)


class CoreCompositionTests(unittest.TestCase):
    def setUp(self):
        self.repo, self.agent = Repository(), Agent()
        self.authorization = Authorization()
        self.audit = Audit()
        self.delegation = Delegation()
        services = CoreServices(
            identity=self,
            authorization=self.authorization,
            audit=self.audit,
            delegation=self.delegation,
            client_context=lambda: ClientContext("client-1", "delegate-1", True),
            hosting_context=lambda hosting_id: (HostingContext(hosting_id, "client-1")
                if hosting_id == "hosting-1" else None),
            plugin_ports={"sftp-manager": {"hosting_resolver": Resolver(),
                "repository": self.repo, "agent": self.agent, "clock": Clock()}},
        )
        self.app = Flask("sftp-manager-core-test")
        self.app.secret_key = "synthetic-sftp-manager-core-test-key"
        self.app.config.update(TESTING=True)
        self.csrf = SessionCSRF()
        self.app.jinja_env.globals["core_csrf_token"] = self.csrf.token
        manager = PluginManager(self.app, services, trusted_plugins={"sftp-manager"},
                                csrf_protector=self.csrf)
        manager.discover((PluginSource(
            PluginManifest("sftp-manager", "0.2.5", "sftp_manager:create_plugin",
                           CORE_API_VERSION, CORE_API_VERSION),
            lambda: SftpManagerPlugin(), port_keys=("sftp-manager",)),))
        manager.activate({"sftp-manager"})
        self.manager = manager
        self.client = self.app.test_client()
        with self.client.session_transaction() as state:
            state["subject"] = "user-1"
            state["account_id"] = "client-1"
            state["role"] = "user"
            state["_core_csrf_token"] = "x" * 44

    def current_identity(self):
        if not session.get("subject"):
            return None
        return CoreIdentity(session["subject"], session.get("account_id"),
                            session.get("role", "user"), True)

    def test_core_policy_and_csrf_are_enforced_before_plugin_route(self):
        denied = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
            "label": "test", "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(denied.status_code, 400)
        self.assertEqual(self.agent.calls, [])
        allowed = self.client.post("/sftp-manager/hostings/hosting-1/accesses",
            headers={"X-CSRF-Token": "x" * 44}, json={"label": "test",
                "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(allowed.status_code, 201, allowed.get_data(as_text=True))
        self.assertEqual(self.agent.calls[0][0], "create")

    def test_plugin_rejects_unresolved_or_foreign_hosting_after_core_authentication(self):
        response = self.client.post("/sftp-manager/hostings/foreign/accesses",
            headers={"X-CSRF-Token": "x" * 44}, json={"label": "test",
                "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.agent.calls, [])

    def test_demo6_plugin_scope_works_when_core_has_no_hosting_context(self):
        account = "demo6-test-account"
        settings = {
            "sftp-manager.dev_demo6_enabled": True,
            "sftp-manager.dev_demo6_account_id": account,
            "sftp-manager.dev_demo6_host_key_fingerprint": "SHA256:" + "B" * 43,
        }
        services = CoreServices(
            identity=self, authorization=self.authorization, audit=self.audit,
            delegation=self.delegation, client_context=lambda: None,
            hosting_context=lambda _hosting_ref: None, plugin_ports={},
        )
        app = Flask("demo6-core-guard-without-hosting-context")
        app.secret_key = "synthetic-demo6-core-guard-test"
        app.config.update(TESTING=True)
        csrf = SessionCSRF()
        app.jinja_env.globals["core_csrf_token"] = csrf.token

        class ConfiguredPlugin(SftpManagerPlugin):
            def register(self, context):
                context.settings = SimpleNamespace(get=settings.get)
                super().register(context)

        manager = PluginManager(app, services, trusted_plugins={"sftp-manager"},
                                csrf_protector=csrf)
        manager.discover((PluginSource(
            PluginManifest("sftp-manager", "0.2.5", "sftp_manager:create_plugin",
                           CORE_API_VERSION, CORE_API_VERSION),
            ConfiguredPlugin, port_keys=()),))
        manager.activate({"sftp-manager"})
        client = app.test_client()
        with client.session_transaction() as state:
            state.update(subject="admin-1", role="superadmin", account_id=account,
                         _core_csrf_token="x" * 44)

        bundle = {"repository": self.repo, "agent": self.agent,
                  "hosting_resolver": Demo6HostingResolver(account,
                      "SHA256:" + "B" * 43), "clock": Clock()}
        with patch("sftp_manager.dev_demo6.build_demo6_bundle", return_value=bundle):
            plugin = manager._instances["sftp-manager"][0]
            plugin._provided_bundle = None
            detail = client.get("/sftp-manager/hostings/demo6")
            admin = client.get(f"/sftp-manager/admin/{account}/demo6")
            created = client.post("/sftp-manager/hostings/demo6/accesses",
                headers={"X-CSRF-Token": "x" * 44}, json={
                    "label": "demo6 core guard", "public_key": public_key(),
                    "operation_id": str(uuid.uuid4())})
            plugin._manager = None
            revoked = client.post(
                "/sftp-manager/accesses/" + created.get_json()["access"]["id"] + "/revoke",
                headers={"X-CSRF-Token": "x" * 44}, json={
                    "operation_id": str(uuid.uuid4())})

        self.assertEqual(detail.status_code, 200, detail.get_data(as_text=True))
        self.assertEqual(admin.status_code, 200, admin.get_data(as_text=True))
        self.assertEqual(created.status_code, 201, created.get_data(as_text=True))
        self.assertEqual(self.agent.calls[-2][1:3],
                         ("sharedhost-demo6-dev", "demo6-dev"))
        self.assertEqual(revoked.status_code, 200, revoked.get_data(as_text=True))
        self.assertEqual(self.agent.calls[-1][0], "revoke")
        self.assertTrue(all("hosting_id" not in rule.arguments
            for rule in app.url_map.iter_rules()
            if rule.endpoint in {"sftp_manager.hosting_detail",
                                 "sftp_manager.create_access",
                                 "sftp_manager.admin_accesses",
                                 "sftp_manager.admin_agent_status"}))

    def test_plugin_source_receives_only_explicit_capability_bundle(self):
        source = self.manager.sources["sftp-manager"]
        self.assertEqual(source.port_keys, ("sftp-manager",))
        self.assertEqual(self.manager.states["sftp-manager"], "enabled")

    def test_blueprint_root_works_with_verified_importer_without_module_file(self):
        app = Flask("sftp-manager-verified-import")
        manager = PluginManager(app, self.manager.services,
            trusted_plugins={"sftp-manager"}, csrf_protector=SessionCSRF())
        manager.discover((PluginSource(
            PluginManifest("sftp-manager", "0.2.3", "sftp_manager:create_plugin",
                           CORE_API_VERSION, CORE_API_VERSION),
            lambda: SftpManagerPlugin(), port_keys=("sftp-manager",)),))
        with patch.object(plugin_module, "__file__", None):
            self.assertEqual(manager.activate({"sftp-manager"}),
                             {"sftp-manager": "enabled"})
        blueprint = app.blueprints["sftp_manager"]
        self.assertEqual(Path(blueprint.root_path),
                         Path(plugin_module.__spec__.origin).resolve().parent)
        manifest = json.loads((Path(__file__).parents[1] / "sftp_manager" / "manifest.json").read_text())
        self.assertEqual(manager.menus[0]["permission"],
                         manifest["navigation"][0]["permission"])

    def test_dashboard_templates_render_bilingual_inventory_and_ed25519_form(self):
        index = self.client.get("/sftp-manager/?lang=en")
        detail = self.client.get("/sftp-manager/hostings/hosting-1?lang=pt")
        self.assertEqual(index.status_code, 200)
        self.assertIn(b"SFTP access", index.data)
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"Ed25519", detail.data)
        self.assertIn(b"SHA256:", detail.data)
        self.assertIn(b'name="csrf_token"', detail.data)

    def test_superadmin_admin_inventory_and_agent_status_routes_are_scoped(self):
        with self.client.session_transaction() as state:
            state["role"] = "superadmin"
        view = self.client.get("/sftp-manager/admin/client-1/hosting-1?lang=en")
        state = self.client.get("/sftp-manager/admin/client-1/hosting-1/agent")
        self.assertEqual(view.status_code, 200)
        self.assertIn(b"Managed access", view.data)
        self.assertEqual(state.status_code, 200)
        self.assertEqual(state.get_json()["server_id"], "server-1")

    def test_denied_core_permission_blocks_before_agent_call(self):
        self.authorization.allow = False
        response = self.client.post("/sftp-manager/hostings/hosting-1/accesses",
            headers={"X-CSRF-Token": "x" * 44}, json={"label": "test",
                "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.agent.calls, [])


if __name__ == "__main__":
    unittest.main()
