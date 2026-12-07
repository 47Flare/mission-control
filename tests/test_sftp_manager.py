from __future__ import annotations

import base64
import json
import re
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
from sftp_manager.registry_hosting import RegistryHostingResolver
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

    def list_accesses(self, client_id, hosting_id, limit=100, principal_id=None):
        return tuple(row for row in self.rows.values()
                     if row.client_id == client_id and row.hosting_id == hosting_id
                     and (principal_id is None or row.principal_id == principal_id))[:limit]

    def get_access(self, access_id):
        return self.rows.get(access_id)

    def find_pending_create(self, client_id, hosting_id, principal_id, label, key):
        matches = [row for row in self.rows.values()
                   if row.client_id == client_id and row.hosting_id == hosting_id
                   and row.principal_id == principal_id and row.label == label
                   and row.public_key == key and row.status == "pending"]
        if len(matches) > 1:
            raise RuntimeError("ambiguous pending create")
        return matches[0] if matches else None

    def begin_create(self, access, idempotency_key, max_active_accesses=None):
        if idempotency_key in self.operations:
            return self.rows[self.operations[idempotency_key]]
        if max_active_accesses is not None and sum(
                row.client_id == access.client_id and row.status != "revoked"
                for row in self.rows.values()) >= max_active_accesses:
            raise ValueError("The account has reached its SFTP access limit.")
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

    def set_registry_relation(self, access_id, relation_id):
        self.rows[access_id] = replace(self.rows[access_id], registry_relation_id=relation_id)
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
        return {"reachable": True, "version": "lab",
                "security_policy_ready": True}

    def list_accesses(self, _server_id, _administrative_ref):
        return []


class ResourceRegistry:
    def __init__(self):
        self.resources = {}
        self.calls = []
        self.inventory = {}
        self.relations = {}
        self.current_account = lambda: "client-1"

    def seed_hosting(self, account_id="client-1", hosting_id="hosting-1",
                     server_id="server-resource-1", name="Site A"):
        hosting = SimpleNamespace(id=hosting_id, type="hosting", account_id=account_id,
            status="active", metadata={"name": name, "hosting_type": "website"}, revision=1)
        server = SimpleNamespace(id=server_id, type="server", account_id=account_id,
            status="active", metadata={"name": "Synthetic server"}, revision=1)
        self.inventory[hosting_id] = hosting
        self.inventory[server_id] = server
        self.relations[(server_id, "servers-manager.server.hosts_hosting")] = [hosting]

    def discover(self, resource_type, *, permission, context=None):
        account = getattr(context, "access_account_id", None) or self.current_account()
        self.calls.append(("discover", resource_type, permission, account))
        return tuple(item for item in self.inventory.values()
                     if item.type == resource_type and item.account_id == account)

    def related(self, resource_id, relation_type, *, permission, context=None):
        account = getattr(context, "access_account_id", None) or self.current_account()
        self.calls.append(("related", resource_id, relation_type, permission, account))
        return tuple(self.relations.get((resource_id, relation_type), ()))

    def relate(self, resource_id, relation_type, target_id):
        relation = SimpleNamespace(id=f"relation-{resource_id}-{target_id}")
        self.calls.append(("relate", resource_id, relation_type, target_id))
        return relation

    def unrelate(self, relation_id):
        self.calls.append(("unrelate", relation_id))

    def resolve_service_id(self, service_key, *, permission, context=None):
        self.calls.append(("resolve_service", service_key, permission,
                           getattr(context, "access_account_id", None)))
        return "service-sftp-manager-access"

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

    def get(self, resource_id, *, permission, context=None):
        account = getattr(context, "access_account_id", None) or self.current_account()
        self.calls.append(("get", resource_id, permission, account))
        return next((item for item in (*self.resources.values(), *self.inventory.values())
                     if item.id == resource_id and item.account_id == account), None)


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
        self.assertIn("sftp-manager.access", manifest["services"])
        self.assertEqual(manifest["resource_registry"]["relations"][0]["target_type"], "hosting")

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
        manager = SftpManager(self.repository, self.agent, Clock(), resources=registry,
            service_id_resolver=lambda _account, _permission: "service-sftp-manager-access")
        created = manager.create_access(HOSTING, "Personal laptop", public_key(), str(uuid.uuid4()))
        self.assertEqual(registry.calls[0][0:4],
            ("register", "client-1", "service-sftp-manager-access", "sftp_access"))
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
        manager = SftpManager(self.repository, self.agent, Clock(), resources=registry,
            service_id_resolver=lambda _account, _permission: "service-sftp-manager-access")
        operation_id = str(uuid.uuid4())
        with self.assertRaises(SftpOperationUncertain):
            manager.create_access(HOSTING, "retry", public_key(), operation_id)
        self.assertEqual(len(self.agent.calls), 1)
        reconciled = manager.create_access(HOSTING, "retry", public_key(), operation_id)
        self.assertEqual(reconciled.status, "active")
        self.assertTrue(reconciled.registry_resource_id)
        self.assertEqual(len(self.agent.calls), 1)

    def test_revocation_persists_remote_success_before_registry_cleanup_and_retries(self):
        class UnrelateOnce(ResourceRegistry):
            def __init__(self):
                super().__init__()
                self.fail = True

            def unrelate(self, relation_id):
                if self.fail:
                    self.fail = False
                    raise RuntimeError("synthetic registry outage")
                super().unrelate(relation_id)

        registry = UnrelateOnce()
        manager = SftpManager(self.repository, self.agent, Clock(), resources=registry,
            service_id_resolver=lambda _account, _permission: "service-sftp-manager-access")
        access = manager.create_access(HOSTING, "retry revoke", public_key(), str(uuid.uuid4()))
        with self.assertRaises(SftpOperationUncertain):
            manager.revoke_access(HOSTING, access, str(uuid.uuid4()))
        revoked = self.repository.get_access(access.access_id)
        self.assertEqual(revoked.status, "revoked")
        manager.revoke_access(HOSTING, revoked, str(uuid.uuid4()))
        self.assertIn(("invalidate", access.registry_resource_id, access.registry_revision),
                      registry.calls)

    def test_listing_reconciles_registry_relation_for_preexisting_access(self):
        registry = ResourceRegistry()
        manager = SftpManager(self.repository, self.agent, Clock(), resources=registry,
            service_id_resolver=lambda _account, _permission: "service-sftp-manager-access")
        access = manager.create_access(HOSTING, "legacy relation", public_key(), str(uuid.uuid4()))
        self.repository.rows[access.access_id] = replace(access, registry_relation_id=None)
        listed = manager.list_accesses(HOSTING)
        self.assertTrue(listed[0].registry_relation_id)
        self.assertTrue(any(call[0] == "relate" for call in registry.calls))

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
        with self.assertRaises(SftpHostingUnavailable) as caught:
            self.manager.create_access(HOSTING, "test", public_key(), str(uuid.uuid4()))
        self.assertEqual(caught.exception.code, "agent_policy_not_ready")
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

    def test_create_retry_recovers_exact_pending_operation_after_audit_failure(self):
        class RejectingAudit:
            def emit(self, *_args, **_kwargs):
                raise ValueError("audit metadata rejected")

        original_operation = str(uuid.uuid4())
        manager = SftpManager(self.repository, self.agent, Clock())
        manager.audit = RejectingAudit()
        with self.assertRaises(ValueError):
            manager.create_access(HOSTING, "same request", public_key(),
                                  original_operation, principal_id="owner-a")

        pending = next(iter(self.repository.rows.values()))
        self.assertEqual(pending.status, "pending")
        self.assertEqual(self.agent.calls, [])

        manager.audit = None
        resumed = manager.create_access(HOSTING, "same request", public_key(),
            str(uuid.uuid4()), principal_id="owner-a", max_active_accesses=1)
        self.assertEqual(resumed.access_id, pending.access_id)
        self.assertEqual(resumed.operation_id, original_operation)
        self.assertEqual(resumed.status, "active")
        self.assertEqual(len(self.repository.rows), 1)
        self.assertEqual(self.agent.calls[0][4], original_operation)

    def test_pending_create_recovery_requires_exact_principal_label_and_key(self):
        operation = str(uuid.uuid4())
        self.manager.audit = type("RejectingAudit", (), {
            "emit": lambda *_args, **_kwargs: (_ for _ in ()).throw(ValueError("rejected"))
        })()
        with self.assertRaises(ValueError):
            self.manager.create_access(HOSTING, "same request", public_key(),
                operation, principal_id="owner-a")
        self.manager.audit = None
        with self.assertRaises(ValueError):
            self.manager.create_access(HOSTING, "different label", public_key(),
                str(uuid.uuid4()), principal_id="owner-a", max_active_accesses=1)
        with self.assertRaises(ValueError):
            self.manager.create_access(HOSTING, "same request", public_key(),
                str(uuid.uuid4()), principal_id="owner-b", max_active_accesses=1)
        self.assertEqual(len(self.repository.rows), 1)
        self.assertEqual(self.agent.calls, [])

    def test_pending_create_recovery_uses_published_host_repository_port(self):
        class HostRepositoryPort:
            def __init__(self, repository):
                self._repository = repository

            def __getattr__(self, name):
                if name == "find_pending_create":
                    raise AttributeError(name)
                return getattr(self._repository, name)

        class RejectingAudit:
            def emit(self, *_args, **_kwargs):
                raise ValueError("audit metadata rejected")

        host_port = HostRepositoryPort(self.repository)
        manager = SftpManager(host_port, self.agent, Clock())
        manager.audit = RejectingAudit()
        original_operation = str(uuid.uuid4())
        with self.assertRaises(ValueError):
            manager.create_access(HOSTING, "host port request", public_key(),
                original_operation, principal_id="owner-a")
        manager.audit = None

        resumed = manager.create_access(HOSTING, "host port request", public_key(),
            str(uuid.uuid4()), principal_id="owner-a", max_active_accesses=1)
        self.assertEqual(resumed.status, "active")
        self.assertEqual(resumed.operation_id, original_operation)
        self.assertEqual(len(self.repository.rows), 1)
        self.assertEqual(self.agent.calls[0][4], original_operation)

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

    def test_sqlite_recovers_exact_pending_create_without_second_quota_slot(self):
        class RejectingAudit:
            def emit(self, *_args, **_kwargs):
                raise ValueError("audit metadata rejected")

        agent = Agent()
        manager = SftpManager(self.repository, agent, Clock())
        manager.audit = RejectingAudit()
        original_operation = str(uuid.uuid4())
        with self.assertRaises(ValueError):
            manager.create_access(HOSTING, "same request", public_key(),
                original_operation, principal_id="owner-a")
        pending = self.repository.list_accesses("client-1", "hosting-1")[0]
        self.assertEqual(pending.status, "pending")
        self.assertEqual(agent.calls, [])

        manager.audit = None
        result = manager.create_access(HOSTING, "same request", public_key(),
            str(uuid.uuid4()), principal_id="owner-a", max_active_accesses=1)
        self.assertEqual(result.access_id, pending.access_id)
        self.assertEqual(result.operation_id, original_operation)
        self.assertEqual(result.status, "active")
        self.assertEqual(len(self.repository.list_accesses("client-1", "hosting-1")), 1)
        self.assertEqual(agent.calls[0][4], original_operation)

    def test_schema_v1_database_migrates_registry_reference_columns(self):
        existing = SftpManager(self.repository, Agent(), Clock()).create_access(
            HOSTING, "pre-upgrade", public_key(), str(uuid.uuid4()))
        with SQLiteAccessRepository(self.path)._connection() as connection:
            connection.execute("ALTER TABLE sftp_accesses DROP COLUMN registry_resource_id")
            connection.execute("ALTER TABLE sftp_accesses DROP COLUMN registry_revision")
            connection.execute("ALTER TABLE sftp_accesses DROP COLUMN principal_id")
            connection.execute("ALTER TABLE sftp_accesses DROP COLUMN registry_relation_id")
            connection.execute("DROP TABLE IF EXISTS sftp_assistant_action_receipts")
            connection.execute("DELETE FROM sftp_schema")
            connection.execute("INSERT INTO sftp_schema(version) VALUES (3)")
        SQLiteAccessRepository(self.path).initialize_schema()
        with SQLiteAccessRepository(self.path)._connection() as connection:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(sftp_accesses)")}
            version = connection.execute("SELECT MAX(version) FROM sftp_schema").fetchone()[0]
            tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("registry_resource_id", columns)
        self.assertIn("registry_revision", columns)
        self.assertIn("principal_id", columns)
        self.assertIn("registry_relation_id", columns)
        self.assertEqual(version, 4)
        self.assertIn("sftp_assistant_action_receipts", tables)
        self.assertEqual(SQLiteAccessRepository(self.path).get_access(existing.access_id).status,
                         "active")

    def test_account_entitlement_limit_is_atomic_across_concurrent_hostings(self):
        def reserve(index):
            record = SftpAccess(access_id=f"quota-{index}", client_id="client-quota",
                hosting_id=f"hosting-quota-{index}", label="quota", username="",
                public_key=public_key(index + 1), fingerprint=f"SHA256:{index}",
                status="pending", created_at=Clock().now().isoformat(),
                principal_id=f"user-{index}", operation_id=str(uuid.uuid4()))
            return self.repository.begin_create(record, record.operation_id,
                                                max_active_accesses=1)

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda index: self._reserve_quota(reserve, index), range(2)))
        self.assertEqual(sum(outcome == "reserved" for outcome in outcomes), 1)
        self.assertEqual(sum(outcome == "limited" for outcome in outcomes), 1)

    @staticmethod
    def _reserve_quota(reserve, index):
        try:
            reserve(index)
            return "reserved"
        except ValueError:
            return "limited"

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
        self.denied = set()

    def authorize(self, request):
        self.decisions.append(request)
        return AuthorizationDecision(self.allow and request.permission not in self.denied,
                                     delegation_id="delegation-1")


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
        self.logs = []

    def emit(self, event, fields):
        self.events.append((event, fields))

    def emit_log(self, event, fields):
        self.logs.append((event, fields))
        return True


class Resolver:
    def list_authorized(self, _identity, _client_id, _permission):
        return [HOSTING]

    def list_for_admin(self):
        return [HOSTING]

    def resolve(self, client_id, hosting_id):
        if client_id == HOSTING.client_id and hosting_id == HOSTING.hosting_id:
            return HOSTING
        return None


class TargetResolver:
    def resolve(self, hosting_id, server_id, account_id):
        if (hosting_id, server_id, account_id) == ("hosting-1", "server-resource-1", "client-1"):
            return {"management_state": "ready", "server_resource_id": server_id,
                "server_id": "server-1", "endpoint": "10.20.0.1", "port": 2222,
                "host_key_fingerprint": "SHA256:" + "A" * 43,
                "administrative_ref": "hostref-1",
                "capabilities": ["sftp", "public_key_auth", "restricted_account"]}
        if (hosting_id, server_id, account_id) == ("hosting-2", "server-resource-2", "client-2"):
            return {"management_state": "ready", "server_resource_id": server_id,
                "server_id": "server-2", "endpoint": "10.20.0.2", "port": 2222,
                "host_key_fingerprint": "SHA256:" + "B" * 43,
                "administrative_ref": "hostref-2",
                "capabilities": ["sftp", "public_key_auth", "restricted_account"]}
        return None


class Entitlements:
    def __init__(self, max_accesses=4):
        self.max_accesses = max_accesses
        self.calls = []

    def limits_for_service(self, service_key, *, permission, context=None):
        self.calls.append((service_key, permission,
                           getattr(context, "access_account_id", None)))
        return {"max_accesses": {"value": self.max_accesses, "unit": "count"}}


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
        self.active_account = {"id": "client-1", "subject": "user-1", "role": "user"}
        self.registry = ResourceRegistry()
        self.registry.current_account = lambda: self.active_account["id"]
        self.registry.seed_hosting("client-1", "hosting-1", "server-resource-1", "Site A")
        self.registry.seed_hosting("client-2", "hosting-2", "server-resource-2", "Site B")
        self.entitlements = Entitlements()
        self.account_directory = SimpleNamespace(list_active=lambda: (
            SimpleNamespace(id="client-1", name="Client One"),
            SimpleNamespace(id="client-2", name="Client Two")))
        account_context = lambda account_id: (SimpleNamespace(access_account_id=account_id)
            if account_id in {"client-1", "client-2"} else None)
        self.services = SimpleNamespace(
            identity=SimpleNamespace(current_identity=lambda: SimpleNamespace(
                subject_id=self.active_account["subject"], account_id=self.active_account["id"],
                role=self.active_account["role"], authenticated=True)),
            authorization=self.auth, audit=self.audit, resources=self.registry,
            client_context=lambda: SimpleNamespace(owner_account_id=self.active_account["id"],
                access_account_id=self.active_account["id"], delegated=True,
                delegation_id="delegation-1"),
            hosting_context=lambda hosting_id: (SimpleNamespace(hosting_id=hosting_id,
                owner_account_id="client-1") if hosting_id == "hosting-1" else None),
            delegation=self.delegation,
        )
        self.app = Flask(__name__)
        self.app.secret_key = "test-only-secret"
        self.app.jinja_env.globals["core_csrf_token"] = lambda: "x" * 44
        context = PluginContext(self.app, self.services, {
            "sftp-manager": {"hosting_target_resolver": TargetResolver(),
                "repository": self.repo, "agent": self.agent, "clock": Clock()},
            "core.service_entitlements": self.entitlements,
            "core.account_context": account_context,
            "core.account_directory": self.account_directory})
        self.plugin = SftpManagerPlugin()
        self.plugin.register(context)
        self.client = self.app.test_client()

    def test_create_revalidates_scope_and_delegation_before_agent_call(self):
        response = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
            "label": "editor", "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 201, response.get_json())
        self.assertEqual(self.auth.decisions[-1].permission, "sftp-manager:create")
        self.assertEqual(self.auth.decisions[-1].resource_id, "hosting-1")
        self.assertEqual(self.delegation.checked,
            ["delegation-1", "delegation-1", "delegation-1", "delegation-1"])
        body = response.get_json()
        self.assertNotIn("public_key", body["access"])
        self.assertNotIn("private_key", repr(body).lower())

    def test_create_form_has_server_generated_idempotency_key(self):
        response = self.client.get("/sftp-manager/hostings/hosting-1")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        match = re.search(r'name="operation_id" value="([0-9a-f-]{36})"', html)
        self.assertIsNotNone(match, html)
        self.assertEqual(str(uuid.UUID(match.group(1))), match.group(1))

    def test_plugin_uses_context_resources_to_register_access_reference(self):
        registry = self.registry
        app = Flask("resource-registry")
        app.secret_key = "test-only-secret"
        context = PluginContext(app, self.services, {
            "sftp-manager": {"hosting_target_resolver": TargetResolver(),
                "repository": self.repo, "agent": self.agent, "clock": Clock()},
            "core.service_entitlements": self.entitlements})
        plugin = SftpManagerPlugin()
        plugin.register(context)
        response = app.test_client().post("/sftp-manager/hostings/hosting-1/accesses",
            json={"label": "registry test", "public_key": public_key(),
                  "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        self.assertTrue(any(call[0:3] == ("resolve_service", "sftp-manager.access",
                                           "sftp-manager:create")
                            for call in registry.calls))
        self.assertIn(("relate", "resource-" + next(iter(self.repo.rows)),
            "sftp-manager.access.on_hosting", "hosting-1"), registry.calls)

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

    def test_registry_two_accounts_and_users_are_isolated_end_to_end(self):
        first = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
            "label": "user one", "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(first.status_code, 201, first.get_data(as_text=True))
        self.active_account.update(id="client-2", subject="user-2")
        second = self.client.post("/sftp-manager/hostings/hosting-2/accesses", json={
            "label": "user two", "public_key": public_key(8), "operation_id": str(uuid.uuid4())})
        self.assertEqual(second.status_code, 201, second.get_data(as_text=True))
        cross_hosting = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
            "label": "cross account", "public_key": public_key(9),
            "operation_id": str(uuid.uuid4())})
        self.assertEqual(cross_hosting.status_code, 404)
        cross_revoke = self.client.post(
            "/sftp-manager/accesses/" + first.get_json()["access"]["id"] + "/revoke",
            json={"operation_id": str(uuid.uuid4())})
        self.assertEqual(cross_revoke.status_code, 404)
        self.assertEqual([call[1] for call in self.agent.calls if call[0] == "create"],
                         ["server-1", "server-2"])

    def test_superadmin_selects_validated_account_and_manages_its_hosting(self):
        self.active_account.update(subject="admin-1", role="superadmin")
        picker = self.client.get("/sftp-manager/")
        self.assertEqual(picker.status_code, 200)
        self.assertIn(b"Client Two", picker.data)
        self.assertIn(b"account_id=client-2", picker.data)

        inventory = self.client.get("/sftp-manager/?account_id=client-2")
        self.assertEqual(inventory.status_code, 200, inventory.get_data(as_text=True))
        self.assertIn(b"Site B", inventory.data)
        self.assertNotIn(b"Site A", inventory.data)
        detail = self.client.get("/sftp-manager/hostings/hosting-2?account_id=client-2")
        self.assertEqual(detail.status_code, 200, detail.get_data(as_text=True))

        created = self.client.post(
            "/sftp-manager/hostings/hosting-2/accesses?account_id=client-2", json={
                "label": "admin-managed", "public_key": public_key(10),
                "operation_id": str(uuid.uuid4())})
        self.assertEqual(created.status_code, 201, created.get_data(as_text=True))
        self.assertEqual(self.agent.calls[-1][1:3], ("server-2", "hostref-2"))
        self.assertTrue(any(call[0] == "get" and call[-1] == "client-2"
                            for call in self.registry.calls))
        self.assertIn(("sftp-manager.access", "sftp-manager:create", "client-2"),
                      self.entitlements.calls)

        revoked = self.client.post(
            "/sftp-manager/accesses/" + created.get_json()["access"]["id"] + "/revoke",
            json={"operation_id": str(uuid.uuid4())})
        self.assertEqual(revoked.status_code, 200, revoked.get_data(as_text=True))
        self.assertEqual(self.agent.calls[-1][0:3],
                         ("revoke", "server-2", created.get_json()["access"]["id"]))

    def test_superadmin_cannot_select_unknown_account(self):
        self.active_account.update(subject="admin-1", role="superadmin")
        response = self.client.get("/sftp-manager/?account_id=not-a-real-account")
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(b"Site A", response.data)
        self.assertNotIn(b"Site B", response.data)

    def test_registry_hosting_without_host_approved_target_is_read_only(self):
        resolver = RegistryHostingResolver(self.registry, None, self.services.client_context)
        visible = resolver.list_authorized(None, "client-1", "sftp-manager:view")
        self.assertEqual([hosting.hosting_id for hosting in visible], ["hosting-1"])
        self.assertEqual(visible[0].management_state, "not_configured")
        with self.assertRaises(SftpHostingUnavailable):
            self.plugin._manager.create_access(visible[0], "blocked", public_key(),
                                               str(uuid.uuid4()))
        self.assertEqual(self.agent.calls, [])

    def test_non_admin_user_can_only_revoke_own_access_and_audit_records_actor(self):
        created = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
            "label": "owned", "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(created.status_code, 201)
        access_id = created.get_json()["access"]["id"]
        record = self.repo.get_access(access_id)
        self.assertEqual(record.principal_id, "user-1")
        event, fields = next((event, fields) for event, fields in self.audit.events
                             if event == "access_created")
        self.assertEqual(set(fields), {"category", "result", "severity", "metadata"})
        self.assertEqual(fields["category"], "operations")
        self.assertEqual(fields["result"], "created")
        self.assertEqual(fields["metadata"]["resource_type"], "sftp_access")
        self.assertRegex(fields["metadata"]["resource_hash"], r"^[0-9a-f]{24}$")
        self.assertNotIn("user-1", repr(fields))
        self.assertNotIn("client-1", repr(fields))

    def test_service_entitlement_limit_is_checked_before_remote_effect(self):
        self.entitlements.max_accesses = 0
        response = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
            "label": "over quota", "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "access_limit_reached")
        self.assertEqual(self.agent.calls, [])
        self.assertEqual(self.entitlements.calls[-1][0:2],
                         ("sftp-manager.access", "sftp-manager:create"))

    def test_unexpected_create_failure_logs_only_sanitized_stage_and_type(self):
        sensitive_marker = "ssh-ed25519-private-payload-must-not-be-logged"

        def fail_reservation(*_args, **_kwargs):
            raise RuntimeError(sensitive_marker)

        self.repo.begin_create = fail_reservation
        with self.assertLogs("sftp_manager.plugin", level="WARNING") as captured:
            response = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
                "label": "diagnostic", "public_key": public_key(),
                "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 503)
        output = "\n".join(captured.output)
        self.assertIn("stage=repository_reserve", output)
        self.assertIn("error_type=RuntimeError", output)
        self.assertNotIn(sensitive_marker, output)
        self.assertEqual(self.agent.calls, [])
        self.assertEqual(self.audit.logs[0][0], "create_failed")
        log_fields = self.audit.logs[0][1]
        self.assertEqual(log_fields["metadata"]["state"], "repository_reserve")
        self.assertEqual(log_fields["metadata"]["status_code"], 503)
        self.assertNotIn(sensitive_marker, repr(log_fields))

    def test_agent_preflight_diagnostic_logs_only_allowlisted_reason_code(self):
        self.agent.capabilities = lambda _server: {
            "public_key_auth_only": True, "restricted_sftp": False,
            "internal_sftp": False, "chroot": False, "force_command": False,
            "shell": False, "password_auth": False, "port_forwarding": False,
            "operations": []}
        response = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
            "label": "diagnostic", "public_key": public_key(),
            "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.get_json()["error"], "hosting_unavailable")
        event, fields = self.audit.logs[-1]
        self.assertEqual(event, "create_failed")
        self.assertEqual(fields["metadata"]["state"], "agent_capabilities")
        self.assertEqual(fields["reason_code"], "agent_policy_not_ready")
        self.assertNotIn("hosting-1", repr(fields))
        self.assertNotIn("client-1", repr(fields))
        self.assertNotIn(public_key(), repr(fields))

    def test_invalid_service_limit_has_a_stable_sanitized_diagnostic_code(self):
        self.entitlements.limits_for_service = lambda *_args, **_kwargs: {
            "max_accesses": {"value": "invalid", "unit": "count"}}
        with self.assertLogs("sftp_manager.plugin", level="WARNING") as captured:
            response = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
                "label": "diagnostic", "public_key": public_key(),
                "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 503)
        output = "\n".join(captured.output)
        self.assertIn("stage=entitlement_lookup", output)
        self.assertIn("error_code=max_accesses_invalid", output)
        self.assertEqual(self.agent.calls, [])

    def test_core_entitlement_denial_code_is_allowlisted_in_diagnostics(self):
        denied = type("ServiceEntitlementsDenied", (PermissionError,), {})
        self.entitlements.limits_for_service = lambda *_args, **_kwargs: (_ for _ in ()).throw(
            denied("service_not_active"))
        with self.assertLogs("sftp_manager.plugin", level="WARNING") as captured:
            response = self.client.post("/sftp-manager/hostings/hosting-1/accesses", json={
                "label": "diagnostic", "public_key": public_key(),
                "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 503)
        output = "\n".join(captured.output)
        self.assertIn("stage=entitlement_lookup", output)
        self.assertIn("error_code=service_not_active", output)
        self.assertNotIn("PermissionError", output)
        self.assertEqual(self.agent.calls, [])

    def test_html_errors_are_localized_and_do_not_render_raw_json(self):
        response = self.client.get("/sftp-manager/hostings/foreign")
        self.assertEqual(response.status_code, 404)
        self.assertIn("text/html", response.content_type)
        self.assertIn("não pertence", response.get_data(as_text=True).lower())

    def test_missing_integration_fails_closed_without_breaking_plugin_registration(self):
        app = Flask("unconfigured")
        context = PluginContext(app, self.services, {
            "core.service_entitlements": self.entitlements,
            "core.account_context": lambda account_id: SimpleNamespace(access_account_id=account_id)})
        plugin = SftpManagerPlugin()
        plugin.register(context)
        response = app.test_client().get("/sftp-manager/")
        self.assertEqual(response.status_code, 503)
        self.assertIn("text/html", response.content_type)
        self.assertIn("não está configurada", response.get_data(as_text=True))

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
        context = PluginContext(app, self.services, {
            "core.service_entitlements": self.entitlements,
            "core.account_context": lambda account_id: SimpleNamespace(access_account_id=account_id)})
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
        self.registry = ResourceRegistry()
        self.registry.seed_hosting()
        self.entitlements = Entitlements()
        self.target_resolver = TargetResolver()
        services = CoreServices(
            identity=self,
            authorization=self.authorization,
            audit=self.audit,
            delegation=self.delegation,
            client_context=lambda: ClientContext("client-1", "client-1", True),
            hosting_context=lambda hosting_id: (HostingContext(hosting_id, "client-1")
                if hosting_id == "hosting-1" else None),
            plugin_ports={"sftp-manager": {"hosting_target_resolver": self.target_resolver,
                "repository": self.repo, "agent": self.agent, "clock": Clock()},
                "core.service_entitlements": self.entitlements,
                "core.account_context": lambda account_id: (SimpleNamespace(
                    access_account_id=account_id) if account_id == "client-1" else None),
                "core.account_directory": SimpleNamespace(list_active=lambda: (
                    SimpleNamespace(id="client-1", name="Client One"),))},
        )
        self.app = Flask("sftp-manager-core-test")
        self.app.secret_key = "synthetic-sftp-manager-core-test-key"
        self.app.config.update(TESTING=True)
        self.csrf = SessionCSRF()
        self.app.jinja_env.globals["core_csrf_token"] = self.csrf.token
        manager = PluginManager(self.app, services, trusted_plugins={"sftp-manager"},
                                csrf_protector=self.csrf)
        class RegistryAwarePlugin(SftpManagerPlugin):
            def register(plugin_self, context):
                context.resources = self.registry
                super().register(context)

        manager.discover((PluginSource(
            PluginManifest("sftp-manager", "0.3.0", "sftp_manager:create_plugin",
                           CORE_API_VERSION, CORE_API_VERSION),
            RegistryAwarePlugin, port_keys=("sftp-manager", "core.service_entitlements",
                "core.account_context", "core.account_directory")),))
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
            hosting_context=lambda _hosting_ref: None,
            plugin_ports={"core.service_entitlements": self.entitlements,
                "core.account_context": lambda account_id: SimpleNamespace(access_account_id=account_id)},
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
            PluginManifest("sftp-manager", "0.3.0", "sftp_manager:create_plugin",
                           CORE_API_VERSION, CORE_API_VERSION),
            ConfiguredPlugin, port_keys=("core.service_entitlements", "core.account_context")),))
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
            admin = client.get("/sftp-manager/hostings/demo6/admin")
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
        self.assertEqual(source.port_keys, ("sftp-manager", "core.service_entitlements",
            "core.account_context", "core.account_directory"))
        self.assertEqual(self.manager.states["sftp-manager"], "enabled")
        menu = next(item for item in self.manager.menus
                    if item["key"] == "sftp-manager.home")
        self.assertEqual(menu["permission"], "sftp-manager:view")
        self.assertEqual(menu["endpoint"], "sftp_manager.index")

    def test_blueprint_root_works_with_verified_importer_without_module_file(self):
        app = Flask("sftp-manager-verified-import")
        manager = PluginManager(app, self.manager.services,
            trusted_plugins={"sftp-manager"}, csrf_protector=SessionCSRF())
        manager.discover((PluginSource(
            PluginManifest("sftp-manager", "0.3.0", "sftp_manager:create_plugin",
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
        view = self.client.get("/sftp-manager/hostings/hosting-1/admin?lang=en&account_id=client-1")
        state = self.client.get("/sftp-manager/hostings/hosting-1/agent?account_id=client-1")
        self.assertEqual(view.status_code, 200)
        self.assertIn(b"Managed access", view.data)
        self.assertEqual(state.status_code, 200)
        self.assertEqual(state.get_json()["server_id"], "server-1")
        self.assertTrue(state.get_json()["security_policy_ready"])

    def test_denied_core_permission_blocks_before_agent_call(self):
        self.authorization.allow = False
        response = self.client.post("/sftp-manager/hostings/hosting-1/accesses",
            headers={"X-CSRF-Token": "x" * 44}, json={"label": "test",
                "public_key": public_key(), "operation_id": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.agent.calls, [])


if __name__ == "__main__":
    unittest.main()
