from concurrent.futures import ThreadPoolExecutor
import dataclasses
import hashlib
import json
import sqlite3
import shutil
import tempfile
from pathlib import Path
import unittest
from uuid import uuid4

from core.contracts import (AuthorizationDecision, AuthorizationRequest,
                            ClientContext, CoreServices, Identity)
from core.plugin_registry import (PluginManifestError, manifest_from_mapping)
from core.plugins import PluginContext, PluginManager, PluginSource
from core.resource_registry import (ResourceRegistryConflict, ResourceRegistryError,
                                    ResourceRegistryDenied,
                                    ResourceAccountEdgeHandoff,
                                    ResourceAccountEdgeTarget,
                                    SQLiteResourceRegistry)
from core.authorization_coordinator import CoreAuthorizationCoordinator
from core.application_gateway_resource_resolver import (
    HostResourceMetadataResolver, ResourceMetadataScope)
from core.csrf import SessionCSRF
from flask import Flask


def manifest(name, *, permissions=(), services=(), resource_types=(), relations=()):
    return manifest_from_mapping({
        "name": name, "version": "1.0.0",
        "entrypoint": f"{name.replace('-', '_')}:create_plugin",
        "api_min": "1.1.0", "api_max": "1.1.0", "dependencies": [],
        "permissions": list(permissions),
        "services": list(services),
        "resource_registry": {"version": 1, "types": list(resource_types),
                              "relations": list(relations)},
    })


class IdentityStub:
    def __init__(self):
        self.account = "acct_a"
        self.role = "client"

    def current_identity(self):
        if self.role == "superadmin":
            return Identity("synthetic-admin", None, "superadmin")
        return Identity("user_a", self.account, "client")


class AuthorizationStub:
    def __init__(self):
        self.grants = set()
        self.deny_accounts = set()
        self.requests = []

    def authorize(self, request):
        self.requests.append(request)
        account = request.client.access_account_id if request.client else None
        key = (account, request.permission, request.resource_id)
        allowed = (account not in self.deny_accounts
                   and (key in self.grants
                        or (account, request.permission, "*") in self.grants))
        return AuthorizationDecision(allowed, "allowed" if allowed else "denied")


class ResourceRegistryTests(unittest.TestCase):
    def setUp(self):
        test_data = Path(__file__).resolve().parents[1] / "devdata"
        test_data.mkdir(exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="resource-registry-test-", dir=test_data))
        self.identity = IdentityStub()
        self.auth = AuthorizationStub()
        self.active = {name: True for name in ("core", "filer", "domainer", "sql-eler", "maily",
                                               "servers-manager")}
        self.active_accounts = {"acct_a", "acct_b"}
        self.service_map = {}
        self.account_context_resolver = self.resolve_admin_context
        self.services = {"acct_a": [], "acct_b": []}
        self.core_servers = {
            "acct_a": [{"id": "srv_a", "account_id": "acct_a", "name": "server-a"}],
            "acct_b": [{"id": "srv_b", "account_id": "acct_b", "name": "server-b"}],
        }
        self.registry = SQLiteResourceRegistry(
            self.tmp / "resource-registry.sqlite3",
            service_is_active=lambda account, service, plugin:
                (service == "core.server_inventory" and plugin == "core"
                 and bool(self.core_servers.get(account)))
                or self.service_map.get((account, service)) == plugin,
            services_for_account=lambda account: tuple(self.services.get(account, ())),
            core_servers_for_account=lambda account: tuple(self.core_servers.get(account, ())))
        self.registry.initialize_schema()
        self.registry.synchronize_lifecycle(self.active)
        self.client_context = lambda: ClientContext(self.identity.account,
                                                    self.identity.account)
        self.filer_manifest = manifest("filer", permissions=("filer:read",),
            resource_types=({"id": "hosting", "version": "1.0.0",
                             "metadata": {"label": "string"}},),
            relations=({"id": "filer.hosting.runs_on", "source_type": "hosting",
                        "target_type": "server"},))
        self.domainer_manifest = manifest("domainer", permissions=("domainer:read",),
            resource_types=({"id": "domain", "version": "1.0.0",
                             "metadata": {"fqdn": "string"}},),
            relations=({"id": "domainer.domain.hosted_on", "source_type": "domain",
                        "target_type": "hosting"},))
        self.sql_manifest = manifest("sql-eler", permissions=("sql-eler:read",),
            resource_types=({"id": "database", "version": "1.0.0",
                             "metadata": {"label": "string"}},))
        self.maily_manifest = manifest("maily", permissions=("maily:read", "email:manage"),
            services=("maily.inventory", "maily.archive"), resource_types=(
                {"id": "domain", "version": "1.0.0", "metadata": {"fqdn": "string"}},))
        self.servers_manifest = manifest("servers-manager", permissions=("servers-manager:view",),
            services=("servers-manager.inventory",), resource_types=(
                {"id": "hosting", "version": "1.0.0", "metadata": {"label": "string"}},
                {"id": "site", "version": "1.0.0", "metadata": {"label": "string"}},
                {"id": "database", "version": "1.0.0", "metadata": {"label": "string"}}))
        self.views = {
            "filer": self.view("filer", self.filer_manifest,
                               readable=("hosting", "server", "domain"),
                               relations=("filer.hosting.runs_on", "domainer.domain.hosted_on")),
            "domainer": self.view("domainer", self.domainer_manifest,
                                  readable=("domain", "hosting"),
                                  relations=("domainer.domain.hosted_on",)),
            "sql-eler": self.view("sql-eler", self.sql_manifest,
                                   readable=("database", "server")),
            "maily": self.view("maily", self.maily_manifest,
                               readable=("domain",)),
            "servers-manager": self.view("servers-manager", self.servers_manifest,
                readable=("hosting", "site", "database")),
        }
        for account in ("acct_a", "acct_b"):
            for plugin in ("filer", "domainer", "sql-eler", "maily", "servers-manager"):
                service = f"{plugin}-{account}"
                self.service_map[(account, service)] = plugin
                self.services[account].append({
                    "id": service, "name": plugin, "service_type": plugin,
                    "status": "active", "catalog_status": "active",
                    "plugin_id": plugin, "catalog_service_id": service,
                    "service_key": plugin + ".inventory",
                })

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def view(self, plugin, plugin_manifest, readable=(), relations=()):
        return self.registry.for_plugin(
            plugin, plugin_manifest, readable_types=tuple(readable),
            readable_relations=tuple(relations), identity=self.identity,
            client_context=self.client_context, authorization=self.auth,
            account_context_resolver=self.account_context_resolver,
            active_plugin=lambda name: self.active.get(name) is True)

    def register(self, plugin, account, type_, ref, metadata):
        service = f"{plugin}-{account}"
        previous = self.identity.account
        self.identity.account = account
        try:
            return self.views[plugin].register(account, service, type_, ref, metadata)
        finally:
            self.identity.account = previous

    def allow(self, account, permission, *resources):
        for resource in resources or ("*",):
            self.auth.grants.add((account, permission, resource))

    def resolve_admin_context(self, account_id):
        identity = self.identity.current_identity()
        if (identity.role != "superadmin" or account_id not in self.active_accounts):
            return None
        context = ClientContext(account_id, account_id, delegated=True)
        decision = self.auth.authorize(AuthorizationRequest(
            identity=identity, permission="admin:accounts:view", client=context,
            resource_id=account_id, resource_type="account"))
        return context if decision.allowed is True else None

    def test_own_service_resolution_is_scoped_to_selected_client_account(self):
        self.allow("acct_a", "maily:read")
        services = self.views["maily"].own_services(permission="maily:read")
        self.assertEqual([row["id"] for row in services], ["maily-acct_a"])
        with self.assertRaises(ResourceRegistryDenied):
            self.views["maily"].own_services(
                permission="maily:read", context=ClientContext("acct_b", "acct_b"))

    def test_declared_service_key_resolves_only_to_active_owned_association(self):
        self.allow("acct_a", "maily:read")
        self.assertEqual(self.views["maily"].resolve_service_id(
            "maily.inventory", permission="maily:read"), "maily-acct_a")
        self.assertIsNone(self.views["maily"].resolve_service_id(
            "maily.archive", permission="maily:read"))
        with self.assertRaises(ResourceRegistryDenied):
            self.views["maily"].resolve_service_id("other.inventory",
                                                   permission="maily:read")

    def test_superadmin_service_resolution_requires_host_resolved_account_context(self):
        self.identity.role = "superadmin"
        self.allow("acct_b", "admin:accounts:view", "acct_b")
        context = self.account_context_resolver("acct_b")
        services = self.views["maily"].own_services(
            context=context)
        self.assertEqual([row["id"] for row in services], ["maily-acct_b"])
        with self.assertRaises(ResourceRegistryDenied):
            self.views["maily"].own_services(
                permission="not-used", context=ClientContext("acct_a", "acct_a", True))

    def test_superadmin_admin_registration_is_authorized_scoped_and_audited(self):
        self.identity.role = "superadmin"
        for account in ("acct_a", "acct_b"):
            self.allow(account, "admin:accounts:view", account)
            self.allow(account, "email:manage", account)
        context_a = self.account_context_resolver("acct_a")
        context_b = self.account_context_resolver("acct_b")
        resource_a = self.views["maily"].register_admin(
            "acct_a", "maily-acct_a", "domain", "shared.example",
            {"fqdn": "shared.example"}, permission="email:manage", context=context_a)
        resource_b = self.views["maily"].register_admin(
            "acct_b", "maily-acct_b", "domain", "shared.example",
            {"fqdn": "shared.example"}, permission="email:manage", context=context_b)
        self.assertNotEqual(resource_a.id, resource_b.id)
        self.assertEqual((resource_a.account_id, resource_b.account_id), ("acct_a", "acct_b"))
        replay = self.views["maily"].register_admin(
            "acct_b", "maily-acct_b", "domain", "shared.example",
            {"fqdn": "shared.example"}, permission="email:manage", context=context_b)
        self.assertEqual(replay.id, resource_b.id)
        events = self.registry._connect()
        try:
            audit = events.execute(
                "SELECT account_id,event FROM core_resource_audit "
                "WHERE actor_plugin='maily' ORDER BY id").fetchall()
        finally:
            events.close()
        self.assertEqual([(row[0], row[1]) for row in audit], [
            ("acct_a", "resource.admin_registered"),
            ("acct_b", "resource.admin_registered"),
            ("acct_b", "resource.admin_validated"),
        ])

    def test_admin_registration_rejects_missing_or_foreign_context_and_permission(self):
        self.identity.role = "superadmin"
        self.allow("acct_a", "admin:accounts:view", "acct_a")
        self.allow("acct_b", "admin:accounts:view", "acct_b")
        self.allow("acct_a", "email:manage", "acct_a")
        valid = self.account_context_resolver("acct_a")
        with self.assertRaises(ResourceRegistryDenied):
            self.views["maily"].register_admin(
                "acct_b", "maily-acct_b", "domain", "foreign.example",
                {"fqdn": "foreign.example"}, permission="email:manage", context=valid)
        with self.assertRaises(ResourceRegistryDenied):
            self.views["maily"].register_admin(
                "acct_b", "maily-acct_b", "domain", "forged.example",
                {"fqdn": "forged.example"}, permission="email:manage",
                context=ClientContext("acct_b", "acct_b", delegated=True))
        with self.assertRaises(ResourceRegistryDenied):
            self.views["maily"].register_admin(
                "acct_b", "maily-acct_b", "domain", "denied.example",
                {"fqdn": "denied.example"}, permission="email:manage",
                context=self.account_context_resolver("acct_b"))

    def test_client_cannot_use_admin_registration_path(self):
        self.allow("acct_a", "email:manage", "acct_a")
        with self.assertRaises(ResourceRegistryDenied):
            self.views["maily"].register_admin(
                "acct_a", "maily-acct_a", "domain", "client.example",
                {"fqdn": "client.example"}, permission="email:manage",
                context=ClientContext("acct_a", "acct_a"))

    def test_superadmin_admin_invalidation_is_scoped_and_audited(self):
        self.identity.role = "superadmin"
        self.allow("acct_a", "admin:accounts:view", "acct_a")
        self.allow("acct_a", "email:manage", "acct_a")
        context = self.account_context_resolver("acct_a")
        resource = self.views["maily"].register_admin(
            "acct_a", "maily-acct_a", "domain", "revoke.example",
            {"fqdn": "revoke.example"}, permission="email:manage", context=context)
        revoked = self.views["maily"].invalidate_admin(
            resource.id, expected_revision=resource.revision,
            permission="email:manage", context=context)
        self.assertEqual(revoked.status, "revoked")
        replay = self.views["maily"].invalidate_admin(
            resource.id, expected_revision=revoked.revision,
            permission="email:manage", context=context)
        self.assertEqual(replay.status, "revoked")
        with self.assertRaises(ResourceRegistryConflict):
            self.views["maily"].invalidate_admin(
                resource.id, expected_revision=resource.revision,
                permission="email:manage", context=context)
        with self.assertRaises(ResourceRegistryDenied):
            self.views["maily"].invalidate_admin(
                resource.id, expected_revision=revoked.revision,
                permission="email:manage",
                context=self.account_context_resolver("acct_b"))
        events = self.registry._connect()
        try:
            audit = events.execute(
                "SELECT account_id,event FROM core_resource_audit "
                "WHERE actor_plugin='maily' AND entity_id=? ORDER BY id",
                (resource.id,)).fetchall()
        finally:
            events.close()
        self.assertEqual([(row[0], row[1]) for row in audit], [
            ("acct_a", "resource.admin_registered"),
            ("acct_a", "resource.admin_invalidated"),
        ])

    def test_superadmin_resource_reads_are_account_context_scoped_for_all_read_methods(self):
        domain_a = self.register("domainer", "acct_a", "domain", "domain-a",
                                 {"fqdn": "a.example"})
        domain_b = self.register("domainer", "acct_b", "domain", "domain-b",
                                 {"fqdn": "b.example"})
        hosting_a = self.register("filer", "acct_a", "hosting", "hosting-a",
                                  {"label": "hosting-a"})
        hosting_b = self.register("filer", "acct_b", "hosting", "hosting-b",
                                  {"label": "hosting-b"})
        relation_a = self.views["domainer"].relate(
            domain_a.id, "domainer.domain.hosted_on", hosting_a.id)
        self.identity.account = "acct_b"
        self.views["domainer"].relate(
            domain_b.id, "domainer.domain.hosted_on", hosting_b.id)
        self.identity.account = "acct_a"
        self.identity.role = "superadmin"
        self.allow("acct_a", "admin:accounts:view")
        self.allow("acct_b", "admin:accounts:view")
        context_a = self.account_context_resolver("acct_a")
        context_b = self.account_context_resolver("acct_b")

        self.assertEqual([row.id for row in self.views["domainer"].discover(
            "domain", permission="domainer:read", context=context_a)], [domain_a.id])
        self.assertEqual(self.views["domainer"].get(
            domain_a.id, permission="domainer:read", context=context_a).id,
            domain_a.id)
        self.assertIsNone(self.views["domainer"].get(
            domain_b.id, permission="domainer:read", context=context_a))
        self.assertEqual([row.id for row in self.views["domainer"].related(
            domain_a.id, "domainer.domain.hosted_on", permission="domainer:read",
            context=context_a)], [hosting_a.id])
        self.assertEqual(self.views["domainer"].related(
            domain_b.id, "domainer.domain.hosted_on", permission="domainer:read",
            context=context_a), ())
        self.assertEqual({row["id"] for row in self.views["maily"].discover_services(
            "domain", permission="maily:read", context=context_a)},
            {"domainer-acct_a"})

        # Each call can select another independently authorized active account.
        self.assertEqual([row.id for row in self.views["domainer"].discover(
            "domain", permission="domainer:read", context=context_b)], [domain_b.id])
        self.assertEqual(self.views["domainer"].get(
            domain_b.id, permission="domainer:read", context=context_b).id,
            domain_b.id)
        self.assertEqual(self.views["domainer"].related(
            domain_b.id, "domainer.domain.hosted_on", permission="domainer:read",
            context=context_b)[0].id, hosting_b.id)

        audit = self.registry.audit_rows()
        admin_reads = [row for row in audit if row["event"] == "resource.admin_discovered"]
        self.assertGreaterEqual(len(admin_reads), 8)
        self.assertTrue(all(request.permission == "admin:accounts:view"
                            for request in self.auth.requests))
        self.assertEqual(relation_a.account_id, "acct_a")

    def test_admin_context_is_revalidated_and_rejects_forged_client_or_inactive_account(self):
        resource = self.register("domainer", "acct_a", "domain", "domain-a",
                                 {"fqdn": "a.example"})
        self.identity.role = "superadmin"
        self.allow("acct_a", "admin:accounts:view")
        context = self.account_context_resolver("acct_a")
        self.assertEqual([row.id for row in self.views["maily"].discover(
            "domain", permission="maily:read", context=context)], [resource.id])

        forged = ClientContext("acct_a", "acct_a", delegated=False)
        with self.assertRaises(ResourceRegistryDenied):
            self.views["domainer"].get(
                resource.id, permission="domainer:read", context=forged)
        self.assertTrue(any(row["event"] == "resource.admin_denied"
                            for row in self.registry.audit_rows()))
        unknown_context = ClientContext("acct_unknown", "acct_unknown", delegated=True)
        self.assertIsNone(self.account_context_resolver("acct_unknown"))
        with self.assertRaises(ResourceRegistryDenied):
            self.views["domainer"].discover(
                "domain", permission="domainer:read", context=unknown_context)
        self.active_accounts.remove("acct_a")
        with self.assertRaises(ResourceRegistryDenied):
            self.views["domainer"].discover(
                "domain", permission="domainer:read", context=context)
        self.active_accounts.add("acct_a")
        self.auth.grants.clear()
        with self.assertRaises(ResourceRegistryDenied):
            self.views["domainer"].get(
                resource.id, permission="domainer:read", context=context)

    def test_admin_context_expiring_during_read_hides_resources(self):
        resource = self.register("domainer", "acct_a", "domain", "domain-a",
                                 {"fqdn": "a.example"})
        self.identity.role = "superadmin"
        self.allow("acct_a", "admin:accounts:view")
        resolved_context = self.account_context_resolver("acct_a")
        calls = 0

        def expires_after_selection(account_id):
            nonlocal calls
            calls += 1
            return resolved_context if calls == 1 and account_id == "acct_a" else None

        self.views["domainer"]._account_context_resolver = expires_after_selection
        self.assertEqual(self.views["domainer"].discover(
            "domain", permission="domainer:read", context=resolved_context), ())
        self.assertEqual(calls, 2)
        with self.assertRaises(ResourceRegistryDenied):
            self.views["domainer"].get(
                resource.id, permission="domainer:read", context=resolved_context)

        self.identity.role = "client"
        self.auth.grants.add(("acct_a", "domainer:read", "*"))
        with self.assertRaises(ResourceRegistryDenied):
            self.views["domainer"].get(
                resource.id, permission="domainer:read", context=resolved_context)

    def test_admin_reads_fail_closed_for_unapproved_scope_disabled_service_resource_or_plugin(self):
        resource = self.register("domainer", "acct_a", "domain", "domain-a",
                                 {"fqdn": "a.example"})
        self.identity.role = "superadmin"
        self.allow("acct_a", "admin:accounts:view")
        context = self.account_context_resolver("acct_a")
        with self.assertRaises(ResourceRegistryDenied):
            self.views["maily"].discover(
                "server", permission="maily:read", context=context)

        self.service_map.pop(("acct_a", "domainer-acct_a"))
        self.assertEqual(self.views["domainer"].discover(
            "domain", permission="domainer:read", context=context), ())
        self.service_map[("acct_a", "domainer-acct_a")] = "domainer"

        revoked = self.views["domainer"].invalidate(
            resource.id, expected_revision=resource.revision)
        self.assertIsNone(self.views["domainer"].get(
            revoked.id, permission="domainer:read", context=context))

        self.active["domainer"] = False
        with self.assertRaises(ResourceRegistryDenied):
            self.views["domainer"].discover(
                "domain", permission="domainer:read", context=context)

    def test_registry_links_two_accounts_without_cross_account_discovery(self):
        hosting_a = self.register("filer", "acct_a", "hosting", "h-a", {"label": "hosting-a"})
        hosting_b = self.register("filer", "acct_b", "hosting", "h-b", {"label": "hosting-b"})
        domain_a = self.register("domainer", "acct_a", "domain", "d-a", {"fqdn": "a.example"})
        domain_b = self.register("domainer", "acct_b", "domain", "d-b", {"fqdn": "b.example"})
        database_a = self.register("sql-eler", "acct_a", "database", "db-a", {"label": "db-a"})
        database_b = self.register("sql-eler", "acct_b", "database", "db-b", {"label": "db-b"})
        server_a_id = self.core_servers["acct_a"][0]["id"]
        server_b_id = self.core_servers["acct_b"][0]["id"]
        rel_host = self.views["filer"].relate(hosting_a.id, "filer.hosting.runs_on", server_a_id)
        rel_domain = self.views["domainer"].relate(domain_a.id, "domainer.domain.hosted_on", hosting_a.id)
        with self.assertRaises(ResourceRegistryDenied):
            self.views["filer"].relate(hosting_a.id, "filer.hosting.runs_on", server_b_id)
        self.allow("acct_a", "filer:read")
        self.allow("acct_a", "maily:read")
        self.allow("acct_a", "sql-eler:read")
        self.identity.account = "acct_a"
        self.assertEqual([row.id for row in self.views["filer"].discover(
            "hosting", permission="filer:read")], [hosting_a.id])
        self.assertEqual(self.views["filer"].get(
            hosting_a.id, permission="filer:read").id, hosting_a.id)
        self.assertEqual([row.id for row in self.views["filer"].related(
            hosting_a.id, "filer.hosting.runs_on", permission="filer:read")], [server_a_id])
        self.assertEqual([row.id for row in self.views["filer"].discover(
            "server", permission="filer:read")], [server_a_id])
        self.assertEqual([row.id for row in self.views["maily"].discover(
            "domain", permission="maily:read")], [domain_a.id])
        self.assertEqual([row.id for row in self.views["sql-eler"].discover(
            "database", permission="sql-eler:read")], [database_a.id])
        self.assertEqual({row["id"] for row in self.views["maily"].discover_services(
            "domain", permission="maily:read")}, {"domainer-acct_a"})
        self.identity.account = "acct_b"
        self.allow("acct_b", "filer:read")
        self.assertEqual([row.id for row in self.views["filer"].discover(
            "hosting", permission="filer:read")], [hosting_b.id])
        self.assertIsNone(self.views["filer"].get(
            hosting_a.id, permission="filer:read"))
        self.assertNotIn(domain_a.id, {row.id for row in self.views["maily"].discover(
            "domain", permission="maily:read")})
        self.assertEqual(rel_host.account_id, "acct_a")
        self.assertEqual(rel_domain.provider_id, "domainer")
        self.assertEqual(len(self.registry.audit_rows()), 21, self.registry.audit_rows())

    def test_account_edge_is_additive_read_scoped_and_does_not_grant_owner_writes(self):
        resource = self.register("filer", "acct_a", "hosting", "hosting-edge-a",
                                 {"label": "synthetic-hosting"})
        self.views["filer"].relate(resource.id, "filer.hosting.runs_on", "srv_a")
        edge_id = "edge_" + ("a" * 32)
        db = self.registry._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""INSERT INTO core_resource_account_edges
                (id,resource_id,account_id,provider_id,service_id,relation_type,status,
                 revision,provenance,command_id,created_at,updated_at)
                VALUES(?,?,?,?,?,?,'active',1,'resource_owner',?,?,?)""",
                (edge_id, resource.id, "acct_b", "filer", "filer-acct_b",
                 "servers-manager.inventory-account-association.v1", "synthetic-command", "now", "now"))
            db.commit()
        finally:
            db.close()
        self.allow("acct_a", "filer:read", resource.id)
        self.allow("acct_b", "filer:read", resource.id)
        self.identity.account = "acct_b"
        rows = self.views["filer"].discover("hosting", permission="filer:read",
                                            limit=10, service_id="filer-acct_b")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].id, resource.id)
        self.assertEqual(rows[0].account_id, "acct_b")
        self.assertEqual(rows[0].service_id, "filer-acct_b")
        self.assertEqual(rows[0].account_edge_id, edge_id)
        admin_resources = self.registry.admin_account_snapshot("acct_b")["resources"]
        self.assertIn(resource.id, {item["id"] for item in admin_resources})
        admin_edge = next(item for item in admin_resources if item["id"] == resource.id)
        self.assertEqual(admin_edge["account_edge_id"], edge_id)
        self.assertEqual(self.views["filer"].get(
            resource.id, permission="filer:read").account_id, "acct_b")
        self.assertTrue(self.registry.is_active_resource(
            account_id="acct_b", plugin_id="filer", service_id="filer-acct_b",
            resource_type="hosting", resource_id=resource.id,
            active_plugin=lambda plugin: self.active.get(plugin) is True))
        self.assertEqual(self.views["filer"].related(
            resource.id, "filer.hosting.runs_on", permission="filer:read"), ())
        server_edge_id = "edge_" + ("b" * 32)
        db = self.registry._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""INSERT INTO core_resource_account_edges
                (id,resource_id,account_id,provider_id,service_id,relation_type,status,
                 revision,provenance,command_id,created_at,updated_at)
                VALUES(?,?,?,?,?,?,'active',1,'resource_owner',?,?,?)""",
                (server_edge_id, "srv_a", "acct_b", "core", "core.server_inventory",
                 "servers-manager.inventory-account-association.v1", "synthetic-server-command", "now", "now"))
            db.commit()
        finally:
            db.close()
        self.allow("acct_b", "filer:read", "srv_a")
        related = self.views["filer"].related(
            resource.id, "filer.hosting.runs_on", permission="filer:read")
        self.assertEqual([item.id for item in related], ["srv_a"])
        self.assertEqual(related[0].account_edge_id, server_edge_id)
        with self.assertRaisesRegex(ResourceRegistryDenied, "resource_owner_account_required"):
            self.views["filer"].update(resource.id, expected_revision=resource.revision,
                                       metadata={"label": "destination-write"})
        with self.assertRaisesRegex(ResourceRegistryDenied, "resource_owner_account_required"):
            self.views["filer"].register("acct_a", "filer-acct_a", "hosting",
                                         "hosting-edge-a", {"label": "overwrite"})
        self.identity.account = "acct_a"
        updated = self.views["filer"].update(resource.id,
            expected_revision=resource.revision, metadata={"label": "owner-updated"})
        self.assertEqual(updated.metadata["label"], "owner-updated")

    def test_account_edge_handoff_requires_live_dispatched_claim_and_is_idempotent(self):
        resource = self.register("servers-manager", "acct_a", "hosting", "hosting-edge-command",
                                 {"label": "synthetic-hosting"})
        coordinator = CoreAuthorizationCoordinator(self.tmp / "authorization-coordinator.sqlite3")
        edge_registry = SQLiteResourceRegistry(
            self.tmp / "resource-registry.sqlite3",
            service_is_active=lambda account, service, plugin:
                self.service_map.get((account, service)) == plugin,
            services_for_account=lambda account: tuple(self.services.get(account, ())),
            authorization_coordinator=coordinator,
            account_is_active=lambda account: account in self.active_accounts,
            service_revision=lambda account, service, plugin:
                f"service-revision-1:{service}"
                if self.service_map.get((account, service)) == plugin else None,
            account_edge_authorizer=lambda handoff:
                handoff.action_id == "servers-manager.hosting.associate_account",
            account_edge_relation_is_allowed=lambda handoff:
                handoff.relation_type == "servers-manager.inventory-account-association.v1")
        edge_registry.initialize_schema()
        db = edge_registry._connect()
        try:
            owner_edge = db.execute("SELECT * FROM core_resource_account_edges "
                "WHERE resource_id=? AND account_id='acct_a'", (resource.id,)).fetchone()
        finally:
            db.close()

        target_binding = [
            {"slot": "source", "kind": "resource", "resource_type": "hosting",
             "resource_id": resource.id, "account_id": "acct_a", "service_id": "servers-manager-acct_a",
             "revision": str(resource.revision)},
            {"slot": "destination", "kind": "account", "resource_type": "account",
             "resource_id": "acct_b", "account_id": "acct_b", "service_id": "servers-manager-acct_b",
             "revision": "account-revision-acct_b"},
        ]
        target_digest = hashlib.sha256(json.dumps(
            target_binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        claim_binding = {
            "actor_ref": "a" * 64, "client_ref": "b" * 64,
            "family_ref": "c" * 64, "account_ref": "e" * 64,
            "action_id": "servers-manager.hosting.associate_account",
            "action_version": "1.0.0", "policy_target_digest": target_digest,
            "policy_revision": "edge-policy-v1", "operation": "admin",
            "payload_digest": "1" * 64, "idempotency_key_ref": "9" * 64,
            "resource_revision": "7" * 64, "scope_digest": "8" * 64,
        }
        claim = coordinator.claim("synthetic-request-ref", claim_binding, lambda: True)
        coordinator.mark_dispatched(claim.command_id, claim.binding_digest)
        handoff = ResourceAccountEdgeHandoff(
            command_id=claim.command_id, binding_digest=claim.binding_digest,
            command_plugin_id="servers-manager",
            action_id="servers-manager.hosting.associate_account", action_version="1.0.0",
            policy_revision="edge-policy-v1", confirmation_resource_revision="7" * 64,
            payload_digest="1" * 64,
            idempotency_key_ref="9" * 64, scope_digest="8" * 64,
            operation="admin", resource_revision=resource.revision,
            authorization_ref="T" * 48, actor_ref="a" * 64, client_ref="b" * 64,
            family_ref="c" * 64, correlation_id="d" * 32,
            source_account_ref="e" * 64, destination_account_ref="f" * 64,
            resource_ref="0" * 64, relation_type="servers-manager.inventory-account-association.v1",
            source=ResourceAccountEdgeTarget(
                slot="source", kind="resource", resource_type="hosting",
                resource_id=resource.id, account_id="acct_a", service_id="servers-manager-acct_a",
                resource_revision=resource.revision, service_revision="service-revision-1:servers-manager-acct_a",
                account_revision=None, edge_id=owner_edge["id"],
                edge_revision=owner_edge["revision"]),
            destination=ResourceAccountEdgeTarget(
                slot="destination", kind="account", resource_type="account",
                resource_id="acct_b", account_id="acct_b", service_id="servers-manager-acct_b",
                resource_revision=None, service_revision="service-revision-1:servers-manager-acct_b",
                account_revision="account-revision-acct_b", edge_id=None, edge_revision=0))
        altered_payload = dataclasses.replace(handoff, payload_digest="2" * 64)
        with self.assertRaisesRegex(ResourceRegistryDenied, "claim_binding_mismatch"):
            edge_registry.apply_resource_account_edge_handoff(altered_payload)
        altered_target = dataclasses.replace(handoff, destination=dataclasses.replace(
            handoff.destination, service_id="servers-manager-acct_a"))
        with self.assertRaisesRegex(ResourceRegistryDenied, "claim_binding_mismatch"):
            edge_registry.apply_resource_account_edge_handoff(altered_target)
        result = edge_registry.apply_resource_account_edge_handoff(handoff)
        self.assertEqual(result.status, "completed")
        self.assertFalse(result.replayed)
        replay = edge_registry.apply_resource_account_edge_handoff(handoff)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.edge_id, result.edge_id)
        coordinator.mark_completed(claim.command_id, claim.binding_digest, "2" * 64)
        with self.assertRaisesRegex(ResourceRegistryDenied, "claim_unavailable"):
            edge_registry.apply_resource_account_edge_handoff(handoff)
        self.assertEqual(edge_registry.resource_account_edge_receipt(
            claim.command_id).edge_id, result.edge_id)
        db = edge_registry._connect()
        try:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_resource_account_edges "
                "WHERE resource_id=? AND account_id='acct_b'", (resource.id,)).fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_resource_account_edge_audit "
                "WHERE authorization_ref=?", (handoff.authorization_ref,)).fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT account_id FROM core_resources WHERE id=?",
                (resource.id,)).fetchone()[0], "acct_a")
            edge = db.execute("SELECT provenance,provider_id,relation_type "
                "FROM core_resource_account_edges WHERE resource_id=? AND account_id='acct_b'",
                (resource.id,)).fetchone()
            self.assertEqual(edge["provenance"], handoff.action_id)
            self.assertEqual(edge["provider_id"], "servers-manager")
            self.assertEqual(edge["relation_type"], "servers-manager.inventory-account-association.v1")
        finally:
            db.close()


    def test_account_edge_provenance_migration_requires_exact_durable_action_receipt(self):
        def make_legacy_registry(filename, *, with_receipt, receipt_override=None,
                                 legacy_command_schema=False,
                                 edge_provider_override=None):
            path = self.tmp / filename
            registry = SQLiteResourceRegistry(path,
                service_is_active=lambda *_args: True,
                services_for_account=lambda _account: ())
            registry.initialize_schema()
            now = "2026-01-01T00:00:00+00:00"
            edge_id = "edge_" + ("a" * 32)
            db = sqlite3.connect(path)
            try:
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("DROP INDEX core_resource_account_edges_lookup")
                db.execute("DROP INDEX core_resource_account_edges_resource")
                db.execute("DROP TABLE core_resource_account_edges")
                if legacy_command_schema:
                    db.execute("DROP TABLE core_resource_account_edge_commands")
                    db.execute("""CREATE TABLE core_resource_account_edge_commands (
                        command_id TEXT PRIMARY KEY,payload_digest TEXT NOT NULL,
                        status TEXT NOT NULL CHECK(status='completed'),resource_id TEXT NOT NULL,
                        edge_id TEXT NOT NULL,edge_revision INTEGER NOT NULL,
                        reason_code TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)""")
                db.execute("""CREATE TABLE core_resource_account_edges (
                    id TEXT PRIMARY KEY,
                    resource_id TEXT NOT NULL REFERENCES core_resources(id),
                    account_id TEXT NOT NULL, provider_id TEXT NOT NULL, service_id TEXT NOT NULL,
                    relation_type TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','revoked','unavailable')),
                    revision INTEGER NOT NULL CHECK(revision > 0),
                    provenance TEXT NOT NULL CHECK(provenance IN
                        ('resource_owner','servers_manager.resource_account_edge.v1')),
                    command_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    UNIQUE(resource_id,account_id))""")
                resource_id = "res_" + ("a" * 32)
                db.execute("INSERT INTO core_resources VALUES(?,?,?,?,?,?,?,?,?,?,1,?,?,?)",
                    (resource_id, "hosting", "acct_a", "servers-manager",
                     "servers-manager-acct_a", 1, "legacy-host", 1, "active",
                     '{"label":"synthetic"}', now, now, now))
                command_id = "A" * 40 if with_receipt else None
                db.execute("""INSERT INTO core_resource_account_edges
                    VALUES(?,?,?,?,?,?,'active',1,'servers_manager.resource_account_edge.v1',?,?,?)""",
                    (edge_id, resource_id, "acct_b", "servers-manager",
                     "servers-manager-acct_b", "servers-manager.inventory-account-association.v1",
                     command_id, now, now))
                if edge_provider_override is not None:
                    db.execute("UPDATE core_resource_account_edges SET provider_id=? WHERE id=?",
                               (edge_provider_override, edge_id))
                if with_receipt:
                    receipt_values = dict(command_id=command_id,
                        payload_digest="1" * 64, binding_digest="2" * 64,
                        action_id="servers-manager.hosting.associate_account",
                        action_version="1.0.0", policy_revision="legacy-policy",
                        status="completed", resource_id=resource_id, edge_id=edge_id,
                        edge_revision=1, reason_code="attached", created_at=now,
                        updated_at=now)
                    receipt_values.update(receipt_override or {})
                    if receipt_values["status"] != "completed":
                        db.execute("PRAGMA ignore_check_constraints=ON")
                    db.execute("""INSERT INTO core_resource_account_edge_commands
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        tuple(receipt_values[key] for key in (
                            "command_id", "payload_digest", "binding_digest", "action_id",
                            "action_version", "policy_revision", "status", "resource_id",
                            "edge_id", "edge_revision", "reason_code", "created_at", "updated_at")))
                db.execute("UPDATE resource_account_edge_schema SET version=1")
                db.commit()
            finally:
                db.close()
            return registry, path, edge_id

        registry, path, edge_id = make_legacy_registry("edge-provenance-legacy.sqlite3",
                                                        with_receipt=True)
        registry.initialize_schema()
        db = sqlite3.connect(path)
        try:
            row = db.execute("SELECT provenance,provider_id FROM core_resource_account_edges "
                             "WHERE id=?", (edge_id,)).fetchone()
            self.assertEqual(row, ("servers-manager.hosting.associate_account",
                                   "servers-manager"))
            self.assertEqual(db.execute("SELECT version FROM resource_account_edge_schema")
                             .fetchone(), (2,))
        finally:
            db.close()

        invalid_receipts = (
            ("missing", False, None, False),
            ("resource", True, {"resource_id": "res_" + ("b" * 32)}, False),
            ("edge", True, {"edge_id": "edge_" + ("b" * 32)}, False),
            ("version", True, {"action_version": "2.0.0"}, False),
            ("status", True, {"status": "failed"}, False),
            ("provider", True, None, False),
            ("legacy_columns", False, None, True),
        )
        for label, with_receipt, override, legacy_columns in invalid_receipts:
            with self.subTest(receipt=label):
                unsafe, unsafe_path, unsafe_edge = make_legacy_registry(
                    f"edge-provenance-ambiguous-{label}.sqlite3",
                    with_receipt=with_receipt, receipt_override=override,
                    legacy_command_schema=legacy_columns,
                    edge_provider_override="sql-manager" if label == "provider" else None)
                if label == "status":
                    db = sqlite3.connect(unsafe_path)
                    try:
                        db.execute("PRAGMA ignore_check_constraints=ON")
                        db.execute("UPDATE core_resource_account_edge_commands SET status='failed'")
                        db.commit()
                    finally:
                        db.close()
                with self.assertRaisesRegex(ResourceRegistryError,
                        "legacy_resource_account_edges_require_reconciliation"):
                    unsafe.initialize_schema()
                db = sqlite3.connect(unsafe_path)
                try:
                    row = db.execute("SELECT provenance FROM core_resource_account_edges WHERE id=?",
                                     (unsafe_edge,)).fetchone()
                    self.assertEqual(row, ("servers_manager.resource_account_edge.v1",))
                    if legacy_columns:
                        command_columns = {item[1] for item in db.execute(
                            "PRAGMA table_info(core_resource_account_edge_commands)")}
                        self.assertNotIn("action_id", command_columns)
                finally:
                    db.close()

    def test_host_account_edge_capability_and_receipt_recover_after_registry_commit(self):
        from types import SimpleNamespace
        from core.resource_authorization import (
            AssistantActionTargetBinding, AssistantActionTargetPolicy,
            AuthorizedActionTargets)

        resource = self.register("servers-manager", "acct_a", "hosting", "hosting-edge-host-command",
                                 {"label": "synthetic-hosting"})
        coordinator = CoreAuthorizationCoordinator(
            self.tmp / "authorization-coordinator.sqlite3")
        registry = SQLiteResourceRegistry(
            self.tmp / "resource-registry.sqlite3",
            service_is_active=lambda account, service, plugin:
                self.service_map.get((account, service)) == plugin,
            services_for_account=lambda account: tuple(self.services.get(account, ())),
            authorization_coordinator=coordinator,
            account_is_active=lambda account: account in self.active_accounts,
            account_revision=lambda account: f"account-revision-{account}"
                if account in self.active_accounts else None,
            service_revision=lambda account, service, plugin:
                f"service-revision-1:{service}"
                if self.service_map.get((account, service)) == plugin else None)
        registry.initialize_schema()
        action = SimpleNamespace(
            id="servers-manager.hosting.associate_account", version="1.0.0",
            service="servers-manager.inventory", capability="servers-manager:view",
            oauth_scope="mcp:admin", operation="admin", scope="resource",
            resource_type="hosting", effect="write", confirmation_required=True)
        target_policy = AssistantActionTargetPolicy(
            command_plugin_id="servers-manager", command_service_key="servers-manager.inventory",
            capability="servers-manager:view", oauth_scope="mcp:admin",
            target_provider_id="servers-manager", target_resource_type="hosting",
            target_service_key="servers-manager.inventory",
            relation_type="servers-manager.inventory-account-association.v1",
            confirmation_class="privileged")
        targets = AuthorizedActionTargets((
            AssistantActionTargetBinding(
                "source", "resource", "hosting", resource.id, "acct_a",
                "servers-manager-acct_a", str(resource.revision)),
            AssistantActionTargetBinding(
                "destination", "account", "account", "acct_b", "acct_b",
                "servers-manager-acct_b", "account-revision-acct_b")))

        def make_handoff(command_id, binding_digest):
            return registry.build_host_account_edge_handoff(
                action=action, parameters={"resource_ref": resource.id},
                authorized_targets=targets, command_id=command_id,
                binding_digest=binding_digest, policy_revision="edge-policy-v1",
                confirmation_resource_revision="7" * 64,
                target_policy=target_policy, payload_digest="1" * 64,
                idempotency_key_ref="9" * 64, scope_digest="8" * 64,
                resource_revision=str(resource.revision),
                authorization_ref="T" * 48, actor_ref="a" * 64,
                client_ref="b" * 64, family_ref="c" * 64,
                correlation_id="d" * 32, source_account_ref="e" * 64,
                destination_account_ref="f" * 64,
                resource_ref="0" * 64)

        provisional = make_handoff("A" * 40, "0" * 64)
        target_binding = [
            {"slot": "source", "kind": "resource", "resource_type": "hosting",
             "resource_id": resource.id, "account_id": "acct_a",
             "service_id": "servers-manager-acct_a", "revision": str(resource.revision)},
            {"slot": "destination", "kind": "account", "resource_type": "account",
             "resource_id": "acct_b", "account_id": "acct_b",
             "service_id": "servers-manager-acct_b", "revision": "account-revision-acct_b"},
        ]
        target_digest = hashlib.sha256(json.dumps(
            target_binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        claim_binding = {
            "actor_ref": "a" * 64, "client_ref": "b" * 64,
            "family_ref": "c" * 64, "account_ref": "e" * 64,
            "action_id": action.id, "action_version": action.version,
            "policy_target_digest": target_digest,
            "policy_revision": "edge-policy-v1", "operation": "admin",
            "payload_digest": "1" * 64, "idempotency_key_ref": "9" * 64,
            "resource_revision": "7" * 64, "scope_digest": "8" * 64,
        }
        claim = coordinator.claim("synthetic-edge-request-ref", claim_binding,
                                  lambda: True)
        self.assertEqual(claim.binding_digest,
                         registry._assistant_action_claim_binding_digest(provisional))
        handoff = make_handoff(claim.command_id, claim.binding_digest)
        coordinator.mark_dispatched(claim.command_id, claim.binding_digest)
        command = registry.host_account_edge_command(
            handoff, authorizer=lambda received: received == handoff,
            relation_is_allowed=lambda received:
                received.relation_type == target_policy.relation_type)
        result = command.apply()
        self.assertEqual(result, {"status": "associated"})
        self.assertNotIn("acct_b", repr(result))
        self.assertNotIn("edge_", repr(result))

        # Simulate the Core process losing the acknowledgement after the Registry commit.
        receipt = registry.resolve_host_account_edge_receipt(
            command_id=claim.command_id, binding_digest=claim.binding_digest,
            action_id=action.id, action_version=action.version,
            policy_revision="edge-policy-v1")
        self.assertEqual(receipt["status"], "completed")
        self.assertEqual(receipt["result"], result)
        self.assertEqual(set(receipt["result"]), {"status"})
        command.close()
        with self.assertRaisesRegex(Exception, "lease_expired"):
            command.apply()
        coordinator.mark_completed(claim.command_id, claim.binding_digest, "2" * 64)
        with self.assertRaisesRegex(Exception, "claim_unavailable"):
            registry.host_account_edge_command(
                handoff, authorizer=lambda received: received == handoff,
                relation_is_allowed=lambda _received: True).apply()
        db = registry._connect()
        try:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM core_resource_account_edges "
                "WHERE resource_id=? AND account_id='acct_b'", (resource.id,)
            ).fetchone()[0], 1)
            self.assertEqual(db.execute(
                "SELECT account_id FROM core_resources WHERE id=?", (resource.id,)
            ).fetchone()[0], "acct_a")
            edge = db.execute("SELECT provenance,provider_id,relation_type "
                "FROM core_resource_account_edges WHERE resource_id=? AND account_id='acct_b'",
                (resource.id,)).fetchone()
            self.assertEqual(edge["provenance"], action.id)
            self.assertEqual(edge["provider_id"], "servers-manager")
            self.assertEqual(edge["relation_type"], target_policy.relation_type)
        finally:
            db.close()

    def test_account_scoped_discovery_scans_past_unreadable_pages(self):
        now = "2026-01-01T00:00:00+00:00"
        db = self.registry._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            for index in range(105):
                resource_id = f"res_{index:032x}"
                db.execute("INSERT INTO core_resources VALUES(?,?,?,?,?,?,?,?,?,?,1,?,?,?)",
                    (resource_id, "hosting", "acct_a", "filer", "filer-acct_a",
                     1, "bulk-" + str(index), 1, "active",
                     '{"label":"synthetic-hidden"}', now, now, now))
                db.execute("""INSERT INTO core_resource_account_edges
                    (id,resource_id,account_id,provider_id,service_id,relation_type,status,
                     revision,provenance,command_id,created_at,updated_at)
                    VALUES(?,?,?,?,?,'core.resource_owner','active',1,'resource_owner',NULL,?,?)""",
                    ("edge_" + f"{index:032x}", resource_id, "acct_a", "filer",
                     "filer-acct_a", now, now))
            valid_id = "res_" + ("f" * 32)
            db.execute("INSERT INTO core_resources VALUES(?,?,?,?,?,?,?,?,?,?,1,?,?,?)",
                (valid_id, "hosting", "acct_a", "filer", "filer-acct_a", 1,
                 "bulk-visible", 1, "active", '{"label":"synthetic-visible"}',
                 now, now, now))
            self.registry._ensure_owner_edge(db,
                db.execute("SELECT * FROM core_resources WHERE id=?", (valid_id,)).fetchone(), now)
            db.commit()
        finally:
            db.close()
        self.allow("acct_a", "filer:read", valid_id)
        rows = self.views["filer"].discover("hosting", permission="filer:read", limit=1)
        self.assertEqual([row.id for row in rows], [valid_id])

    def test_superadmin_projection_is_account_scoped_and_omits_plugin_private_fields(self):
        hosting_a = self.register("filer", "acct_a", "hosting", "private-path-ref",
                                  {"label": "/var/www/private/customer-a"})
        domain_a = self.register("domainer", "acct_a", "domain", "private-domain-ref",
                                 {"fqdn": "customer-a.example.test"})
        self.register("domainer", "acct_b", "domain", "other-domain-ref",
                      {"fqdn": "customer-b.example.test"})
        self.views["domainer"].relate(
            domain_a.id, "domainer.domain.hosted_on", hosting_a.id)

        projection = self.registry.admin_account_snapshot("acct_a")
        self.assertEqual({row["id"] for row in projection["resources"]},
                         {hosting_a.id, domain_a.id, self.core_servers["acct_a"][0]["id"]})
        by_id = {row["id"]: row for row in projection["resources"]}
        self.assertEqual(by_id[domain_a.id]["label"], "customer-a.example.test")
        self.assertEqual(by_id[hosting_a.id]["label"], f"hosting · {hosting_a.id[-8:]}")
        self.assertNotIn("external_ref", by_id[domain_a.id])
        self.assertNotIn("metadata", by_id[domain_a.id])
        self.assertEqual(len(projection["relations"]), 1)
        self.assertEqual(projection["relations"][0]["source_id"], domain_a.id)
        self.assertEqual(projection["relations"][0]["target_id"], hosting_a.id)

    def test_client_domain_projection_is_account_scoped_and_metadata_narrow(self):
        resource_a = self.register("domainer", "acct_a", "domain", "domain-a",
                                   {"fqdn": "a.example.test"})
        resource_b = self.register("domainer", "acct_b", "domain", "domain-b",
                                   {"fqdn": "b.example.test"})
        identity = Identity("synthetic-a", "acct_a", "client", True)
        rows = self.registry.client_account_domain_snapshot(
            account_id="acct_a", identity=identity,
            domain_keys_by_type={"domain": "fqdn"})
        self.assertEqual(rows, ({"id": resource_a.id, "type": "domain",
            "provider_id": "domainer", "service_id": "domainer-acct_a",
            "domain": "a.example.test"},))
        with self.assertRaises(ResourceRegistryDenied):
            self.registry.client_account_domain_snapshot(
                account_id="acct_b", identity=identity,
                domain_keys_by_type={"domain": "fqdn"})
        with self.assertRaises(ResourceRegistryDenied):
            self.registry.client_account_domain_snapshot(
                account_id="acct_a", identity=identity,
                domain_keys_by_type={"domain": "password"})

    def test_admin_projection_preserves_provider_unavailability(self):
        resource = self.register("filer", "acct_a", "hosting", "hosting-stale",
                                 {"label": "Synthetic hosting"})
        self.registry.synchronize_lifecycle({"filer": False, "domainer": True,
                                             "sql-eler": True, "maily": True})
        projection = self.registry.admin_account_snapshot("acct_a")
        row = next(item for item in projection["resources"] if item["id"] == resource.id)
        self.assertEqual(row["status"], "unavailable")
        self.assertFalse(row["provider_active"])
        self.assertTrue(row["provider_epoch_current"])

    def test_host_metadata_resolution_is_account_service_and_lifecycle_scoped(self):
        resource = self.register("domainer", "acct_a", "domain", "host-domain-a",
                                 {"fqdn": "a.example"})
        service_id = "domainer-acct_a"
        resolve = self.registry.resolve_active_resource_metadata
        common = {"plugin_id": "domainer", "service_id": service_id,
                  "resource_type": "domain", "resource_id": resource.id,
                  "active_plugin": lambda plugin_id: self.active.get(plugin_id) is True,
                  "allowed_metadata_keys": ("fqdn", "unlisted")}
        self.assertEqual(resolve(account_id="acct_a", **common), {"fqdn": "a.example"})
        self.assertIsNone(resolve(account_id="acct_b", **common))
        self.assertIsNone(resolve(account_id="acct_a", **{**common,
                              "service_id": "domainer-acct_b"}))
        self.active["domainer"] = False
        self.assertIsNone(resolve(account_id="acct_a", **common))

    def test_host_metadata_resolution_does_not_return_unapproved_fields(self):
        resource = self.register("domainer", "acct_a", "domain", "host-domain-safe",
                                 {"fqdn": "safe.example"})
        result = self.registry.resolve_active_resource_metadata(
            account_id="acct_a", plugin_id="domainer", service_id="domainer-acct_a",
            resource_type="domain", resource_id=resource.id,
            active_plugin=lambda plugin_id: self.active.get(plugin_id) is True,
            allowed_metadata_keys=("fqdn",))
        self.assertEqual(result, {"fqdn": "safe.example"})
        self.assertNotIn("external_ref", result)
        self.assertNotIn("account_id", result)

    def test_gateway_broker_resolver_returns_only_host_approved_metadata(self):
        resource = self.register("domainer", "acct_a", "domain", "broker-domain-a",
                                 {"fqdn": "broker.example"})
        resolver = HostResourceMetadataResolver(
            self.registry,
            scope=ResourceMetadataScope("domainer", "domain", ("fqdn",), ("fqdn",)),
            active_plugin=lambda plugin_id: self.active.get(plugin_id) is True)
        expected = {"account_id": "acct_a", "resource_id": resource.id,
                    "service_id": "domainer-acct_a", "resource_type": "domain",
                    "status": "active", "fqdn": "broker.example"}
        self.assertEqual(resolver("acct_a", resource.id, "domainer-acct_a"), expected)
        self.assertIsNone(resolver("acct_b", resource.id, "domainer-acct_a"))
        self.assertIsNone(resolver("acct_a", resource.id, "domainer-acct_b"))
        self.active["domainer"] = False
        self.assertIsNone(resolver("acct_a", resource.id, "domainer-acct_a"))

    def test_gateway_broker_resolver_rejects_unconfigured_metadata_projection(self):
        with self.assertRaises(ValueError):
            ResourceMetadataScope("domainer", "domain", (), ())
        with self.assertRaises(ValueError):
            ResourceMetadataScope("domainer", "domain", ("fqdn",), ("server_id",))

    def test_registration_idempotence_metadata_contract_and_revocation(self):
        first = self.register("domainer", "acct_a", "domain", "d-a", {"fqdn": "a.example"})
        again = self.register("domainer", "acct_a", "domain", "d-a", {"fqdn": "a.example"})
        self.assertEqual(first.id, again.id)
        self.assertEqual(first.revision, again.revision)
        with self.assertRaises(ValueError):
            self.register("domainer", "acct_a", "domain", "d-a", {"password": "bad"})
        with self.assertRaises(ResourceRegistryDenied):
            self.views["filer"].relate(first.id, "domain.hosted_on", "res_absent")
        revoked = self.views["domainer"].invalidate(first.id,
                                                       expected_revision=first.revision)
        self.allow("acct_a", "maily:read")
        self.assertEqual(self.views["maily"].discover("domain", permission="maily:read"), ())
        reissued = self.register("domainer", "acct_a", "domain", "d-a", {"fqdn": "a.example"})
        self.assertNotEqual(revoked.id, reissued.id)

    def test_service_ownership_and_revision_conflicts(self):
        with self.assertRaises(ResourceRegistryDenied):
            self.views["domainer"].register(
                "acct_a", "infra-acct_a", "domain", "bad", {"fqdn": "bad.example"})
        resource = self.register("domainer", "acct_a", "domain", "d-a", {"fqdn": "a.example"})
        changed = self.views["domainer"].update(
            resource.id, expected_revision=resource.revision,
            metadata={"fqdn": "new.example"})
        self.assertEqual(changed.revision, resource.revision + 1)
        with self.assertRaises(ResourceRegistryConflict):
            self.views["domainer"].update(resource.id,
                expected_revision=resource.revision, status="stale")
        self.views["domainer"].update(resource.id,
            expected_revision=changed.revision, status="stale")
        self.allow("acct_a", "maily:read")
        self.assertEqual(self.views["maily"].discover("domain", permission="maily:read"), ())

    def test_permission_missing_wrong_account_and_unlisted_scope_fail_closed(self):
        resource = self.register("domainer", "acct_a", "domain", "d-a", {"fqdn": "a.example"})
        with self.assertRaises(ResourceRegistryDenied):
            self.views["filer"].discover("domain", permission="missing:permission")
        self.allow("acct_a", "maily:read", resource.id)
        self.identity.account = "acct_b"
        self.assertEqual(self.views["maily"].discover("domain", permission="maily:read"), ())
        self.identity.account = "acct_a"
        with self.assertRaises(ResourceRegistryDenied):
            self.views["maily"].discover("server", permission="maily:read")
        self.auth.deny_accounts.add("acct_a")
        self.assertEqual(self.views["maily"].discover("domain", permission="maily:read"), ())

    def test_disabled_and_reinstalled_provider_requires_reregistration(self):
        first = self.register("domainer", "acct_a", "domain", "d-a", {"fqdn": "a.example"})
        self.allow("acct_a", "maily:read")
        self.active["domainer"] = False
        self.registry.synchronize_lifecycle({**self.active})
        self.assertEqual(self.views["maily"].discover("domain", permission="maily:read"), ())
        with self.assertRaises(ResourceRegistryDenied):
            self.register("domainer", "acct_a", "domain", "x", {"fqdn": "x.example"})
        self.active["domainer"] = True
        self.registry.synchronize_lifecycle({**self.active})
        self.assertEqual(self.views["maily"].discover("domain", permission="maily:read"), ())
        second = self.register("domainer", "acct_a", "domain", "d-a", {"fqdn": "a.example"})
        self.assertNotEqual(first.id, second.id)

    def test_concurrent_idempotent_registrations_return_one_stable_id(self):
        def register(_):
            return self.register("domainer", "acct_a", "domain", "same",
                                 {"fqdn": "parallel.example"}).id
        with ThreadPoolExecutor(max_workers=8) as pool:
            ids = tuple(pool.map(register, range(16)))
        self.assertEqual(len(set(ids)), 1)

    def test_manifest_resource_contract_and_secret_metadata_rejection(self):
        self.assertEqual(self.domainer_manifest.resource_types[0]["id"], "domain")
        with self.assertRaises(PluginManifestError):
            manifest_from_mapping({
                "name": "unsafe", "version": "1.0.0", "entrypoint": "unsafe:create_plugin",
                "api_min": "1.1.0", "api_max": "1.1.0", "dependencies": [],
                "resource_registry": {"version": 1,
                    "types": [{"id": "domain", "version": "1.0.0",
                               "metadata": {"password": "string"}}],
                    "relations": []},
            })

    def test_plugin_manager_exposes_only_scoped_view(self):
        captured = []
        registry_source = self.registry
        core_services = CoreServices(
            identity=self.identity,
            authorization=self.auth,
            audit=type("Audit", (), {"emit": lambda *_args: None})(),
            client_context=self.client_context,
            resource_registry=registry_source)

        class Consumer:
            def register(self, context):
                captured.append((context.resources, context.services))
            def initialize(self, context):
                pass
            def shutdown(self, context):
                pass

        app = Flask("resource-registry-scope")
        manager = PluginManager(app, core_services, trusted_plugins=("maily",),
                                csrf_protector=SessionCSRF())
        manager.discover((PluginSource(self.maily_manifest, Consumer,
                                        resource_read_types=("domain",)),))
        manager.activate(("maily",))
        self.assertIsNotNone(captured[0][0])
        with self.assertRaises(AttributeError):
            _ = captured[0][1].resource_registry
        self.assertEqual(manager.states["maily"], "enabled")

    def test_plugin_manager_only_injects_account_resolver_when_host_approved(self):
        captured = []
        self.identity.role = "superadmin"
        self.allow("acct_a", "admin:accounts:view", "acct_a")
        host = type("Host", (), {"emit": lambda *_args: None})()
        core_services = CoreServices(
            identity=self.identity, authorization=self.auth, audit=host,
            client_context=self.client_context, resource_registry=self.registry,
            plugin_ports={"core.account_context": self.account_context_resolver})

        class Consumer:
            def register(self, context):
                captured.append(context.resources)
            def initialize(self, _context):
                return None
            def shutdown(self, _context):
                return None

        app = Flask("account-context-scope")
        manager = PluginManager(app, core_services, trusted_plugins=("maily",),
                                csrf_protector=SessionCSRF())
        manager.discover((PluginSource(self.maily_manifest, Consumer,
                                      port_keys=("core.account_context",)),))
        manager.activate(("maily",))
        context = self.account_context_resolver("acct_a")
        services = captured[0].own_services(context=context)
        self.assertEqual([row["id"] for row in services], ["maily-acct_a"])

        denied = []
        no_port = PluginManager(Flask("account-context-denied"),
            CoreServices(identity=self.identity, authorization=self.auth,
                          audit=host, client_context=self.client_context,
                          resource_registry=self.registry),
            trusted_plugins=("maily",), csrf_protector=SessionCSRF())
        class UnapprovedConsumer(Consumer):
            def register(self, plugin_context):
                denied.append(plugin_context.resources)
        no_port.discover((PluginSource(self.maily_manifest, UnapprovedConsumer),))
        no_port.activate(("maily",))
        with self.assertRaises(ResourceRegistryDenied):
            denied[0].own_services(context=context)


if __name__ == "__main__":
    unittest.main()
