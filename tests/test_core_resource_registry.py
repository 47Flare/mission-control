from concurrent.futures import ThreadPoolExecutor
import shutil
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from core.contracts import (AuthorizationDecision, AuthorizationRequest,
                            ClientContext, CoreServices, Identity)
from core.plugin_registry import (PluginManifestError, manifest_from_mapping)
from core.plugins import PluginContext, PluginManager, PluginSource
from core.resource_registry import (ResourceRegistryConflict,
                                    ResourceRegistryDenied,
                                    SQLiteResourceRegistry)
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
        self.active = {name: True for name in ("core", "filer", "domainer", "sql-eler", "maily")}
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
        self.maily_manifest = manifest("maily", permissions=("maily:read",),
                                       services=("maily.inventory", "maily.archive"))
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
        }
        for account in ("acct_a", "acct_b"):
            for plugin in ("filer", "domainer", "sql-eler", "maily"):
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

    def _domain_hosting_pair(self):
        domain = self.views["domainer"].register(
            "acct_a", "domainer-acct_a", "domain", "domain-change-feed",
            {"fqdn": "feed.example.test"})
        hosting = self.views["filer"].register(
            "acct_a", "filer-acct_a", "hosting", "hosting-change-feed",
            {"label": "feed-hosting"})
        return domain, hosting

    def test_relation_changes_are_transactional_minimal_and_noop_safe(self):
        domain, hosting = self._domain_hosting_pair()
        relation = self.views["domainer"].relate(
            domain.id, "domainer.domain.hosted_on", hosting.id)
        self.views["domainer"].relate(
            domain.id, "domainer.domain.hosted_on", hosting.id)
        db = self.registry._connect()
        try:
            rows = db.execute("SELECT * FROM core_resource_change_outbox "
                              "WHERE relation_id=? ORDER BY sequence",
                              (relation.id,)).fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["event_type"], "core.resource.relation.attached")
            self.assertEqual(rows[0]["source_id"], domain.id)
            self.assertEqual(rows[0]["target_id"], hosting.id)
            self.assertNotIn("feed.example.test", repr(dict(rows[0])))
        finally:
            db.close()

        next_state = dict(self.active)
        next_state["domainer"] = False
        self.registry.synchronize_lifecycle(next_state)
        db = self.registry._connect()
        try:
            rows = db.execute("SELECT event_type,relation_state,producer_id "
                              "FROM core_resource_change_outbox "
                              "WHERE relation_id=? ORDER BY sequence",
                              (relation.id,)).fetchall()
            self.assertEqual([tuple(row) for row in rows], [
                ("core.resource.relation.attached", "active", "domainer"),
                ("core.resource.revoked", "provider_unavailable", "core"),
            ])
        finally:
            db.close()

    def test_relation_write_rolls_back_when_change_outbox_fails(self):
        domain, hosting = self._domain_hosting_pair()
        with patch("core.resource_registry._record_resource_change",
                   side_effect=RuntimeError("synthetic outbox failure")):
            with self.assertRaisesRegex(RuntimeError, "synthetic outbox failure"):
                self.views["domainer"].relate(
                    domain.id, "domainer.domain.hosted_on", hosting.id)
        db = self.registry._connect()
        try:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM core_resource_relations WHERE source_id=? AND target_id=?",
                (domain.id, hosting.id)).fetchone()[0], 0)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM core_resource_change_outbox").fetchone()[0], 0)
        finally:
            db.close()

    def test_relation_detach_appends_a_tombstone(self):
        domain, hosting = self._domain_hosting_pair()
        relation = self.views["domainer"].relate(
            domain.id, "domainer.domain.hosted_on", hosting.id)
        self.views["domainer"].unrelate(relation.id)
        db = self.registry._connect()
        try:
            rows = db.execute("SELECT event_type,relation_state,relation_revision "
                              "FROM core_resource_change_outbox WHERE relation_id=? "
                              "ORDER BY sequence", (relation.id,)).fetchall()
            self.assertEqual([tuple(row) for row in rows], [
                ("core.resource.relation.attached", "active", 1),
                ("core.resource.relation.detached", "detached", 2),
            ])
        finally:
            db.close()

    def test_related_resource_metadata_change_appends_update_event(self):
        domain, hosting = self._domain_hosting_pair()
        relation = self.views["domainer"].relate(
            domain.id, "domainer.domain.hosted_on", hosting.id)
        updated = self.views["domainer"].register(
            "acct_a", "domainer-acct_a", "domain", "domain-change-feed",
            {"fqdn": "renamed.example.test"})
        self.assertEqual(updated.revision, domain.revision + 1)
        db = self.registry._connect()
        try:
            rows = db.execute("SELECT event_type,relation_state,source_revision,"
                              "target_revision,producer_id FROM core_resource_change_outbox "
                              "WHERE relation_id=? ORDER BY sequence", (relation.id,)).fetchall()
            self.assertEqual([tuple(row) for row in rows], [
                ("core.resource.relation.attached", "active", 1, 1, "domainer"),
                ("core.resource.updated", "active", 2, 1, "domainer"),
            ])
            self.assertNotIn("renamed.example.test", repr([dict(row) for row in rows]))
        finally:
            db.close()

    def test_revoking_a_related_resource_appends_a_minimal_tombstone(self):
        domain, hosting = self._domain_hosting_pair()
        relation = self.views["domainer"].relate(
            domain.id, "domainer.domain.hosted_on", hosting.id)
        self.views["domainer"].update(
            domain.id, expected_revision=domain.revision, status="revoked")
        db = self.registry._connect()
        try:
            rows = db.execute("SELECT event_type,relation_state,source_id,target_id "
                              "FROM core_resource_change_outbox WHERE relation_id=? "
                              "ORDER BY sequence", (relation.id,)).fetchall()
            self.assertEqual([tuple(row) for row in rows], [
                ("core.resource.relation.attached", "active", domain.id, hosting.id),
                ("core.resource.revoked", "resource_revoked", domain.id, hosting.id),
            ])
        finally:
            db.close()

    def view(self, plugin, plugin_manifest, readable=(), relations=()):
        return self.registry.for_plugin(
            plugin, plugin_manifest, readable_types=tuple(readable),
            readable_relations=tuple(relations), identity=self.identity,
            client_context=self.client_context, authorization=self.auth,
            account_context_resolver=self.account_context_resolver,
            active_plugin=lambda name: self.active.get(name) is True)

    def register(self, plugin, account, type_, ref, metadata):
        service = f"{plugin}-{account}"
        return self.views[plugin].register(account, service, type_, ref, metadata)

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
        self.views["domainer"].relate(
            domain_b.id, "domainer.domain.hosted_on", hosting_b.id)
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
