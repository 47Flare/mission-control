from contextlib import closing
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import tempfile
import unittest

from flask import Flask, request

from core.contracts import AuthorizationDecision, ClientContext, Identity
from core.domain_ownership import DomainOwnershipStore
from core.domain_routes import (_account_domain_service_projection,
                                _candidate_resources, register_domain_routes)


class IdentityService:
    def __init__(self):
        self.identity = Identity("synthetic-admin", None, "superadmin", True)

    def current_identity(self):
        return self.identity


class Authorization:
    def __init__(self, identity):
        self.identity = identity
        self.allowed_admin_accounts = {"acct-a", "acct-b"}
        self.client_permissions = {"acct-a": {"domain-watcher:view", "domain-watcher:add",
                                              "maily:read"},
                                  "acct-b": {"domain-watcher:view", "domain-watcher:add"}}

    def authorize(self, authorization_request):
        identity = authorization_request.identity
        permission = authorization_request.permission
        if identity.role == "superadmin":
            allowed = permission == "admin:core" or (
                permission == "admin:accounts:view"
                and authorization_request.client.access_account_id in self.allowed_admin_accounts)
        else:
            allowed = (authorization_request.client is not None
                       and permission in self.client_permissions.get(
                           authorization_request.client.access_account_id, set()))
        return AuthorizationDecision(bool(allowed))


class ClientAccess:
    def __init__(self, identity):
        self.identity = identity

    def current_context(self):
        if self.identity.identity.role != "client":
            return None
        return {"account_id": self.identity.identity.account_id, "name": "Synthetic"}


class Csrf:
    def token(self):
        return "csrf-test-token"

    def validate_current_request(self):
        return request.method == "GET" or request.form.get("csrf") == self.token()


class Administration:
    def __init__(self, identity, authorization):
        self.identity, self.authorization = identity, authorization
        self.active_accounts = {"acct-a", "acct-b"}
        self.permissions = authorization.client_permissions

    def account_is_active(self, account_id):
        return account_id in self.active_accounts

    def resource_service_id_for_key(self, account_id, service_key, plugin_id):
        expected = {("domain-watcher", "domain-watcher.domains"): "service-domain-watcher",
                    ("maily", "maily.email"): "service-maily"}
        return expected.get((plugin_id, service_key)) if account_id in self.active_accounts else None

    def resource_service_is_active(self, account_id, service_id, plugin_id):
        expected = {"domain-watcher": "service-domain-watcher", "maily": "service-maily"}
        return account_id in self.active_accounts and expected.get(plugin_id) == service_id

    def resource_services_for_account(self, account_id):
        if account_id not in self.active_accounts:
            return ()
        return ({"id": "service-domain-watcher", "plugin_id": "domain-watcher",
                 "status": "active", "catalog_status": "active",
                 "service_key": "domain-watcher.domains", "name": "Monitorização"},
                {"id": "service-maily", "plugin_id": "maily",
                 "status": "active", "catalog_status": "active",
                 "service_key": "maily.email", "name": "Email"})

    def has_permission(self, subject, account_id, permission):
        return (subject.startswith("synthetic-client")
                and permission in self.permissions.get(account_id, set()))

    def snapshot(self):
        return {"accounts": ({"id": account, "name": account, "status": "active"}
                             for account in sorted(self.active_accounts))}


class DomainRoutesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.active_accounts = {"acct-a", "acct-b"}
        self.store = DomainOwnershipStore(
            Path(self.temp.name) / "domains.sqlite3",
            account_is_active=lambda account_id: account_id in self.active_accounts)
        self.store.initialize_schema()
        self.domain_a = self.store.associate_admin(
            "acct-a", "a.synthetic.test", "admin", "synthetic test setup", confirmed=True)
        self.domain_b = self.store.associate_admin(
            "acct-b", "b.synthetic.test", "admin", "synthetic test setup", confirmed=True)
        self.identity = IdentityService()
        self.authorization = Authorization(self.identity)
        self.administration = Administration(self.identity, self.authorization)
        self.audit_events = []
        self.app = Flask(__name__, template_folder=str(
            Path(__file__).resolve().parents[1] / "templates"))
        self.app.testing = True
        self.app.extensions["47flare.plugin_manager"] = SimpleNamespace(
            services=SimpleNamespace(identity=self.identity, authorization=self.authorization,
                                     audit=SimpleNamespace(emit=lambda *args: self.audit_events.append(args))),
            states={"domain-watcher": "enabled", "maily": "enabled"},
            sources={
                "domain-watcher": SimpleNamespace(manifest=SimpleNamespace(
                    permissions=("domain-watcher:view", "domain-watcher:add"),
                    resource_types=({"id": "domain", "metadata": {"fqdn": "string"}},))),
                "maily": SimpleNamespace(manifest=SimpleNamespace(
                    permissions=("maily:read",),
                    resource_types=({"id": "maily.domain", "domain_key": "domain",
                                     "metadata": {"domain": "string"}},))),
            },
            permissions={"domain-watcher:view", "domain-watcher:add"})
        self.app.extensions["47flare.csrf"] = Csrf()
        self.app.extensions["47flare.client_access"] = ClientAccess(self.identity)
        self.app.extensions["47flare.resource_registry"] = None
        register_domain_routes(self.app, self.administration, self.store, SimpleNamespace())
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def test_superadmin_requires_account_specific_view_authorization(self):
        self.authorization.allowed_admin_accounts = {"acct-a"}
        self.assertEqual(self.client.get(
            "/dashboard/admin/core/accounts/acct-a/domains").status_code, 200)
        self.assertEqual(self.client.get(
            "/dashboard/admin/core/accounts/acct-b/domains").status_code, 404)

    def test_client_list_is_bound_to_authenticated_account_not_query_parameter(self):
        self.identity.identity = Identity("synthetic-client-a", "acct-a", "client", True)
        response = self.client.get("/dashboard/client/domains?account_id=acct-b")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("a.synthetic.test", body)
        self.assertNotIn("b.synthetic.test", body)

    def test_client_domain_page_uses_active_registry_services_and_product_labels(self):
        self.identity.identity = Identity("synthetic-client-a", "acct-a", "client", True)
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.sources = {
            "maily": SimpleNamespace(manifest=SimpleNamespace(permissions=("maily:read",),
                resource_types=(
                {"id": "maily.domain", "domain_key": "domain",
                 "metadata": {"domain": "string"}},))),
            "domain-watcher": SimpleNamespace(manifest=SimpleNamespace(
                permissions=("domain-watcher:view", "domain-watcher:add"),
                resource_types=(
                {"id": "domain", "metadata": {"fqdn": "string"}},))),
        }

        class Registry:
            def client_account_domain_snapshot(self, *, account_id, identity,
                                               domain_keys_by_type):
                if account_id != "acct-a" or identity.account_id != account_id:
                    raise ValueError("wrong account")
                return ({"id": "maily-domain-a", "type": "maily.domain",
                         "provider_id": "maily", "service_id": "service-maily",
                         "domain": "a.synthetic.test"},)

        self.app.extensions["47flare.resource_registry"] = Registry()
        response = self.client.get("/dashboard/client/domains?service=maily.email")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("a.synthetic.test", body)
        self.assertIn("Email", body)
        self.assertNotIn("b.synthetic.test", body)
        self.assertNotIn("maily-domain-a", body)
        self.assertNotIn("plugin_id", body)

    def test_domain_page_remains_core_owned_after_legacy_directory_cutover(self):
        self.identity.identity = Identity("synthetic-client-a", "acct-a", "client", True)
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("UPDATE core_domain_migration_control SET legacy_read_retired=1")
            db.commit()
        self.administration.permissions["acct-a"].add("maily:read")
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.states = {"maily": "enabled"}

        class Registry:
            def client_account_domain_snapshot(self, *, account_id, identity,
                                               domain_keys_by_type):
                return ({"id": "private-resource-ref", "type": "maily.domain",
                         "provider_id": "maily", "service_id": "service-maily",
                         "domain": "maily-only.synthetic.test"},)

        self.app.extensions["47flare.resource_registry"] = Registry()
        response = self.client.get("/dashboard/client/domains")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("maily-only.synthetic.test", body)
        self.assertIn("Email", body)
        self.assertNotIn("private-resource-ref", body)

    def test_client_cannot_enter_admin_routes_or_verify_another_accounts_request(self):
        pending = self.store.request_client_verification(
            "acct-a", "pending-a.synthetic.test", "synthetic-client-a")
        self.identity.identity = Identity("synthetic-client-b", "acct-b", "client", True)
        self.assertEqual(self.client.get(
            "/dashboard/admin/core/accounts/acct-a/domains").status_code, 403)
        response = self.client.post(
            f"/dashboard/client/domains/{pending['id']}/verify",
            data={"csrf": "csrf-test-token", "token": pending["token"]})
        self.assertEqual(response.status_code, 303)
        with closing(sqlite3.connect(self.store.path)) as db:
            state, owner = db.execute(
                "SELECT state,account_id FROM core_domain_ownership WHERE id=?",
                (pending["id"],)).fetchone()
        self.assertEqual((state, owner), ("pending_verification", "acct-a"))

    def test_superadmin_post_requires_csrf_and_transfer_authority_on_both_accounts(self):
        no_csrf = self.client.post("/dashboard/admin/core/accounts/acct-a/domains",
            data={"domain": "new.synthetic.test", "reason": "synthetic E2E setup",
                  "confirm_association": "yes"})
        self.assertEqual(no_csrf.status_code, 400)
        self.authorization.allowed_admin_accounts = {"acct-a"}
        blocked = self.client.post(
            f"/dashboard/admin/core/accounts/acct-a/domains/{self.domain_a['id']}/transfer",
            data={"csrf": "csrf-test-token", "target_account_id": "acct-b",
                  "confirm_domain": "a.synthetic.test", "reason": "synthetic E2E transfer"})
        self.assertEqual(blocked.status_code, 404)
        self.assertEqual(self.store.get_for_account(self.domain_a["id"], "acct-a")["state"], "active")

    def test_superadmin_association_uses_official_sanitized_audit_shape(self):
        response = self.client.post("/dashboard/admin/core/accounts/acct-a/domains",
            data={"csrf": "csrf-test-token", "domain": "new.synthetic.test",
                  "reason": "synthetic E2E setup", "confirm_association": "yes"})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.store.list_for_account("acct-a", search="new.synthetic.test")["total"], 1)
        event, fields = self.audit_events[-1]
        self.assertEqual(event, "domain_ownership.association_created")
        self.assertEqual(set(fields), {"actor_hash", "result"})
        self.assertNotIn("synthetic-admin", repr(fields))

    def test_invalid_domain_is_a_sanitized_client_error_not_server_error(self):
        response = self.client.post("/dashboard/admin/core/accounts/acct-a/domains",
            data={"csrf": "csrf-test-token", "domain": "https://not-a-domain",
                  "reason": "synthetic E2E setup", "confirm_association": "yes"})
        self.assertEqual(response.status_code, 303)
        self.assertIn("error=domain_name_invalid", response.headers["Location"])

    def test_service_binding_uses_domain_watcher_fqdn_registry_contract(self):
        calls = []
        resource = {"provider_id": "domain-watcher", "type": "domain",
            "status": "active", "provider_active": True,
            "provider_epoch_current": True, "service_id": "service-domain-watcher", "id": "res-a"}
        registry = SimpleNamespace(
            admin_account_snapshot=lambda account: {"resources": [resource]},
            resolve_active_resource_metadata=lambda **values: (
                calls.append(values) or {"fqdn": "domains.example.test"}))
        manager = SimpleNamespace(states={"domain-watcher": "enabled"})
        manager.sources = {"domain-watcher": SimpleNamespace(manifest=SimpleNamespace(
            resource_types=({"id": "domain", "metadata": {"fqdn": "string"}},)))}
        candidates = _candidate_resources(
            "acct-a", "domains.example.test", store=self.administration,
            registry=registry, manager=manager)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["service_key"], "domain-watcher.domains")
        self.assertEqual(calls[0]["allowed_metadata_keys"], ("fqdn",))

    def test_service_binding_uses_maily_domain_contract_and_rejects_mismatches(self):
        domain = self.store.associate_admin(
            "acct-a", "domains.example.test", "admin", "synthetic test", confirmed=True)
        calls = []
        registry = SimpleNamespace(
            admin_account_snapshot=lambda account: {"resources": [{
                "provider_id": "maily", "type": "maily.domain", "status": "active",
                "provider_active": True, "provider_epoch_current": True,
                "service_id": "service-maily", "id": "maily-domain"}]},
            resolve_active_resource_metadata=lambda **values: (
                calls.append(values) or {"domain": "domains.example.test"}))
        candidates = _candidate_resources(
            "acct-a", "domains.example.test", store=self.administration,
            registry=registry, manager=SimpleNamespace(states={"maily": "enabled"},
                sources={"maily": SimpleNamespace(manifest=SimpleNamespace(resource_types=(
                    {"id": "maily.domain", "domain_key": "domain",
                     "metadata": {"domain": "string"}},))) }))
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["service_key"], "maily.email")
        self.assertEqual(calls[0]["allowed_metadata_keys"], ("domain",))
        linked = self.store.link_service_resource(
            domain_id=domain["id"], account_id="acct-a", actor_id="admin",
            plugin_id=candidates[0]["plugin_id"], service_id=candidates[0]["service_id"],
            resource_id=candidates[0]["resource_id"], resource_type=candidates[0]["type"])
        self.assertEqual(linked["resource_id"], "maily-domain")

        bad_registry = SimpleNamespace(
            admin_account_snapshot=lambda account: {"resources": [{
                "provider_id": "maily", "type": "maily.domain", "status": "active",
                "provider_active": True, "provider_epoch_current": True,
                "service_id": "service-maily", "id": "maily-domain-2"}]},
            resolve_active_resource_metadata=lambda **values: {"domain": "another.example.test"})
        candidates = _candidate_resources(
            "acct-a", "domains.example.test", store=self.administration,
            registry=bad_registry, manager=SimpleNamespace(states={"maily": "enabled"},
                sources={"maily": SimpleNamespace(manifest=SimpleNamespace(resource_types=(
                    {"id": "maily.domain", "domain_key": "domain",
                     "metadata": {"domain": "string"}},))) }))
        self.assertEqual(candidates, ())

    def test_customer_domain_services_are_derived_from_account_scoped_registry(self):
        resources = {
            "acct-a": [
                {"provider_id": "maily", "type": "maily.domain", "status": "active",
                 "service_id": "maily-a", "id": "maily-domain-a",
                 "domain": "shared.synthetic.test"},
                {"provider_id": "domain-watcher", "type": "domain", "status": "active",
                 "service_id": "watcher-a", "id": "watcher-domain-a",
                 "domain": "shared.synthetic.test"}],
            "acct-b": [{"provider_id": "maily", "type": "maily.domain", "status": "active",
                        "service_id": "maily-b", "id": "maily-domain-b",
                        "domain": "other.synthetic.test"}],
        }
        snapshots = []

        class Registry:
            def client_account_domain_snapshot(self, *, account_id, identity,
                                               domain_keys_by_type):
                snapshots.append(account_id)
                self.assert_safe_identity(identity, account_id)
                return resources[account_id]

            @staticmethod
            def assert_safe_identity(identity, account_id):
                if identity.role != "client" or identity.account_id != account_id:
                    raise ValueError("context mismatch")

        services = {
            "acct-a": [
                {"id": "maily-a", "plugin_id": "maily", "status": "active",
                 "catalog_status": "active", "service_key": "maily.email", "name": "Email"},
                {"id": "watcher-a", "plugin_id": "domain-watcher", "status": "active",
                 "catalog_status": "active", "service_key": "domain-watcher.domains",
                 "name": "Monitorização"}],
            "acct-b": [{"id": "maily-b", "plugin_id": "maily", "status": "active",
                        "catalog_status": "active", "service_key": "maily.email", "name": "Email"}],
        }

        class Store:
            permissions = {
                "acct-a": {"maily:read", "domain-watcher:view"},
                "acct-b": {"maily:read"},
            }

            def resource_services_for_account(self, account_id):
                return services[account_id]

            def resource_service_is_active(self, account_id, service_id, plugin_id):
                return any(row["id"] == service_id and row["plugin_id"] == plugin_id
                           for row in services[account_id])

            def has_permission(self, subject_id, account_id, permission):
                return permission in self.permissions.get(account_id, set())

        manager = SimpleNamespace(states={"maily": "enabled", "domain-watcher": "enabled"},
            sources={
                "maily": SimpleNamespace(manifest=SimpleNamespace(
                    permissions=("maily:read",), resource_types=(
                        {"id": "maily.domain", "metadata": {"domain": "string"},
                         "domain_key": "domain"},))),
                "domain-watcher": SimpleNamespace(manifest=SimpleNamespace(
                    permissions=("domain-watcher:view",), resource_types=(
                        {"id": "domain", "metadata": {"fqdn": "string"}},))),
            })
        projection, options, available = _account_domain_service_projection(
            "acct-a", identity=Identity("synthetic-a", "acct-a", "client", True),
            store=Store(), registry=Registry(), manager=manager)
        self.assertTrue(available)
        self.assertEqual({row["key"] for row in projection["shared.synthetic.test"]},
                         {"maily.email", "domain-watcher.domains"})
        self.assertEqual({row["key"] for row in options},
                         {"maily.email", "domain-watcher.domains"})
        other, _other_options, _ = _account_domain_service_projection(
            "acct-b", identity=Identity("synthetic-b", "acct-b", "client", True),
            store=Store(), registry=Registry(), manager=manager)
        self.assertEqual(tuple(other), ("other.synthetic.test",))
        Store.permissions["acct-a"] = {"maily:read"}
        only_mail, mail_options, _ = _account_domain_service_projection(
            "acct-a", identity=Identity("synthetic-a", "acct-a", "client", True),
            store=Store(), registry=Registry(), manager=manager)
        self.assertEqual({row["key"] for row in only_mail["shared.synthetic.test"]},
                         {"maily.email"})
        self.assertEqual({row["key"] for row in mail_options}, {"maily.email"})
        self.assertEqual(snapshots, ["acct-a", "acct-b", "acct-a"])

    def test_domain_service_filter_uses_registry_domains_before_pagination(self):
        email = self.store.list_for_account("acct-a", service_domains=("a.synthetic.test",))
        missing = self.store.list_for_account("acct-a", service_domains=())
        foreign = self.store.list_for_account("acct-a", service_domains=("b.synthetic.test",))
        self.assertEqual(tuple(row["canonical_domain"] for row in email["rows"]),
                         ("a.synthetic.test",))
        self.assertEqual(missing["total"], 0)
        self.assertEqual(foreign["total"], 0)

    def test_service_binding_rejects_unknown_registry_resource_type(self):
        domain = self.store.associate_admin(
            "acct-a", "domains.example.test", "admin", "synthetic test", confirmed=True)
        with self.assertRaises(Exception) as rejected:
            self.store.link_service_resource(
                domain_id=domain["id"], account_id="acct-a", actor_id="admin",
                plugin_id="maily", service_id="maily-service", resource_id="maily-domain",
                resource_type="maily.mailbox")
        self.assertEqual(getattr(rejected.exception, "code", None),
                         "domain_service_binding_invalid")


if __name__ == "__main__":
    unittest.main()
