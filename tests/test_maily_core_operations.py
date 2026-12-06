"""Core v1 write authorization stays scoped and uses Maily private storage."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from flask import Flask
from jinja2 import ChoiceLoader, DictLoader
from core.contracts import ClientContext
from maily.handlers import email_manager
from maily.migrations import MIGRATIONS
from maily.services.core_write_authorization import (
    WriteAuthorizationDenied, authorize_domain_operation,
    authorize_mailbox_operation, request_write_authorized,
)
from maily_core_test_host import MemoryPluginStorage


class Resources:
    def __init__(self):
        self.service_id = "svc-lab"
        self.revoked = set()

    def resolve_service_id(self, _key, *, permission, context=None):
        return self.service_id

    def own_services(self, *, permission=None, context=None):
        return ({"id": self.service_id, "service_key": "maily.email"},)

    def get(self, resource_id, *, permission):
        return None if resource_id in self.revoked else {"id": resource_id}

    def register(self, _account_id, _service_id, _kind, external_ref, _metadata):
        return SimpleNamespace(id="new-resource-" + external_ref, revision=1)

    def invalidate(self, _resource_id, *, expected_revision):
        self.revoked.add(_resource_id)


class CoreWriteTests(unittest.TestCase):
    def setUp(self):
        self.storage = MemoryPluginStorage()
        self.storage.migrate(MIGRATIONS)
        self.resources = Resources()
        self.context = ClientContext("account-lab", "account-lab", False)
        self.config = {"STALWART_WRITE_SCOPE": json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": "meireles.47flare.com",
            "operations": ["mailbox.quota"],
        })}
        self.provider = Mock()
        self.provider.read_individual_identity.return_value = {
            "id": "remote-box", "emails": ["maily-test@meireles.47flare.com"],
            "quota": 100, "usedQuota": 10,
        }
        self.provider.read_only_inventory.return_value = {
            "domains": [{"id": "domain-remote", "name": "meireles.47flare.com"}],
            "accounts": [{"id": "remote-box", "name": "maily-test@meireles.47flare.com",
                          "emails": ["maily-test@meireles.47flare.com"], "quota": 100,
                          "usedQuota": 10}],
        }
        self.provider.set_quota.return_value = {"state": "confirmed"}
        self.limits = {
            "mailboxes": {"value": 3, "unit": "count"},
            "storage": {"value": 3 * 1024**3, "unit": "bytes"},
        }
        self.services = SimpleNamespace(
            resource_context=self.resources,
            entitlements=SimpleNamespace(limits_for_service=lambda *_a, **_k: {
                **self.limits,
            }),
            plugin_storage=self.storage,
            account_context=lambda _account: self.context,
            account_directory=SimpleNamespace(list_active=lambda: (
                {"id": "account-lab", "name": "Maily Laboratory 20261118"},)),
            identity=SimpleNamespace(
                current_identity=lambda: SimpleNamespace(
                    authenticated=True, role="superadmin"),
                is_superadmin=lambda: True,
                admin_subject=lambda: "synthetic-admin",
                csrf_token=lambda: "csrf",
            ),
            authorization=SimpleNamespace(
                require_superadmin=lambda: None, require_csrf=lambda: None,
                has_current_permission=lambda *_a: True,
            ),
            configuration=SimpleNamespace(
                get=lambda key, default=None: self.config.get(key, default),
            ),
            audit=SimpleNamespace(record=Mock()),
        )
        self.app = Flask(__name__, template_folder="../maily/templates")
        self.app.testing = True
        self.app.jinja_loader = ChoiceLoader([self.app.jinja_loader, DictLoader({
            "client_base.html": "{% block content %}{% endblock %}",
            "admin_base.html": "{% block content %}{% endblock %}",
        })])
        self.app.extensions["maily.core"] = self.services
        read, manage = email_manager.create_plugin_blueprints()
        self.app.register_blueprint(read)
        self.app.register_blueprint(manage)
        with self.storage.transaction() as db:
            db.execute("""INSERT INTO maily_domain_service_links
                (domain,account_id,service_id,resource_id,created_at,association_id,
                 resource_revision,state,registry_state)
                VALUES(?,?,?,?,?,? ,1,'active','active')""",
                ("meireles.47flare.com", "account-lab", "svc-lab", "domain-resource",
                 "now", "domain-assoc"))
            db.execute("""INSERT INTO maily_mailbox_service_links
                (association_id,domain,remote_id,address,account_id,service_id,
                 resource_id,resource_revision,registry_state,state,created_at)
                VALUES(?,?,?,?,?,?,?,1,'active','active','now')""",
                ("mailbox-assoc", "meireles.47flare.com", "remote-box",
                 "maily-test@meireles.47flare.com", "account-lab", "svc-lab",
                 "mailbox-resource"))

    def install_action_context(self, principal, *, action_id="mailbox.quota",
                               resource_id="mailbox-resource", client=None,
                               service_id="svc-lab", flags=None):
        client = client or self.context
        flags = flags or {"family": True, "permission": True,
                          "entitlement": True, "resource": True}
        core_identity = SimpleNamespace(
            subject_id=principal.identity.subject_id,
            role=principal.identity.role, authenticated=True)
        action_context = SimpleNamespace(
            plugin_id="maily", action_id="maily." + action_id,
            service_key="maily.email", service_id=service_id,
            capability="email:manage", identity=core_identity, client=client,
            permissions=frozenset({"email:view", "email:manage"}),
            resource_refs=(("maily.mailbox", resource_id),),
            confirmation_class=("destructive" if action_id in {
                "mailbox.alias.delete", "mailbox.delete"} else "sensitive"),
            confirmation_policy_version="a" * 64,
            authorize=lambda _request: SimpleNamespace(
                allowed=all(flags[key] for key in ("family", "permission", "resource"))),
            authorize_permission=lambda permission, service_id: (
                permission == "email:manage" and service_id == action_context.service_id
                and flags["family"] and flags["permission"] and flags["entitlement"]),
        )
        host_services = SimpleNamespace(
            assistant_action_context=action_context,
            identity=SimpleNamespace(current_identity=lambda: core_identity),
            client_context=lambda: client,
            authorization=SimpleNamespace(authorize=action_context.authorize),
        )
        self.services.plugin_context = SimpleNamespace(services=host_services)
        return flags, action_context

    def test_authorized_scoped_operation_reaches_jmap_adapter(self):
        from maily.adapters import stalwart_write

        with patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_UPDATE_ENABLED", True), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            response = self.app.test_client().post(
                "/dashboard/email/meireles.47flare.com/accounts/operations",
                data={"action": "quota", "remote_id": "remote-box",
                      "address": "maily-test@meireles.47flare.com", "quota_bytes": "200",
                      "idempotency_key": "a" * 32})
        self.assertEqual(response.status_code, 303)
        self.provider.set_quota.assert_called_once_with(
            "maily-test@meireles.47flare.com", "remote-box", 200)
        with self.storage.transaction() as db:
            row = db.execute("SELECT state FROM maily_remote_operations").fetchone()
        self.assertEqual(row["state"], "confirmed")

    def test_superadmin_mailbox_create_uses_owned_link_without_consumer_resource_get(self):
        address = "maily-new@meireles.47flare.com"
        self.config["STALWART_WRITE_SCOPE"] = json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": "meireles.47flare.com", "operations": ["mailbox.create"],
        })
        self.resources.get = Mock(side_effect=RuntimeError("client_context_required"))
        self.provider.create_individual.return_value = {"id": "remote-new-box"}
        self.provider.read_individual_identity.return_value = {
            "id": "remote-new-box", "type": "individual", "emails": [address],
            "quota": 512 * 1024**2,
        }

        with patch.object(email_manager, "_write_adapter", return_value=self.provider):
            response = self.app.test_client().post(
                "/dashboard/email/meireles.47flare.com/accounts",
                data={"csrf": "csrf", "idempotency_key": "b" * 32,
                      "address": address,
                      "password": "Synthetic-Maily-Create-Password-2031!",
                      "password_confirmation": "Synthetic-Maily-Create-Password-2031!",
                      "quota_bytes": str(512 * 1024**2)},
            )

        self.assertEqual(response.status_code, 303)
        self.provider.create_individual.assert_called_once_with(
            address, 512 * 1024**2,
            password="Synthetic-Maily-Create-Password-2031!")
        self.resources.get.assert_not_called()
        with self.storage.transaction() as db:
            operation = db.execute(
                "SELECT id,state,remote_id,quota_bytes FROM maily_remote_account_creates "
                "WHERE address=? COLLATE NOCASE", (address,)).fetchone()
            account = db.execute(
                "SELECT address,quota_bytes FROM email_accounts WHERE address=? COLLATE NOCASE",
                (address,),
            ).fetchone()
        self.assertEqual((operation["state"], operation["remote_id"],
                          operation["quota_bytes"]),
                         ("confirmed", "remote-new-box", 512 * 1024**2))
        self.assertEqual((account["address"], account["quota_bytes"]),
                         (address, 512 * 1024**2))
        audit_call = self.services.audit.record.call_args
        self.assertEqual(audit_call.args[1:3],
                         ("account_create.confirmed", operation["id"]))
        self.assertIn(f"correlation_id={operation['id']}", audit_call.args[3])
        self.assertIn(f"operation_id={operation['id']}", audit_call.args[3])

    def test_superadmin_create_reauthorization_uses_open_real_core_storage_connection(self):
        """Catch the production-only failure hidden by the in-memory test host."""
        from core.plugin_storage import SQLitePluginStorageProvider
        address = "maily-new@meireles.47flare.com"
        domain = "meireles.47flare.com"
        self.config["STALWART_WRITE_SCOPE"] = json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": domain, "operations": ["mailbox.create"],
        })
        self.provider.read_only_inventory.return_value = {"domains": [], "accounts": []}
        self.provider.create_individual.return_value = {"id": "remote-new-box"}
        self.provider.read_individual_identity.return_value = {
            "id": "remote-new-box", "type": "individual", "emails": [address],
            "quota": 512 * 1024**2,
        }
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1] / "devdata") as tempdir:
            storage = SQLitePluginStorageProvider(tempdir).for_plugin("maily")
            storage.migrate(MIGRATIONS)
            with storage.transaction() as db:
                db.execute("""INSERT INTO maily_domain_service_links
                    (domain,account_id,service_id,resource_id,created_at,association_id,
                     resource_revision,state,registry_state)
                    VALUES(?,?,?,?,?,? ,1,'active','active')""",
                    (domain, "account-lab", "svc-lab", "domain-resource", "now", "domain-assoc"))
            self.services.plugin_storage = storage
            with patch.object(email_manager, "_write_adapter", return_value=self.provider):
                response = self.app.test_client().post(
                    "/dashboard/email/" + domain + "/accounts",
                    data={"csrf": "csrf", "idempotency_key": "c" * 32,
                          "address": address,
                          "password": "Synthetic-Maily-Create-Password-2032!",
                          "password_confirmation": "Synthetic-Maily-Create-Password-2032!",
                          "quota_value": "512", "quota_unit": "MiB"},
                )
            self.assertEqual(response.status_code, 303, response.get_data(as_text=True))
            self.provider.create_individual.assert_called_once()
            with storage.transaction() as db:
                op = db.execute("SELECT state,remote_id FROM maily_remote_account_creates WHERE address=?", (address,)).fetchone()
            self.assertEqual((op["state"], op["remote_id"]), ("confirmed", "remote-new-box"))
            with self.app.test_request_context():
                with storage.transaction() as db:
                    saved_scope = db.execute(
                        "SELECT domain_association_id FROM maily_remote_operation_scopes "
                        "WHERE operation_id=(SELECT id FROM maily_remote_account_creates WHERE address=?)",
                        (address,)).fetchone()
                with self.assertRaises(sqlite3.ProgrammingError):
                    db.execute("SELECT 1")
                # This is what the former implementation did after leaving
                # the transaction: the real storage has closed this handle,
                # and the authorization helper fails closed on that SQLite error.
                from maily.services.remote_mail_operations import _account_create_authorised
                self.assertFalse(_account_create_authorised(
                    db, "account-lab", domain, saved_scope["domain_association_id"]))
        self.services.plugin_storage = self.storage

    def test_client_authorization_still_requires_resource_registry_get(self):
        from maily.services.mail_authorization import authorised

        self.services.identity.is_superadmin = lambda: False
        self.services.identity.current_identity = lambda: SimpleNamespace(
            authenticated=True, role="client")
        self.services.identity.current_account_context = lambda required=False: ClientContext(
            "account-lab", "account-lab", True)
        self.resources.get = Mock(return_value=None)
        with self.app.test_request_context():
            with self.storage.transaction() as db:
                self.assertFalse(authorised(db, "account-lab", "meireles.47flare.com"))
        self.resources.get.assert_called_once()

    def test_request_authorization_is_bound_to_exact_action_and_domain(self):
        with self.app.test_request_context():
            authorize_mailbox_operation("meireles.47flare.com", "remote-box",
                                        "maily-test@meireles.47flare.com", "mailbox.quota")
            self.assertTrue(request_write_authorized(
                "mailbox.quota", domain="meireles.47flare.com",
                mailbox_remote_id="remote-box"))
            self.assertFalse(request_write_authorized(
                "mailbox.password", domain="meireles.47flare.com"))
            self.assertFalse(request_write_authorized(
                "mailbox.quota", domain="other.example.test"))

    def test_oauth_action_context_reuses_mailbox_scope_without_web_session(self):
        from flask import g
        from maily.services.core_write_authorization import _account_context

        principal = SimpleNamespace(identity=SimpleNamespace(
            subject_id="synthetic-oauth-superadmin", role="superadmin", authenticated=True))
        with self.app.test_request_context():
            g.maily_services = self.services
            self.install_action_context(principal)
            self.assertEqual(_account_context("account-lab"), self.context)
            scope = authorize_mailbox_operation(
                "meireles.47flare.com", "remote-box",
                "maily-test@meireles.47flare.com", "mailbox.quota")
            self.assertEqual(scope.account_id, "account-lab")
            self.assertEqual(scope.mailbox_resource_id, "mailbox-resource")
            with self.assertRaises(WriteAuthorizationDenied):
                _account_context("account-other")

    def test_assistant_quota_candidate_uses_journal_and_replays_without_second_write(self):
        from flask import g
        from maily.assistant_actions import handlers_for_services

        principal = SimpleNamespace(identity=SimpleNamespace(
            subject_id="synthetic-oauth-superadmin", role="superadmin", authenticated=True))
        handler = handlers_for_services(self.services)["mailbox.quota"]
        self.install_action_context(principal)
        self.provider.read_only_inventory.return_value = {
            "domains": [{"id": "domain-remote", "name": "meireles.47flare.com"}],
            "accounts": [{"id": "remote-box", "name": "maily-test@meireles.47flare.com",
                          "domain": "meireles.47flare.com", "quota": 100,
                          "usedQuota": 10}],
        }
        self.provider.set_quota.return_value = {"state": "confirmed"}
        kwargs = {
            "parameters": {"expected_address": "maily-test@meireles.47flare.com",
                           "quota_bytes": 200},
            "principal": principal, "client": self.context,
            "resource_id": "mailbox-resource", "idempotency_key": "synthetic-mcp-key-01",
        }
        with self.app.test_request_context(), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            g.maily_services = self.services
            first = handler(**kwargs)
            replay = handler(**kwargs)
        self.assertEqual(first["state"], "confirmed")
        self.assertEqual(replay["state"], "confirmed")
        self.assertTrue(replay["replayed"])
        self.provider.set_quota.assert_called_once_with(
            "maily-test@meireles.47flare.com", "remote-box", 200)
        with self.storage.transaction() as db:
            states = [row[0] for row in db.execute(
                "SELECT state FROM maily_remote_operations ORDER BY created_at")]
        self.assertEqual(states, ["confirmed"])

    def test_assistant_write_candidate_rejects_account_b_before_provider_call(self):
        from flask import g
        from maily.assistant_actions import AssistantActionRefused, handlers_for_services

        client_b = ClientContext("account-b", "account-b", False)
        with self.storage.transaction() as db:
            db.execute("""INSERT INTO maily_mailbox_service_links
                (association_id,domain,remote_id,address,account_id,service_id,
                 resource_id,resource_revision,registry_state,state,created_at)
                VALUES(?,?,?,?,?,?,?,1,'active','active','now')""",
                ("mailbox-assoc-b", "other.example.test", "remote-box-b",
                 "box@other.example.test", "account-b", "svc-b", "mailbox-resource-b"))
        principal = SimpleNamespace(identity=SimpleNamespace(
            subject_id="synthetic-oauth-superadmin", role="superadmin", authenticated=True))
        handler = handlers_for_services(self.services)["mailbox.quota"]
        self.install_action_context(principal)
        with self.app.test_request_context(), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            g.maily_services = self.services
            with self.assertRaises(AssistantActionRefused) as refused:
                handler(parameters={"expected_address": "box@other.example.test",
                                    "quota_bytes": 200},
                        principal=principal, client=client_b,
                        resource_id="mailbox-resource-b",
                        idempotency_key="synthetic-mcp-key-02")
        self.assertEqual(getattr(refused.exception, "reason_code", None),
                         "authorization_denied")
        self.provider.set_quota.assert_not_called()

    def test_assistant_write_uses_exact_host_grant_for_non_lab_customer_resource(self):
        from flask import g
        from maily.assistant_actions import handlers_for_services

        address = "support@mail.customer.example"
        domain = "mail.customer.example"
        resource_id = "customer-mailbox-resource"
        client = ClientContext("account-customer", "account-customer", False)
        service_id = "svc-customer"
        with self.storage.transaction() as db:
            db.execute("""INSERT INTO maily_domain_service_links
                (domain,account_id,service_id,resource_id,created_at,association_id,
                 resource_revision,state,registry_state)
                VALUES(?,?,?,?,?,? ,1,'active','active')""",
                (domain, "account-customer", service_id, "customer-domain-resource",
                 "now", "customer-domain-assoc"))
            db.execute("""INSERT INTO maily_mailbox_service_links
                (association_id,domain,remote_id,address,account_id,service_id,
                 resource_id,resource_revision,registry_state,state,created_at)
                VALUES(?,?,?,?,?,?,?,1,'active','active','now')""",
                ("customer-mailbox-assoc", domain, "customer-remote-id", address,
                 "account-customer", service_id, resource_id))
        self.resources.service_id = service_id
        principal = SimpleNamespace(identity=SimpleNamespace(
            subject_id="synthetic-oauth-superadmin", role="superadmin", authenticated=True))
        self.install_action_context(principal, resource_id=resource_id, client=client,
                                    service_id=service_id)
        self.provider.read_only_inventory.return_value = {
            "domains": [{"id": "customer-domain-remote", "name": domain}],
            "accounts": [{"id": "customer-remote-id", "name": address,
                          "domain": domain, "quota": 100, "usedQuota": 10}],
        }
        self.provider.set_quota.return_value = {"state": "confirmed"}
        handler = handlers_for_services(self.services)["mailbox.quota"]
        with self.app.test_request_context(), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            g.maily_services = self.services
            result = handler(parameters={"expected_address": address, "quota_bytes": 200},
                principal=principal, client=client, resource_id=resource_id,
                idempotency_key="synthetic-customer-quota-01")
        self.assertEqual(result["state"], "confirmed")
        self.provider.set_quota.assert_called_once_with(address, "customer-remote-id", 200)

    def test_assistant_action_revocations_during_inventory_block_provider_write(self):
        from flask import g
        from maily.assistant_actions import handlers_for_services

        principal = SimpleNamespace(identity=SimpleNamespace(
            subject_id="synthetic-oauth-superadmin", role="superadmin", authenticated=True))
        handler = handlers_for_services(self.services)["mailbox.quota"]
        for revoked in ("family", "permission", "entitlement", "resource"):
            with self.subTest(revoked=revoked):
                self.provider.reset_mock()
                flags, _ctx = self.install_action_context(principal)
                self.provider.read_only_inventory.side_effect = lambda selected=revoked: (
                    flags.__setitem__(selected, False) or {
                        "domains": [{"id": "domain-remote", "name": "meireles.47flare.com"}],
                        "accounts": [{"id": "remote-box",
                                      "name": "maily-test@meireles.47flare.com",
                                      "domain": "meireles.47flare.com", "quota": 100,
                                      "usedQuota": 10}],
                    })
                with self.app.test_request_context(), \
                     patch.object(email_manager, "_write_adapter", return_value=self.provider):
                    g.maily_services = self.services
                    result = handler(parameters={
                        "expected_address": "maily-test@meireles.47flare.com",
                        "quota_bytes": 200,
                    }, principal=principal, client=self.context,
                       resource_id="mailbox-resource",
                       idempotency_key="synthetic-revoke-key-" + revoked)
                self.assertEqual(result["state"], "refused")
                self.assertEqual(result["reason_code"], "authorization_denied")
                self.provider.set_quota.assert_not_called()
                with self.storage.transaction() as db:
                    state = db.execute(
                        "SELECT state FROM maily_remote_operations ORDER BY created_at DESC LIMIT 1"
                    ).fetchone()[0]
                self.assertEqual(state, "failed")
                self.provider.read_only_inventory.side_effect = None

    def test_superadmin_scope_uses_active_owned_link_not_consumer_resource_get(self):
        self.config["STALWART_WRITE_SCOPE"] = json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": "meireles.47flare.com", "operations": ["mailbox.create"],
        })
        self.resources.get = Mock(side_effect=RuntimeError("client_context_required"))
        with self.app.test_request_context():
            scope = authorize_domain_operation(
                "meireles.47flare.com", "mailbox.create")
        self.assertEqual((scope.account_id, scope.service_id, scope.domain),
                         ("account-lab", "svc-lab", "meireles.47flare.com"))
        self.resources.get.assert_not_called()

    def test_scope_rejects_account_service_domain_and_non_lab_actions(self):
        cases = (
            {"account_id": "other-account", "service_id": "svc-lab",
             "domain": "meireles.47flare.com", "operations": ["mailbox.quota"]},
            {"account_id": "account-lab", "service_id": "other-service",
             "domain": "meireles.47flare.com", "operations": ["mailbox.quota"]},
            {"account_id": "account-lab", "service_id": "svc-lab",
             "domain": "other.example.test", "operations": ["mailbox.quota"]},
            {"account_id": "account-lab", "service_id": "svc-lab",
             "domain": "meireles.47flare.com", "operations": ["mailbox.update"]},
        )
        for index, value in enumerate(cases):
            with self.subTest(scope=index):
                self.config["STALWART_WRITE_SCOPE"] = json.dumps(value)
                with self.app.test_request_context(), self.assertRaises(WriteAuthorizationDenied):
                    authorize_mailbox_operation("meireles.47flare.com", "remote-box",
                                                "maily-test@meireles.47flare.com", "mailbox.quota")

    def test_scope_requires_the_named_synthetic_lab_account(self):
        self.services.account_directory.list_active = lambda: (
            {"id": "account-lab", "name": "A real customer"},)
        with self.app.test_request_context(), self.assertRaises(WriteAuthorizationDenied):
            authorize_mailbox_operation("meireles.47flare.com", "remote-box",
                                        "maily-test@meireles.47flare.com", "mailbox.quota")

    def test_production_jmap_transport_requires_fresh_exact_core_scope(self):
        from maily.adapters.stalwart_write import JmapWriteAdapter
        from maily.adapters import stalwart_write

        self.app.testing = False
        adapter = JmapWriteAdapter("https://192.168.1.200", "synthetic-token", session=Mock())
        payload = {"remote-box": {"quotas/maxDiskQuota": 200}}
        with self.app.test_request_context(), self.assertRaises(stalwart_write.EmailProviderError):
            adapter.set_object("Account", update=payload, _allow_account=True,
                               _write_action="mailbox.quota", _write_domain="meireles.47flare.com")
        adapter.session.post.assert_not_called()
        with self.app.test_request_context():
            authorize_mailbox_operation("meireles.47flare.com", "remote-box",
                                        "maily-test@meireles.47flare.com", "mailbox.quota")
            with patch.object(adapter, "_jmap", return_value={"updated": {"remote-box": {}}}) as call:
                result = adapter.set_object(
                    "Account", update=payload, _allow_account=True,
                    _write_action="mailbox.quota", _write_domain="meireles.47flare.com")
            self.assertEqual(result, {"updated": {"remote-box": {}}})
            call.assert_called_once()
            with self.assertRaises(stalwart_write.EmailProviderError):
                adapter.set_object(
                    "Account", update=payload, _allow_account=True,
                    _write_action="mailbox.quota", _write_domain="other.example.test")
            with self.assertRaises(stalwart_write.EmailProviderError):
                adapter.set_object(
                    "Account", update={"other-box": {"quotas/maxDiskQuota": 200}},
                    _allow_account=True, _write_action="mailbox.quota",
                    _write_domain="meireles.47flare.com")
            with self.assertRaises(stalwart_write.EmailProviderError):
                adapter.set_object(
                    "Account", update={"remote-box": {"credentials/0/secret": "nope"}},
                    _allow_account=True, _write_action="mailbox.quota",
                    _write_domain="meireles.47flare.com")
        self.assertFalse(stalwart_write.OPERATIONAL_WRITES_ENABLED)
        self.assertFalse(stalwart_write.JMAP_WRITE_ENABLED)

    def test_authenticated_lab_preflight_is_aggregate_only_and_domain_limited(self):
        from types import SimpleNamespace
        from maily.handlers import email_manager as manager

        preflight = {
            "domain_principals": 0, "primary_mailboxes": 0,
            "mailbox_addresses": 0, "mailbox_aliases": 0,
            "mailing_list_references": 0, "domain_alias_references": 0,
            "core_domain_links": 0, "core_mailbox_links": 0, "complete": True,
        }
        provider = SimpleNamespace(preflight_domain_resources=Mock(return_value=preflight))
        with patch.object(manager, "adapter", return_value=provider):
            response = self.app.test_client().get(
                "/dashboard/email/lab-domain-preflight?domain=meireles.47flare.com")
            denied = self.app.test_client().get(
                "/dashboard/email/lab-domain-preflight?domain=other.example.test")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Foram encontrados recursos", response.data)
        self.assertIn(b"Consulta completa: sim", response.data)
        self.assertIn(b"Caixas principais", response.data)
        self.assertNotIn(b"opaque", response.data)
        self.assertNotIn(b"@", response.data)
        self.assertEqual(denied.status_code, 400)

    def test_missing_scope_and_revoked_registry_resource_never_reach_provider(self):
        from maily.adapters import stalwart_write

        self.config["STALWART_WRITE_SCOPE"] = ""
        with patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_UPDATE_ENABLED", True), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            response = self.app.test_client().post(
                "/dashboard/email/meireles.47flare.com/accounts/operations",
                data={"action": "quota", "remote_id": "remote-box",
                      "address": "maily-test@meireles.47flare.com", "quota_bytes": "200",
                      "idempotency_key": "b" * 32})
        self.assertEqual(response.status_code, 503)
        self.provider.set_quota.assert_not_called()

        self.config["STALWART_WRITE_SCOPE"] = json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": "meireles.47flare.com", "operations": ["mailbox.quota"],
        })
        with self.storage.transaction() as db:
            db.execute("UPDATE maily_mailbox_service_links SET registry_state='revoked' "
                       "WHERE association_id='mailbox-assoc'")
        with self.app.app_context(), self.assertRaises(WriteAuthorizationDenied):
            authorize_mailbox_operation("meireles.47flare.com", "remote-box",
                                        "maily-test@meireles.47flare.com", "mailbox.quota")

    def test_authorized_create_uses_private_journal_and_registers_new_mailbox(self):
        from maily.adapters import stalwart_write

        self.config["STALWART_WRITE_SCOPE"] = json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": "meireles.47flare.com", "operations": ["mailbox.create"],
        })
        self.provider.create_individual.return_value = {"id": "new-remote-box"}
        self.provider.read_individual_identity.side_effect = lambda address: {
            "id": "new-remote-box" if address == "maily-test@meireles.47flare.com" else "remote-box",
            "type": "individual", "emails": [address], "quota": 200, "usedQuota": 0,
        }
        secret = "Synthetic-Only-Password-Example-876!"
        with patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_CREATE_ENABLED", True), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            response = self.app.test_client().post(
                "/dashboard/email/meireles.47flare.com/accounts",
                data={"address": "maily-test@meireles.47flare.com", "quota_bytes": "200",
                      "password": secret, "password_confirmation": secret,
                      "idempotency_key": "c" * 32})
        self.assertEqual(response.status_code, 303)
        self.provider.create_individual.assert_called_once_with(
            "maily-test@meireles.47flare.com", 200, password=secret)
        with self.storage.transaction() as db:
            operation = db.execute(
                "SELECT state FROM maily_remote_account_creates").fetchone()
            mailbox = db.execute(
                "SELECT association_id,remote_id,address,account_id,service_id,state "
                "FROM maily_mailbox_service_links WHERE remote_id='new-remote-box'").fetchone()
            scope = db.execute(
                "SELECT operation_kind,account_id,service_id,domain_association_id "
                "FROM maily_remote_operation_scopes WHERE operation_kind='account_create'").fetchone()
            persisted = str(db.execute(
                "SELECT * FROM maily_remote_account_creates").fetchall())
        self.assertEqual(operation["state"], "confirmed")
        self.assertEqual((mailbox["address"], mailbox["account_id"], mailbox["service_id"], mailbox["state"]),
                         ("maily-test@meireles.47flare.com", "account-lab", "svc-lab", "active"))
        self.assertEqual((scope["operation_kind"], scope["account_id"],
                          scope["service_id"], scope["domain_association_id"]),
                         ("account_create", "account-lab", "svc-lab", "domain-assoc"))
        self.assertNotIn(secret, persisted)

    def test_domain_create_records_the_core_service_and_registers_resource(self):
        from maily.adapters import stalwart_write

        with self.storage.transaction() as db:
            db.execute("DELETE FROM maily_mailbox_service_links")
            db.execute("DELETE FROM maily_domain_service_links")

        self.config["STALWART_WRITE_SCOPE"] = json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": "meireles.47flare.com", "operations": ["domain.create"],
        })
        self.provider.create_domain.return_value = {"id": "new-domain-remote"}
        self.provider.list_principals.return_value = [{
            "id": "new-domain-remote", "name": "meireles.47flare.com",
        }]
        with patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_CREATE_ENABLED", True), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            response = self.app.test_client().post(
                "/dashboard/email/domains",
                data={"domain": "meireles.47flare.com", "idempotency_key": "d" * 32})
        self.assertEqual(response.status_code, 303)
        self.provider.create_domain.assert_called_once_with("meireles.47flare.com")
        with self.storage.transaction() as db:
            link = db.execute(
                "SELECT account_id,service_id,resource_id,state FROM maily_domain_service_links "
                "WHERE domain='meireles.47flare.com'").fetchone()
            row = db.execute(
                "SELECT operation_kind,account_id,service_id,domain_association_id "
                "FROM maily_remote_operation_scopes").fetchone()
        self.assertEqual((link["account_id"], link["service_id"], link["state"]),
                         ("account-lab", "svc-lab", "active"))
        self.assertEqual((row["operation_kind"], row["account_id"], row["service_id"]),
                         ("domain_create", "account-lab", "svc-lab"))
        self.assertNotEqual(row["domain_association_id"], "pending")
        with patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_CREATE_ENABLED", True), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            replay = self.app.test_client().post(
                "/dashboard/email/domains",
                data={"domain": "meireles.47flare.com", "idempotency_key": "d" * 32})
        self.assertEqual(replay.status_code, 303)
        self.provider.create_domain.assert_called_once_with("meireles.47flare.com")

    def test_create_reservation_is_not_double_counted_and_storage_ceiling_is_enforced(self):
        from maily.adapters import stalwart_write

        self.limits["mailboxes"] = {"value": 2, "unit": "count"}
        self.limits["storage"] = {"value": 500, "unit": "bytes"}
        self.config["STALWART_WRITE_SCOPE"] = json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": "meireles.47flare.com", "operations": ["mailbox.create"],
        })
        secret = "Synthetic-Only-Password-Example-987!"
        self.provider.create_individual.return_value = {"id": "new-remote-box"}
        self.provider.read_individual_identity.side_effect = lambda address: {
            "id": "new-remote-box" if address == "maily-test@meireles.47flare.com" else "remote-box",
            "type": "individual", "emails": [address], "quota": 400, "usedQuota": 0,
        }
        with patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_CREATE_ENABLED", True), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            response = self.app.test_client().post(
                "/dashboard/email/meireles.47flare.com/accounts",
                data={"address": "maily-test@meireles.47flare.com", "quota_bytes": "400",
                      "password": secret, "password_confirmation": secret,
                      "idempotency_key": "e" * 32})
        self.assertEqual(response.status_code, 303)
        self.provider.create_individual.assert_called_once()

    def test_storage_ceiling_rejects_before_jmap_create(self):
        from maily.adapters import stalwart_write

        self.limits["mailboxes"] = {"value": 2, "unit": "count"}
        self.limits["storage"] = {"value": 500, "unit": "bytes"}
        self.config["STALWART_WRITE_SCOPE"] = json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": "meireles.47flare.com", "operations": ["mailbox.create"],
        })
        secret = "Synthetic-Only-Password-Example-987!"
        with patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_CREATE_ENABLED", True), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            response = self.app.test_client().post(
                "/dashboard/email/meireles.47flare.com/accounts",
                data={"address": "too-large@meireles.47flare.com", "quota_bytes": "401",
                      "password": secret, "password_confirmation": secret,
                      "idempotency_key": "f" * 32})
        self.assertEqual(response.status_code, 409)
        self.provider.create_individual.assert_not_called()

    def test_mailing_list_write_remains_outside_the_lab_allowlist(self):
        from maily.adapters import stalwart_write

        self.config["STALWART_WRITE_SCOPE"] = json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": "meireles.47flare.com", "operations": ["list.create"],
        })
        self.provider.list_principals.return_value = [{
            "id": "domain-remote", "name": "meireles.47flare.com",
        }]
        with patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_CREATE_ENABLED", True), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            response = self.app.test_client().post(
                "/dashboard/email/meireles.47flare.com/mailing-lists",
                data={"action": "create", "address": "list@meireles.47flare.com",
                      "description": "Team list", "recipients": "",
                      "idempotency_key": "9" * 32})
        self.assertEqual(response.status_code, 503)
        self.provider.create_mailing_list.assert_not_called()

    def test_confirmed_mailbox_delete_revokes_only_its_private_association(self):
        from maily.adapters import stalwart_write

        self.config["STALWART_WRITE_SCOPE"] = json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": "meireles.47flare.com", "operations": ["mailbox.delete"],
        })
        self.provider.read_individual_identity.return_value = None
        self.provider.delete_account.return_value = {"state": "confirmed"}
        with patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_DELETE_ENABLED", True), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            response = self.app.test_client().post(
                "/dashboard/email/meireles.47flare.com/accounts/operations",
                data={"action": "delete", "remote_id": "remote-box",
                      "address": "maily-test@meireles.47flare.com",
                      "confirm_address": "maily-test@meireles.47flare.com",
                      "idempotency_key": "8" * 32})
        self.assertEqual(response.status_code, 303)
        self.provider.delete_account.assert_called_once_with(
            "maily-test@meireles.47flare.com", "remote-box", "maily-test@meireles.47flare.com")
        with self.storage.transaction() as db:
            link = db.execute(
                "SELECT state,registry_state FROM maily_mailbox_service_links "
                "WHERE association_id='mailbox-assoc'").fetchone()
        self.assertEqual((link["state"], link["registry_state"]), ("revoked", "revoked"))
        self.assertIn("mailbox-resource", self.resources.revoked)

    def test_domain_lifecycle_write_remains_outside_the_lab_allowlist(self):
        from maily.adapters import stalwart_write

        self.config["STALWART_WRITE_SCOPE"] = json.dumps({
            "account_id": "account-lab", "service_id": "svc-lab",
            "domain": "meireles.47flare.com", "operations": ["domain.delete"],
        })
        with patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
             patch.object(stalwart_write, "JMAP_DELETE_ENABLED", True), \
             patch.object(email_manager, "_write_adapter", return_value=self.provider):
            response = self.app.test_client().post(
                "/dashboard/email/meireles.47flare.com/operations",
                data={"action": "delete", "remote_id": "domain-remote",
                      "confirmation": "meireles.47flare.com", "idempotency_key": "7" * 32})
        self.assertEqual(response.status_code, 503)
        self.provider.delete_domain.assert_not_called()


if __name__ == "__main__":
    unittest.main()
