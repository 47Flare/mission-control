"""Maily vertical tests against the host-owned Core action context candidate."""
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from flask import g
from core.assistant_actions import (ActionPrincipal, apply_host_confirmation_class,
                                    parse_assistant_action)
from core.contracts import AuthorizationDecision, Identity
from core.plugins import PluginManager, _PluginServicesView
from maily.assistant_actions import handlers_for_services
from maily.handlers import email_manager
from test_maily_core_operations import CoreWriteTests


class MailyHostActionContextIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = CoreWriteTests()
        self.fixture.setUp()
        self.__dict__.update(self.fixture.__dict__)

    def tearDown(self):
        self.fixture.tearDown()

    def test_core_action_context_revalidates_family_permission_entitlement_and_resource(self):
        manifest_path = Path(__file__).parents[1] / "maily" / "plugin-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        declaration = next(item for item in manifest["assistant_actions"]
                           if item["id"] == "mailbox.quota")
        action = parse_assistant_action(
            declaration, plugin_id="maily", plugin_permissions=tuple(manifest["permissions"]),
            plugin_resource_types=tuple(item["id"] for item in
                                        manifest["resource_registry"]["types"]))
        action = apply_host_confirmation_class(action, "sensitive", "a" * 64)
        handler = handlers_for_services(self.services)["mailbox.quota"]
        principal = ActionPrincipal(
            identity=Identity("synthetic-oauth-superadmin", None, "superadmin", True),
            client=self.context, oauth_scopes=frozenset({"mcp:write"}))
        app_manifest = SimpleNamespace(permissions=tuple(manifest["permissions"]))

        for revoked in ("family", "permission", "entitlement", "resource"):
            with self.subTest(revoked=revoked):
                flags = {"family": True, "permission": True,
                         "entitlement": True, "resource": True}
                manager = object.__new__(PluginManager)
                manager.sources = {"maily": SimpleNamespace(manifest=app_manifest)}
                manager.states = {"maily": "enabled"}
                manager.assistant_action_handlers = {action.id: handler}

                def host_authorize(request):
                    if not all(flags[name] for name in ("family", "permission")):
                        return AuthorizationDecision(False, "revoked")
                    if request.resource_type == "service":
                        return AuthorizationDecision(flags["entitlement"], "entitlement")
                    return AuthorizationDecision(flags["resource"], "resource")

                def host_authorize_permission(permission, service_id):
                    return (permission == "email:manage" and service_id == "svc-lab"
                            and all(flags.values()))

                base = SimpleNamespace(
                    identity=SimpleNamespace(current_identity=lambda: None),
                    client_context=lambda: None,
                    authorization=SimpleNamespace(authorize=host_authorize),
                )
                services_view = _PluginServicesView(base, "maily", {})
                self.services.plugin_context = SimpleNamespace(services=services_view)

                def inventory_then_revoke(selected=revoked):
                    flags[selected] = False
                    return {
                        "domains": [{"id": "domain-remote",
                                     "name": "meireles.47flare.com"}],
                        "accounts": [{"id": "remote-box",
                                      "name": "maily-test@meireles.47flare.com",
                                      "domain": "meireles.47flare.com",
                                      "quota": 100, "usedQuota": 10}],
                    }

                self.provider.reset_mock()
                self.provider.read_only_inventory.side_effect = inventory_then_revoke
                with self.app.test_request_context(), \
                     patch.object(email_manager, "_write_adapter",
                                  return_value=self.provider):
                    g.maily_services = self.services
                    with manager.assistant_action_context_scope(
                        action=action, principal=principal, client=self.context,
                        resource_id="mailbox-resource",
                        parameters={"expected_address": "maily-test@meireles.47flare.com",
                                    "quota_bytes": 200},
                        authorize=host_authorize, service_id="svc-lab",
                        authorize_permission=host_authorize_permission):
                        result = handler(
                            parameters={"expected_address": "maily-test@meireles.47flare.com",
                                        "quota_bytes": 200},
                            principal=principal, client=self.context,
                            resource_id="mailbox-resource",
                            idempotency_key="synthetic-core-revoke-" + revoked)
                self.assertEqual(result["state"], "refused")
                self.assertEqual(result["reason_code"], "authorization_denied")
                self.provider.set_quota.assert_not_called()
                with self.storage.transaction() as db:
                    state = db.execute(
                        "SELECT state FROM maily_remote_operations "
                        "ORDER BY created_at DESC LIMIT 1").fetchone()[0]
                self.assertEqual(state, "failed")
                self.provider.read_only_inventory.side_effect = None

    def test_core_runtime_plugin_manager_confirmation_ledger_to_fake_provider(self):
        """Exercise MCP runtime -> host PluginManager -> Maily -> fake JMAP."""
        import time
        from tempfile import TemporaryDirectory

        from core.assistant_action_runtime import AssistantActionRuntime
        from core.assistant_action_store import SQLiteActionStateStore
        from core.assistant_actions import AssistantActionBroker
        from core.contracts import (AssistantActionPolicy, AuthorizationDecision,
                                    ClientContext, Identity)
        from core.plugin_registry import PluginRegistry, manifest_from_mapping
        from core.plugin_sources import PluginSource
        from core.plugins import PluginManager, _PluginServicesView

        # A non-lab synthetic customer/domain proves that only the host context,
        # not STALWART_WRITE_SCOPE or the named M6.3 lab, authorizes this path.
        account_id = "synthetic-customer-a"
        domain = "mail.customer-a.example.test"
        address = "mailbox@" + domain
        context = ClientContext(account_id, account_id, False)
        principal_identity = Identity("synthetic-customer-user", None, "client", True)
        self.context = context
        self.services.identity.current_identity = lambda: principal_identity
        self.resources.service_id = "svc-synthetic-customer-a"
        self.resources.own_services = lambda **_kwargs: ({
            "id": self.resources.service_id, "service_key": "maily.email"},)
        self.resources.resolve_service_id = lambda *_a, **_kw: self.resources.service_id
        self.config["STALWART_WRITE_SCOPE"] = ""  # legacy browser gate stays closed
        with self.storage.transaction() as db:
            db.execute("DELETE FROM maily_mailbox_service_links")
            db.execute("DELETE FROM maily_domain_service_links")
            db.execute("""INSERT INTO maily_domain_service_links
                (domain,account_id,service_id,resource_id,created_at,association_id,
                 resource_revision,state,registry_state)
                VALUES(?,?,?,?,?,? ,1,'active','active')""",
                (domain, account_id, self.resources.service_id, "domain-resource-a",
                 "synthetic", "domain-association-a"))
            db.execute("""INSERT INTO maily_mailbox_service_links
                (association_id,domain,remote_id,address,account_id,service_id,
                 resource_id,resource_revision,registry_state,state,created_at)
                VALUES(?,?,?,?,?,?,?,1,'active','active','synthetic')""",
                ("mailbox-association-a", domain, "remote-a", address, account_id,
                 self.resources.service_id, "mailbox-resource-a"))

        state = {"quota": 100}

        def inventory():
            return {"domains": [{"id": "domain-a", "name": domain}],
                    "accounts": [{"id": "remote-a", "name": address, "domain": domain,
                                  "quota": state["quota"], "usedQuota": 10}]}

        self.provider.read_only_inventory.side_effect = inventory
        self.provider.read_individual_identity.side_effect = lambda _address: {
            "id": "remote-a", "emails": [address], "quota": state["quota"],
            "usedQuota": 10}

        def set_quota(_address, remote_id, quota):
            if remote_id != "remote-a":
                raise AssertionError("unexpected synthetic resource")
            state["quota"] = quota
            return {"state": "confirmed"}

        self.provider.set_quota.side_effect = set_quota

        raw_manifest = json.loads((Path(__file__).parents[1] / "maily" /
                                   "plugin-manifest.json").read_text(encoding="utf-8-sig"))
        manifest = manifest_from_mapping(raw_manifest)
        source = PluginSource(
            manifest, loader=object(), approved_assistant_actions=("mailbox.quota",),
            assistant_action_confirmation_policies={
                "mailbox.quota": AssistantActionPolicy("sensitive", "b" * 64)})
        manager = object.__new__(PluginManager)
        manager.sources = {"maily": source}
        manager.states = {"maily": "enabled"}
        manager.assistant_action_handlers = {
            "maily.mailbox.quota": handlers_for_services(self.services)["mailbox.quota"]}
        metadata = PluginRegistry([source]).describe("maily", state="enabled")
        manager.assistant_actions = {
            "maily." + row["id"]: row for row in metadata["assistant_actions"]}

        class HostAuthorization:
            def authorize(_self, request):
                return AuthorizationDecision(
                    request.identity.subject_id == principal_identity.subject_id
                    and request.identity.role == principal_identity.role
                    and request.identity.account_id in (None, account_id)
                    and request.client == context
                    and request.permission in {"email:manage", "email:view"}
                    and (request.resource_id is None or request.resource_id in {
                        "mailbox-resource-a", "domain-resource-a",
                        "svc-synthetic-customer-a", account_id}), "synthetic_policy")

        host_authorization = HostAuthorization()
        base_services = SimpleNamespace(
            identity=SimpleNamespace(current_identity=lambda: principal_identity),
            client_context=lambda: context, authorization=host_authorization)
        self.services.plugin_context = SimpleNamespace(services=_PluginServicesView(
            base_services, "maily", {}))
        manager.assistant_action_handlers["maily.mailbox.quota"] = handlers_for_services(
            self.services)["mailbox.quota"]

        principal = ActionPrincipal(
            principal_identity, None, client_id="synthetic-mcp-client",
            oauth_scopes=frozenset({"mcp:write"}), session_version=4,
            account_ids=(account_id,), oauth_family_id="synthetic-oauth-family")
        audit = SimpleNamespace(events=[], emit=lambda event, fields: audit.events.append(
            (event, dict(fields))))
        family_state = {"active": True}

        def resource_check(_action, resource_type, resource_id, selected_context):
            return (selected_context == context and
                    (resource_type, resource_id) in {
                        ("maily.mailbox", "mailbox-resource-a"),
                        ("maily.domain", "domain-resource-a"),
                        ("service", "svc-synthetic-customer-a"),
                        ("account", account_id)})

        with TemporaryDirectory(dir=Path(__file__).parents[1] / "devdata") as tempdir:
            store = SQLiteActionStateStore(Path(tempdir) / "actions.sqlite3",
                                           key=b"synthetic-ledger-key" * 2)
            store.initialize_schema()
            broker = AssistantActionBroker.from_manager(
                manager, identity=lambda: principal_identity,
                client_context=lambda: None, authorization=host_authorization,
                audit=audit, confirmation_store=store,
                resource_check=resource_check,
                availability_check=lambda _action, selected: selected == context,
                service_id_resolver=lambda _action, _client: self.resources.service_id,
                audit_reference=lambda value: "ref-" + value,
                oauth_context=lambda: {
                    "client_id": principal.client_id, "scopes": ["mcp:write"],
                    "session_version": 4, "account_ids": [account_id],
                    "family_id": principal.oauth_family_id},
                oauth_family_is_active=lambda _family, _client: family_state["active"],
                oauth_account_context=lambda _principal, selected: (
                    context if selected == account_id else None),
                oauth_active_account=lambda _principal: account_id,
                resource_revision=lambda *_args: "synthetic-revision-1",
                plugin_action_context_scope=manager.assistant_action_context_scope,
                require_durable_ledger=True)
            from maily.services.core_write_authorization import host_action_context
            with self.app.test_request_context(), manager.assistant_action_context_scope(
                    action=broker.actions["maily.mailbox.quota"], principal=principal,
                    client=context, resource_id="mailbox-resource-a",
                    parameters={"expected_address": address, "quota_bytes": 200},
                    authorize=lambda _request: AuthorizationDecision(True),
                    service_id=self.resources.service_id,
                    authorize_permission=lambda *_args: True):
                g.maily_services = self.services
                host_action_context("mailbox.quota", "mailbox-resource-a", context)
            runtime = AssistantActionRuntime(broker)
            catalog = runtime.list_actions()
            self.assertEqual(catalog["status"], "ok")
            self.assertIn("maily.mailbox.quota", [row["id"] for row in catalog["actions"]])
            proposed = runtime.call_action("maily.mailbox.quota", {
                "parameters": {"expected_address": address, "quota_bytes": 200},
                "resource_id": "mailbox-resource-a",
                "idempotency_key": "vertical-mailbox-quota-a-001"})
            self.assertEqual(proposed["status"], "awaiting_confirmation", proposed)
            operation_id = proposed["operation_id"]
            self.assertTrue(store.approve_pending(
                operation_id, approver_actor_id=principal_identity.subject_id,
                approver_session_version=4))
            with self.app.test_request_context(), patch.object(
                    email_manager, "_write_adapter", return_value=self.provider):
                g.maily_services = self.services
                completed = runtime.execute_approved(operation_id)
            self.assertEqual(completed["status"], "completed", completed)
            self.assertEqual(completed["result"]["state"], "confirmed")
            self.assertEqual(state["quota"], 200)
            self.provider.set_quota.assert_called_once_with(address, "remote-a", 200)
            binding = broker._binding(
                broker.actions["maily.mailbox.quota"], broker._principal(),
                {"expected_address": address, "quota_bytes": 200},
                "mailbox-resource-a", "vertical-mailbox-quota-a-001", context)
            receipt = store.receipt(binding)
            self.assertEqual(receipt.state, "completed")
            self.assertRegex(receipt.result_digest, r"^[0-9a-f]{64}$")
            events = [event for event, _fields in audit.events]
            self.assertIn("assistant_action_confirmation_requested", events)
            self.assertIn("assistant_action_executed", events)
            self.assertNotIn(address, repr(audit.events))

            # A replay cannot cause a second provider mutation. Family revocation
            # also denies a new call before it can create another confirmation.
            replay = runtime.call_action("maily.mailbox.quota", {
                "parameters": {"expected_address": address, "quota_bytes": 200},
                "resource_id": "mailbox-resource-a",
                "idempotency_key": "vertical-mailbox-quota-a-001"})
            self.assertEqual(replay["status"], "completed")
            self.assertTrue(replay["replayed"])
            family_state["active"] = False
            denied = runtime.call_action("maily.mailbox.quota", {
                "parameters": {"expected_address": address, "quota_bytes": 300},
                "resource_id": "mailbox-resource-a",
                "idempotency_key": "vertical-mailbox-quota-a-002"})
            self.assertEqual(denied["reason_code"], "authorization_denied")
            self.provider.set_quota.assert_called_once()

    def test_core_mcp_confirmation_csrf_executes_maily_handler_once(self):
        """Use Core's actual OAuth/MCP + browser confirmation routes end to end."""
        import re
        from types import MethodType

        from core.contracts import AssistantActionPolicy, ClientContext
        from core.plugin_registry import PluginRegistry, manifest_from_mapping
        from core.plugin_sources import PluginSource
        from core.plugins import PluginManager, _PluginServicesView
        import core
        core_test_dir = Path(core.__file__).resolve().parents[1] / "tests"
        if not (core_test_dir / "test_core_external_oauth.py").is_file():
            self.skipTest("Core OAuth integration fixture is not available")
        import sys
        if str(core_test_dir) not in sys.path:
            sys.path.insert(0, str(core_test_dir))
        from test_core_external_oauth import CoreExternalOAuthTests

        core_fixture = CoreExternalOAuthTests("runTest")
        core_fixture.setUp()
        try:
            account_id = "account-a"
            domain = "mail.synthetic-a.example.test"
            address = "mailbox@" + domain
            maily_context = ClientContext(account_id, account_id)
            self.context = maily_context
            self.resources.service_id = "svc-synthetic-a"
            self.resources.resolve_service_id = lambda *_a, **_kw: self.resources.service_id
            self.resources.own_services = lambda **_kwargs: ({
                "id": self.resources.service_id, "service_key": "maily.email"},)
            self.config["STALWART_WRITE_SCOPE"] = ""
            with self.storage.transaction() as db:
                db.execute("DELETE FROM maily_mailbox_service_links")
                db.execute("DELETE FROM maily_domain_service_links")
                db.execute("""INSERT INTO maily_domain_service_links
                    (domain,account_id,service_id,resource_id,created_at,association_id,
                     resource_revision,state,registry_state)
                    VALUES(?,?,?,?,?,? ,1,'active','active')""",
                    (domain, account_id, self.resources.service_id, "domain-resource-a",
                     "synthetic", "domain-association-a"))
                db.execute("""INSERT INTO maily_mailbox_service_links
                    (association_id,domain,remote_id,address,account_id,service_id,
                     resource_id,resource_revision,registry_state,state,created_at)
                    VALUES(?,?,?,?,?,?,?,1,'active','active','synthetic')""",
                    ("mailbox-association-a", domain, "remote-a", address, account_id,
                     self.resources.service_id, "mailbox-resource-a"))

            fixture = core_fixture
            manager = fixture.app.extensions["47flare.plugin_manager"]
            raw_manifest = json.loads((Path(__file__).parents[1] / "maily" /
                                       "plugin-manifest.json").read_text(encoding="utf-8-sig"))
            manifest = manifest_from_mapping(raw_manifest)
            source = PluginSource(
                manifest, loader=object(), approved_assistant_actions=("mailbox.quota",),
                resource_read_types=("maily.mailbox", "maily.domain"),
                assistant_action_confirmation_policies={
                    "mailbox.quota": AssistantActionPolicy("sensitive", "c" * 64)})
            manager.sources = {"maily": source}
            manager.states = {"maily": "enabled"}
            manager.permissions = set(manifest.permissions)
            manager.assistant_action_context_scope = MethodType(
                PluginManager.assistant_action_context_scope, manager)
            manager.assistant_action_handlers = {
                "maily.mailbox.quota": handlers_for_services(self.services)["mailbox.quota"]}
            projection = PluginRegistry([source]).describe("maily", state="enabled")
            manager.assistant_actions = {
                "maily." + row["id"]: row for row in projection["assistant_actions"]}

            fixture.store.has_permission = lambda subject, selected_account, permission, resource_id=None: (
                subject == "user-1" and selected_account == account_id
                and permission in {"email:manage", "email:view"})
            fixture.store.resource_service_id_for_key = lambda selected_account, key, plugin: (
                "svc-synthetic-a" if (selected_account, key, plugin) == (
                    account_id, "maily.email", "maily") else None)
            fixture.store.resource_service_is_active = lambda selected_account, service_id, plugin: (
                (selected_account, service_id, plugin) ==
                (account_id, "svc-synthetic-a", "maily"))

            class SyntheticRegistry:
                def for_plugin(_self, _plugin_id, _manifest, **_kwargs):
                    class View:
                        def get(_view, resource_id, *, permission, context=None):
                            records = {
                                ("maily.mailbox", "mailbox-resource-a"),
                                ("maily.domain", "domain-resource-a"),
                            }
                            if (context != maily_context or permission != "email:manage"
                                    or not any(rid == resource_id for _kind, rid in records)):
                                return None
                            kind = next(kind for kind, rid in records if rid == resource_id)
                            return SimpleNamespace(
                                id=resource_id, type=kind, account_id=account_id,
                                service_id="svc-synthetic-a", revision=1, status="active")

                        def discover(_view, resource_type, *, permission, context=None):
                            return ()
                    return View()

            fixture.adapter.resource_registry = SyntheticRegistry()
            fixture.adapter.configure_action_runtime(fixture.root, b"w" * 32)
            base_services = SimpleNamespace(
                identity=fixture.adapter.identity_service,
                client_context=fixture.adapter.client_context,
                authorization=fixture.adapter.authorization)
            self.services.plugin_context = SimpleNamespace(services=_PluginServicesView(
                base_services, "maily", {}))

            verifier = "m" * 48
            client_id, code = fixture._authorize(
                "http://127.0.0.1/callback", fixture._challenge(verifier),
                scope="mcp:read mcp:write")
            tokens = fixture._token(client_id, code, verifier)
            headers = {"Authorization": "Bearer " + tokens["access_token"]}
            catalog = fixture.client.get("/oauth/mcp/v1/actions", headers=headers)
            self.assertEqual(catalog.status_code, 200, catalog.get_json())
            self.assertIn("maily.mailbox.quota", [
                item["id"] for item in catalog.json["actions"]])

            state = {"quota": 100}

            def inventory():
                return {"domains": [{"id": "domain-a", "name": domain}],
                        "accounts": [{"id": "remote-a", "name": address, "domain": domain,
                                      "quota": state["quota"], "usedQuota": 10}]}

            self.provider.read_only_inventory.side_effect = inventory
            self.provider.read_individual_identity.side_effect = lambda _address: {
                "id": "remote-a", "emails": [address], "quota": state["quota"],
                "usedQuota": 10}

            def set_quota(_address, remote_id, quota):
                if remote_id != "remote-a":
                    raise AssertionError("unexpected synthetic resource")
                state["quota"] = quota
                return {"state": "confirmed"}

            self.provider.set_quota.side_effect = set_quota
            requested = fixture.client.post(
                "/oauth/mcp/v1/actions/maily.mailbox.quota", headers=headers,
                json={"parameters": {"expected_address": address, "quota_bytes": 200},
                      "resource_id": "mailbox-resource-a",
                      "idempotency_key": "maily-csrf-flow-request-001"})
            self.assertEqual(requested.status_code, 202, requested.get_json())
            operation_id = requested.json["operation_id"]
            page = fixture.client.get(
                "/dashboard/assistant-actions/" + operation_id + "/confirm")
            self.assertEqual(page.status_code, 200, page.get_data(as_text=True))
            csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
            denied = fixture.client.post(
                "/dashboard/assistant-actions/" + operation_id + "/confirm",
                data={"csrf": csrf + "invalid"})
            self.assertEqual(denied.status_code, 400)
            self.provider.set_quota.assert_not_called()
            approved = fixture.client.post(
                "/dashboard/assistant-actions/" + operation_id + "/confirm",
                data={"csrf": csrf})
            self.assertEqual(approved.status_code, 303)

            from maily.adapters import stalwart_write
            with patch.object(email_manager, "_write_adapter", return_value=self.provider), \
                 patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
                 patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
                 patch.object(stalwart_write, "JMAP_UPDATE_ENABLED", True):
                completed = fixture.client.post(
                    "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                    json={"operation_id": operation_id})
            self.assertEqual(completed.status_code, 200, completed.get_json())
            self.assertEqual(completed.json["status"], "completed")
            self.assertEqual(completed.json["result"]["state"], "confirmed")
            self.assertEqual(state["quota"], 200)
            self.provider.set_quota.assert_called_once_with(address, "remote-a", 200)
            receipt = fixture.adapter.action_store.pending_for_approval(
                operation_id, actor_id="user-1", session_version=4)
            self.assertIsNone(receipt)
            self.assertTrue(any(event == "assistant_action_executed"
                                for event, _fields in fixture.audit.events))
            self.assertNotIn(address, repr(fixture.audit.events))
            replay = fixture.client.post(
                "/oauth/mcp/v1/actions/maily.mailbox.quota", headers=headers,
                json={"parameters": {"expected_address": address, "quota_bytes": 200},
                      "resource_id": "mailbox-resource-a",
                      "idempotency_key": "maily-csrf-flow-request-001"})
            self.assertEqual(replay.status_code, 200, replay.get_json())
            self.assertEqual(replay.json["status"], "completed")
            self.assertTrue(replay.json["replayed"])
            self.assertTrue(any(event == "assistant_action_replayed"
                                for event, _fields in fixture.audit.events))
            self.provider.set_quota.assert_called_once()
            family = next(row for row in fixture.adapter.oauth_store.active_families_for_subject(
                "user-1", "client", 4) if row["client_id"] == client_id)
            fixture.adapter.oauth_store.revoke_family(family["family_id"])
            revoked = fixture.client.post(
                "/oauth/mcp/v1/actions/maily.mailbox.quota", headers=headers,
                json={"parameters": {"expected_address": address, "quota_bytes": 300},
                      "resource_id": "mailbox-resource-a",
                      "idempotency_key": "maily-csrf-flow-request-002"})
            self.assertEqual(revoked.status_code, 401)
            self.provider.set_quota.assert_called_once()
        finally:
            core_fixture.tearDown()

    def test_core_csrf_vertical_for_remaining_mailbox_write_candidates(self):
        """Exercise suspend/reactivate/alias/delete only on disposable fakes."""
        self._run_core_csrf_vertical_for_remaining_mailbox_write_candidates()

    def test_core_confirmation_verticals_are_isolated_per_write_action(self):
        action_ids = ("mailbox.suspend", "mailbox.reactivate", "mailbox.alias.create",
                      "mailbox.alias.delete", "mailbox.delete")
        for action_id in action_ids:
            with self.subTest(action=action_id):
                isolated = type(self)("test_core_confirmation_verticals_are_isolated_per_write_action")
                isolated.setUp()
                try:
                    isolated._run_core_csrf_vertical_for_remaining_mailbox_write_candidates(
                        (action_id,))
                finally:
                    isolated.tearDown()

    def _run_core_csrf_vertical_for_remaining_mailbox_write_candidates(
            self, selected_action_ids=None):
        """Run one isolated action or the whole candidate set with Core OAuth/CSRF."""
        import re
        from types import MethodType

        from core.contracts import AssistantActionPolicy, ClientContext
        from core.plugin_registry import PluginRegistry, manifest_from_mapping
        from core.plugin_sources import PluginSource
        from core.plugins import PluginManager, _PluginServicesView
        import core
        core_test_dir = Path(core.__file__).resolve().parents[1] / "tests"
        if not (core_test_dir / "test_core_external_oauth.py").is_file():
            self.skipTest("Core OAuth integration fixture is not available")
        import sys
        if str(core_test_dir) not in sys.path:
            sys.path.insert(0, str(core_test_dir))
        from test_core_external_oauth import CoreExternalOAuthTests

        fixture = CoreExternalOAuthTests("runTest")
        fixture.setUp()
        try:
            account_a, account_b = "account-a", "account-b"
            domain_a, domain_b = "mail.synthetic-a.example.test", "mail.synthetic-b.example.test"
            address_a, address_b = "mailbox@" + domain_a, "mailbox@" + domain_b
            extra_address = "uncertain@" + domain_a
            context_a = ClientContext(account_a, account_a)
            service_ids = {account_a: "svc-synthetic-a", account_b: "svc-synthetic-b"}
            domains = {account_a: domain_a, account_b: domain_b}
            self.resources.service_id = service_ids[account_a]
            self.resources.resolve_service_id = lambda _key, *, permission, context=None: (
                service_ids.get(getattr(context, "access_account_id", None)))
            self.resources.own_services = lambda *, permission=None, context=None: ({
                "id": service_ids[getattr(context, "access_account_id", account_a)],
                "service_key": "maily.email"},)
            self.context = context_a
            self.services.identity.current_identity = lambda: fixture.identity_service.current_identity()
            self.config["STALWART_WRITE_SCOPE"] = ""
            with self.storage.transaction() as db:
                db.execute("DELETE FROM maily_mailbox_service_links")
                db.execute("DELETE FROM maily_domain_service_links")
                for selected_account, selected_domain, service_id, domain_ref, mailbox_ref, remote_id, address in (
                    (account_a, domain_a, service_ids[account_a], "domain-resource-a",
                     "mailbox-resource-a", "remote-a", address_a),
                    (account_b, domain_b, service_ids[account_b], "domain-resource-b",
                     "mailbox-resource-b", "remote-b", address_b),
                    (account_a, domain_a, service_ids[account_a], "domain-resource-a",
                     "mailbox-resource-uncertain", "remote-uncertain", extra_address),
                ):
                    if not db.execute("SELECT 1 FROM maily_domain_service_links WHERE domain=?",
                                      (selected_domain,)).fetchone():
                        db.execute("""INSERT INTO maily_domain_service_links
                            (domain,account_id,service_id,resource_id,created_at,association_id,
                             resource_revision,state,registry_state)
                            VALUES(?,?,?,?,?,? ,1,'active','active')""",
                            (selected_domain, selected_account, service_id, domain_ref,
                             "synthetic", "domain-association-" + selected_account))
                    db.execute("""INSERT INTO maily_mailbox_service_links
                        (association_id,domain,remote_id,address,account_id,service_id,
                         resource_id,resource_revision,registry_state,state,created_at)
                        VALUES(?,?,?,?,?,?,?,1,'active','active','synthetic')""",
                        ("mailbox-association-" + remote_id, selected_domain, remote_id,
                         address, selected_account, service_id, mailbox_ref))

            # Mutable fake Stalwart objects are the only provider. State reads
            # reflect writes; the uncertain mailbox deliberately rejects once.
            boxes = {
                "remote-a": {"domain": domain_a, "address": address_a,
                             "emails": [address_a], "quota": 100, "usedQuota": 10,
                             "suspended": False, "exists": True},
                "remote-uncertain": {"domain": domain_a, "address": extra_address,
                                     "emails": [extra_address], "quota": 100,
                                     "usedQuota": 5, "suspended": False, "exists": True},
                "remote-b": {"domain": domain_b, "address": address_b,
                             "emails": [address_b], "quota": 100, "usedQuota": 3,
                             "suspended": False, "exists": True},
            }
            provider_calls = []

            def inventory():
                return {"domains": [
                    {"id": "domain-a", "name": domain_a},
                    {"id": "domain-b", "name": domain_b}],
                    "accounts": [{"id": remote_id, "name": item["address"], **item}
                        for remote_id, item in boxes.items() if item["exists"]]}

            def identity(address):
                return next(({"id": remote_id, **item} for remote_id, item in boxes.items()
                             if item["exists"] and item["address"] == address), None)

            self.provider.read_only_inventory.side_effect = inventory
            self.provider.read_individual_identity.side_effect = identity
            self.provider.account_suspension_matches.side_effect = lambda remote_id, suspended: (
                boxes[remote_id]["suspended"] is suspended)

            def set_suspended(address, remote_id, suspended):
                provider_calls.append(("suspend" if suspended else "reactivate", remote_id))
                if remote_id == "remote-uncertain":
                    from maily.adapters.stalwart_write import WriteUncertain
                    raise WriteUncertain("synthetic timeout")
                boxes[remote_id]["suspended"] = suspended
                return {"state": "confirmed"}

            def change_alias(address, remote_id, alias, add=True):
                provider_calls.append(("alias_add" if add else "alias_remove", remote_id))
                if remote_id == "remote-uncertain":
                    from maily.adapters.stalwart_write import WriteUncertain
                    raise WriteUncertain("synthetic timeout")
                emails = boxes[remote_id]["emails"]
                if add and alias not in emails:
                    emails.append(alias)
                elif not add and alias in emails:
                    emails.remove(alias)
                return {"state": "confirmed"}

            def delete_account(address, remote_id, confirmation):
                provider_calls.append(("delete", remote_id))
                if remote_id == "remote-uncertain":
                    from maily.adapters.stalwart_write import WriteUncertain
                    raise WriteUncertain("synthetic timeout")
                self.assertEqual((address, confirmation), (address_a, address_a))
                boxes[remote_id]["exists"] = False
                return {"state": "confirmed"}

            self.provider.set_account_suspended.side_effect = set_suspended
            self.provider.change_alias.side_effect = change_alias
            self.provider.delete_account.side_effect = delete_account

            manager = fixture.app.extensions["47flare.plugin_manager"]
            manifest_data = json.loads((Path(__file__).parents[1] / "maily" /
                                        "plugin-manifest.json").read_text(encoding="utf-8-sig"))
            manifest = manifest_from_mapping(manifest_data)
            all_action_ids = ("mailbox.suspend", "mailbox.reactivate", "mailbox.alias.create",
                              "mailbox.alias.delete", "mailbox.delete")
            action_ids = tuple(selected_action_ids or all_action_ids)
            if not set(action_ids).issubset(all_action_ids):
                raise AssertionError("unexpected synthetic action selection")
            operation_for_action = {
                "mailbox.suspend": "suspend", "mailbox.reactivate": "reactivate",
                "mailbox.alias.create": "alias_add", "mailbox.alias.delete": "alias_remove",
                "mailbox.delete": "delete"}

            def parameters_for(action_id, address):
                if action_id in {"mailbox.alias.create", "mailbox.alias.delete"}:
                    return {"expected_address": address,
                            "alias": "lab-alias@" + address.rsplit("@", 1)[1]}
                return {"expected_address": address}

            if "mailbox.reactivate" in action_ids:
                boxes["remote-a"]["suspended"] = True
            if action_ids[0] == "mailbox.reactivate":
                boxes["remote-uncertain"]["suspended"] = True
            if selected_action_ids == ("mailbox.alias.delete",):
                boxes["remote-a"]["emails"].append("lab-alias@" + domain_a)
            if selected_action_ids == ("mailbox.alias.delete",) or (
                    selected_action_ids is None and "mailbox.alias.delete" in action_ids):
                boxes["remote-uncertain"]["emails"].append("lab-alias@" + domain_a)
            policies = {action_id: AssistantActionPolicy(
                "destructive" if action_id in {"mailbox.alias.delete", "mailbox.delete"}
                else "sensitive", "e" * 64) for action_id in action_ids}
            source = PluginSource(
                manifest, loader=object(), approved_assistant_actions=action_ids,
                resource_read_types=("maily.mailbox", "maily.domain"),
                assistant_action_confirmation_policies=policies)
            manager.sources = {"maily": source}
            manager.states = {"maily": "enabled"}
            manager.permissions = set(manifest.permissions)
            manager.assistant_action_context_scope = MethodType(
                PluginManager.assistant_action_context_scope, manager)
            manager.assistant_action_handlers = {
                "maily." + action_id: handlers_for_services(self.services)[action_id]
                for action_id in action_ids}
            projection = PluginRegistry([source]).describe("maily", state="enabled")
            manager.assistant_actions = {"maily." + row["id"]: row
                                         for row in projection["assistant_actions"]}

            fixture.store.has_permission = lambda subject, selected_account, permission, resource_id=None: (
                fixture.store.allowed and subject == "user-1"
                and selected_account == account_a and permission == "email:manage")
            fixture.store.resource_service_id_for_key = lambda selected_account, key, plugin: (
                service_ids.get(selected_account) if (key, plugin) == ("maily.email", "maily")
                else None)
            fixture.store.resource_service_is_active = lambda selected_account, service_id, plugin: (
                service_ids.get(selected_account) == service_id and plugin == "maily")

            class SyntheticRegistry:
                def for_plugin(_self, _plugin_id, _manifest, **_kwargs):
                    class View:
                        def get(_view, resource_id, *, permission, context=None):
                            resource_accounts = {
                                "mailbox-resource-a": account_a,
                                "mailbox-resource-uncertain": account_a,
                                "domain-resource-a": account_a,
                                "mailbox-resource-b": account_b,
                                "domain-resource-b": account_b,
                            }
                            if (resource_accounts.get(resource_id) != getattr(
                                    context, "access_account_id", None)
                                    or permission != "email:manage"
                                    or resource_id in self.resources.revoked):
                                return None
                            kind = ("maily.domain" if resource_id.startswith("domain-")
                                    else "maily.mailbox")
                            selected_account = resource_accounts[resource_id]
                            return SimpleNamespace(
                                id=resource_id, type=kind, account_id=selected_account,
                                service_id=service_ids[selected_account], revision=1,
                                status="active")
                        def discover(_view, resource_type, *, permission, context=None):
                            return ()
                    return View()

            fixture.adapter.resource_registry = SyntheticRegistry()
            fixture.adapter.configure_action_runtime(fixture.root, b"v" * 32)
            self.services.plugin_context = SimpleNamespace(services=_PluginServicesView(
                SimpleNamespace(identity=fixture.adapter.identity_service,
                    client_context=fixture.adapter.client_context,
                    authorization=fixture.adapter.authorization), "maily", {}))
            verifier = "n" * 48
            client_id, code = fixture._authorize(
                "http://127.0.0.1/callback", fixture._challenge(verifier),
                scope="mcp:read mcp:write mcp:delete")
            tokens = fixture._token(client_id, code, verifier)
            headers = {"Authorization": "Bearer " + tokens["access_token"]}
            catalog = fixture.client.get("/oauth/mcp/v1/actions", headers=headers)
            self.assertEqual(catalog.status_code, 200, catalog.get_json())
            exposed = {item["id"] for item in catalog.json["actions"]}
            self.assertTrue({"maily." + item for item in action_ids}.issubset(exposed))

            def propose(action_id, parameters, resource_id, idem, request_headers=headers):
                return fixture.client.post(
                    "/oauth/mcp/v1/actions/maily." + action_id,
                    headers=request_headers, json={"parameters": parameters,
                        "resource_id": resource_id, "idempotency_key": idem})

            # Account B's canonical resource is associated in the fixture but
            # absent from account A's authorized Registry view.
            first_action = action_ids[0]
            isolated = propose(first_action, parameters_for(first_action, address_a),
                               "mailbox-resource-b", "maily-isolation-b-001")
            self.assertEqual(isolated.status_code, 403)
            self.assertEqual(provider_calls, [])
            fixture.store.allowed = False
            no_permission = propose(first_action, parameters_for(first_action, address_a),
                                    "mailbox-resource-a", "maily-permission-deny-01")
            self.assertEqual(no_permission.status_code, 403)
            fixture.store.allowed = True

            # A second OAuth family without mcp:delete cannot even propose a
            # destructive mailbox action, irrespective of resource visibility.
            limited_verifier = "l" * 48
            limited_client, limited_code = fixture._authorize(
                "http://127.0.0.1/callback", fixture._challenge(limited_verifier),
                scope="mcp:read mcp:write")
            limited_tokens = fixture._token(limited_client, limited_code, limited_verifier)
            limited_headers = {"Authorization": "Bearer " + limited_tokens["access_token"]}
            if "mailbox.delete" in action_ids:
                denied_scope = propose("mailbox.delete", {"expected_address": address_a},
                                       "mailbox-resource-a", "maily-scope-deny-001",
                                       limited_headers)
                self.assertEqual(denied_scope.status_code, 403)
                self.assertEqual(provider_calls, [])

            from maily.adapters import stalwart_write

            def confirmed_action(action_id, parameters, resource_id, idem,
                                 expected_state="confirmed", invalid_csrf_first=False):
                requested = propose(action_id, parameters, resource_id, idem)
                self.assertEqual(requested.status_code, 202,
                                 (action_id, requested.get_json()))
                operation_id = requested.json["operation_id"]
                page = fixture.client.get(
                    "/dashboard/assistant-actions/" + operation_id + "/confirm")
                self.assertEqual(page.status_code, 200, (action_id, page.status_code))
                csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
                if invalid_csrf_first:
                    rejected = fixture.client.post(
                        "/dashboard/assistant-actions/" + operation_id + "/confirm",
                        data={"csrf": csrf + "invalid"})
                    self.assertEqual(rejected.status_code, 400)
                approved = fixture.client.post(
                    "/dashboard/assistant-actions/" + operation_id + "/confirm",
                    data={"csrf": csrf})
                self.assertEqual(approved.status_code, 303)
                with patch.object(email_manager, "_write_adapter", return_value=self.provider), \
                     patch.object(stalwart_write, "OPERATIONAL_WRITES_ENABLED", True), \
                     patch.object(stalwart_write, "JMAP_WRITE_ENABLED", True), \
                     patch.object(stalwart_write, "JMAP_UPDATE_ENABLED", True), \
                     patch.object(stalwart_write, "JMAP_DELETE_ENABLED", True):
                    result = fixture.client.post(
                        "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                        json={"operation_id": operation_id})
                self.assertEqual(result.status_code, 200, (action_id, result.get_json()))
                self.assertEqual(result.json["status"], "completed")
                self.assertEqual(result.json["result"]["state"], expected_state,
                                 (action_id, result.get_json()))
                # MCP responses contain only action outcome/correlation data,
                # never the address, alias or a credential-shaped value.
                response_text = repr(result.get_json())
                self.assertNotIn(address_a, response_text)
                self.assertNotIn("lab-alias@" + domain_a, response_text)
                self.assertNotIn("synthetic-password-never-log", response_text)
                if expected_state == "confirmed" and action_id != "mailbox.delete":
                    calls_before_replay = len(provider_calls)
                    replayed = propose(action_id, parameters, resource_id, idem)
                    self.assertEqual(replayed.status_code, 200,
                                     (action_id, replayed.get_json()))
                    self.assertEqual(replayed.json["status"], "completed")
                    self.assertTrue(replayed.json["replayed"])
                    self.assertEqual(len(provider_calls), calls_before_replay)
                elif expected_state == "confirmed" and action_id == "mailbox.delete":
                    calls_before_replay = len(provider_calls)
                    replayed = propose(action_id, parameters, resource_id, idem)
                    self.assertEqual(replayed.status_code, 403)
                    self.assertEqual(len(provider_calls), calls_before_replay)
                return operation_id, result

            # Authorization is revoked after valid human approval but before
            # execution; Core must deny with zero provider calls.
            pending = propose(first_action, parameters_for(first_action, extra_address),
                              "mailbox-resource-uncertain", "maily-revoke-before-write-01")
            self.assertEqual(pending.status_code, 202, pending.get_json())
            pending_id = pending.json["operation_id"]
            pending_page = fixture.client.get(
                "/dashboard/assistant-actions/" + pending_id + "/confirm")
            pending_csrf = re.search(rb'name="csrf" value="([^"]+)"',
                                     pending_page.data).group(1).decode()
            self.assertEqual(fixture.client.post(
                "/dashboard/assistant-actions/" + pending_id + "/confirm",
                data={"csrf": pending_csrf}).status_code, 303)
            fixture.store.allowed = False
            revoked_before_effect = fixture.client.post(
                "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                json={"operation_id": pending_id})
            fixture.store.allowed = True
            self.assertEqual(revoked_before_effect.status_code, 403)
            self.assertEqual(provider_calls, [])

            for index, action_id in enumerate(action_ids, start=1):
                if action_id == "mailbox.alias.delete" and "mailbox.alias.create" in action_ids:
                    alias = "lab-alias@" + domain_a
                    if alias not in boxes["remote-a"]["emails"]:
                        boxes["remote-a"]["emails"].append(alias)
                confirmed_action(action_id, parameters_for(action_id, address_a),
                                 "mailbox-resource-a", "maily-action-confirm-" +
                                 action_id.replace(".", "-") + f"-{index:03d}",
                                 invalid_csrf_first=index == 1)
                if action_id == "mailbox.suspend":
                    self.assertTrue(boxes["remote-a"]["suspended"])
                elif action_id == "mailbox.reactivate":
                    self.assertFalse(boxes["remote-a"]["suspended"])
                elif action_id == "mailbox.alias.create":
                    self.assertIn("lab-alias@" + domain_a, boxes["remote-a"]["emails"])
                elif action_id == "mailbox.alias.delete":
                    self.assertNotIn("lab-alias@" + domain_a, boxes["remote-a"]["emails"])
                elif action_id == "mailbox.delete":
                    self.assertFalse(boxes["remote-a"]["exists"])
            with self.storage.transaction() as db:
                state = db.execute(
                    "SELECT state FROM maily_mailbox_service_links WHERE association_id=?",
                    ("mailbox-association-remote-a",)).fetchone()[0]
                journal = {row["action"]: row["state"] for row in db.execute(
                    "SELECT action,state FROM maily_remote_operations "
                    "WHERE remote_id='remote-a'")}
            expected_journal = {operation_for_action[action_id]: "confirmed"
                                for action_id in action_ids}
            self.assertEqual(journal, expected_journal)
            if "mailbox.delete" in action_ids:
                self.assertEqual(state, "revoked")
                self.assertIn("mailbox-resource-a", self.resources.revoked)
            else:
                self.assertEqual(state, "active")
            maily_audit_actions = {call.args[1]
                                   for call in self.services.audit.record.call_args_list}
            expected_business_events = {
                "remote_email_" + operation_for_action[action_id] for action_id in action_ids}
            self.assertTrue(expected_business_events.issubset(maily_audit_actions))
            maily_audit_payload = repr([
                call.args for call in self.services.audit.record.call_args_list])
            self.assertNotIn(address_a, maily_audit_payload)
            self.assertNotIn("lab-alias@" + domain_a, maily_audit_payload)
            self.assertNotIn("synthetic-password-never-log", maily_audit_payload)
            self.assertTrue(all(
                call.args[2] in {"mailbox-resource-a", "mailbox-resource-uncertain"}
                for call in self.services.audit.record.call_args_list))

            # Provider timeout is uncertain, not retried. Maily's operation
            # journal remains uncertain and the replayed MCP receipt does not
            # issue a second adapter mutation.
            uncertain_id, uncertain_result = confirmed_action(
                first_action, parameters_for(first_action, extra_address),
                "mailbox-resource-uncertain", "maily-timeout-confirm-001",
                expected_state="uncertain")
            uncertain_operation = operation_for_action[first_action]
            self.assertEqual(provider_calls.count((uncertain_operation, "remote-uncertain")), 1)
            with self.storage.transaction() as db:
                journal_state = db.execute(
                    "SELECT state FROM maily_remote_operations WHERE action=? "
                    "AND remote_id='remote-uncertain'", (uncertain_operation,)).fetchone()[0]
            self.assertEqual(journal_state, "uncertain")
            replay = propose(first_action, parameters_for(first_action, extra_address),
                             "mailbox-resource-uncertain", "maily-timeout-confirm-001")
            self.assertEqual(replay.status_code, 200, replay.get_json())
            self.assertTrue(replay.json["replayed"])
            self.assertEqual(provider_calls.count((uncertain_operation, "remote-uncertain")), 1)

            # Scan all success, denied and uncertain MCP results plus the raw
            # Core/Maily audit payloads for mailbox addresses and credentials.
            for response in (isolated, no_permission, uncertain_result, replay):
                self.assertNotIn(address_a, repr(response.get_json()))
                self.assertNotIn("lab-alias@" + domain_a, repr(response.get_json()))
                self.assertNotIn("synthetic-password-never-log", repr(response.get_json()))
            maily_audit_payload = repr([
                call.args for call in self.services.audit.record.call_args_list])
            self.assertNotIn(address_a, maily_audit_payload)
            self.assertNotIn("lab-alias@" + domain_a, maily_audit_payload)
            self.assertNotIn("synthetic-password-never-log", maily_audit_payload)

            events = [event for event, _fields in fixture.audit.events]
            self.assertGreaterEqual(events.count("assistant_action_confirmation_requested"),
                                    len(action_ids) + 2)
            self.assertGreaterEqual(events.count("assistant_action_executed"),
                                    len(action_ids) + 1)
            self.assertTrue(any(event == "assistant_action_confirmation_approval_attempt"
                                for event in events))
            self.assertNotIn(address_a, repr(fixture.audit.events))
            self.assertNotIn("lab-alias@" + domain_a, repr(fixture.audit.events))
            self.assertNotIn("synthetic-password-never-log", repr(fixture.audit.events))

            # Revoke the remaining OAuth family and ensure the Core endpoint
            # rejects future proposals before any handler or provider call.
            family = next(row for row in fixture.adapter.oauth_store.active_families_for_subject(
                "user-1", "client", 4) if row["client_id"] == client_id)
            fixture.adapter.oauth_store.revoke_family(family["family_id"])
            denied_after_revoke = propose(first_action,
                parameters_for(first_action, extra_address), "mailbox-resource-uncertain",
                "maily-family-revoked-001")
            self.assertEqual(denied_after_revoke.status_code, 401)
            self.assertNotIn(address_a, repr(denied_after_revoke.get_json()))
            self.assertNotIn("synthetic-password-never-log",
                             repr(denied_after_revoke.get_json()))
            self.assertNotIn(address_a, repr(fixture.audit.events))
            self.assertNotIn("lab-alias@" + domain_a, repr(fixture.audit.events))
            self.assertNotIn("synthetic-password-never-log",
                             repr(fixture.audit.events))
            self.assertEqual(provider_calls.count((uncertain_operation, "remote-uncertain")), 1)
        finally:
            fixture.tearDown()
