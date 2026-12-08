"""Synthetic HTTP MCP + Core OAuth + PluginManager vertical for Accounting.

Run from the pinned Core checkout with Core tests, candidate plugin and this
test directory on PYTHONPATH. No customer data or live service is used.
"""
from __future__ import annotations

from datetime import date
import asyncio
import json
import re
import unittest
import warnings
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

from flask import session

class AccountingHttpMcpVerticalTests(unittest.TestCase):
    def setUp(self):
        from test_plugin_ui import AccountingPluginCoreIntegrationTests
        from test_core_external_oauth import CoreExternalOAuthTests
        self.accounting = AccountingPluginCoreIntegrationTests()
        self.accounting.setUp()
        self.oauth = CoreExternalOAuthTests()
        self.oauth.setUp()

        # Make the real Core OAuth fixture operate on the real candidate
        # PluginManager and its SQLite Resource Registry/authorization ports.
        manager = self.accounting.manager
        manager.permissions = set(manager.sources["accounting-manager"].manifest.permissions)
        self.oauth.app.extensions["47flare.plugin_manager"] = manager
        self.oauth.adapter.plugin_manager = manager
        self.oauth.adapter.authorization.plugin_manager = manager
        self.oauth.adapter.resource_registry = self.accounting.registry
        self.oauth.adapter.resource_authorization = self.accounting.resource_authorization
        self.oauth.adapter.resource_view = self.oauth.adapter._resource_view()

        # OAuth's synthetic account directory uses the same isolated account
        # and service as the Accounting Registry fixture.
        self.oauth.store.account_is_active = lambda account_id: account_id in {"acct-a", "acct-b"}
        self.oauth.store.active_account_matches_exact = lambda name: (
            [{"id": "acct-a", "name": name}] if name == "Synthetic A" else
            [{"id": "acct-b", "name": name}] if name == "Synthetic B" else [])
        self.oauth.account_directory.accounts = [
            {"id": "acct-a", "name": "Synthetic A"},
            {"id": "acct-b", "name": "Synthetic B"},
        ]
        self.oauth.local_authorization.allowed_admin_accounts.update({"acct-a", "acct-b"})
        original_admin_authorizer = self.oauth.local_authorization.authorize_admin_subject

        def admin_authorizer(actor_id, version, request_):
            if request_.permission in {"accounting:read", "accounting:manage"}:
                from core.contracts import AuthorizationDecision
                return AuthorizationDecision(
                    self.oauth.local_authorization.allow_admin is True
                    and actor_id == "admin-1" and version == 7
                    and getattr(getattr(request_, "client", None), "access_account_id", None)
                    in {"acct-a", "acct-b"}, "synthetic_accounting_permission")
            return original_admin_authorizer(actor_id, version, request_)

        self.oauth.local_authorization.authorize_admin_subject = admin_authorizer
        self.oauth.store.resource_service_id_for_key = self._service_id
        self.oauth.store.resource_service_is_active = lambda account_id, service_id, plugin_id: (
            plugin_id == "accounting-manager"
            and service_id == self._service_id(account_id,
                "accounting-manager.platform-billing", plugin_id))

        # Synthetic account and ledger are provisioned through the real
        # PluginManager resource port and Accounting service store.
        self.accounting.active["acct-a"] = True
        self.accounting.entitlement_active["acct-a"] = True
        self.accounting.service_active["acct-a"] = True
        resource = self.accounting._register_ledger_resource(
            "acct-a", "accounting-manager.platform-billing", "platform_customer")
        self.resource = resource
        from accounting_manager.scope import FinancialScope, LedgerScope
        self.scope = FinancialScope("acct-a", LedgerScope.PLATFORM_CUSTOMER)
        plugin = manager._instances["accounting-manager"][0]
        self.accounting._bind_assistant_test_ledger(resource, self.scope)
        plugin._database.add_party(self.scope, kind="customer", name="Synthetic customer",
            actor_ref="test:actor", party_id="customer-http-mcp")
        plugin._database.post_entry(self.scope, kind="revenue", amount=__import__(
            "accounting_manager.money", fromlist=["Money"]).Money(1800, "EUR"),
            effective_date=date(2026, 12, 1), due_date=date(2026, 12, 10),
            description="Synthetic open receivable", party_id="customer-http-mcp",
            actor_ref="test:actor", idempotency_key="http-mcp-seed-entry-0001")

        source = manager.sources["accounting-manager"]
        approved = ("accounting-manager.receivables.list",
                    "accounting-manager.receivables.aging",
                    "accounting-manager.billing.summary",
                    "accounting-manager.receivables.create")
        from dataclasses import replace
        manager.sources["accounting-manager"] = replace(
            source, approved_assistant_actions=approved,
            assistant_action_catalog_enabled=False)

        # The Core plugin lease must reflect the live OAuth principal while
        # the request is executing, rather than a fixture identity.
        self.accounting.identity.current_identity = self.oauth.adapter.identity_service.current_identity
        self.accounting.resource_authorization._oauth_family_is_active = (
            self.oauth.adapter.oauth_store.family_is_active)
        self.oauth.adapter.configure_action_runtime(self.oauth.root, b"a" * 32)

    def tearDown(self):
        self.oauth.tearDown()
        self.accounting.tearDown()

    def _service_id(self, account_id, service_key, plugin_id):
        if plugin_id != "accounting-manager" or account_id != "acct-a":
            return None
        return next((row["id"] for row in self.accounting.allowed_services.get(account_id, ())
                     if row["service_key"] == service_key and row["status"] == "active"
                     and row["catalog_status"] == "active"), None)

    def _oauth_token_and_select_account(self):
        from core.contracts import Identity
        self.oauth.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.oauth.auth_store.admin_version = 7
        self.oauth.local_authorization.allow_admin = True
        with self.oauth.client.session_transaction() as cookie:
            cookie["standalone_gateway_binding"] = "synthetic-admin-session"
            cookie["standalone_session_version"] = 7

        verifier = "a" * 48
        client_id, code = self.oauth._authorize("http://127.0.0.1/callback",
            self.oauth._challenge(verifier), account_ids=["acct-a"],
            scope="mcp:read mcp:write")
        tokens = self.oauth._token(client_id, code, verifier)

        page = self.oauth.client.get("/dashboard/admin/core/mcp-account-context")
        csrf = re.search(rb'name="csrf" value="([^\"]+)"', page.data).group(1).decode()
        lookup = self.oauth.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "lookup": "1", "account_name": "Synthetic A"})
        self.assertEqual(lookup.status_code, 200, lookup.get_data(as_text=True))
        selector = re.search(rb'name="selector" value="([0-9a-f]{64})"',
                             lookup.data).group(1).decode()
        selected = self.oauth.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "select": "1", "selector": selector,
            "account_name": "Synthetic A"})
        self.assertEqual(selected.status_code, 303, selected.get_data(as_text=True))
        family = self.oauth.adapter.oauth_store.active_families_for_subject(
            "admin-1", "superadmin", 7)[0]
        self.assertEqual(self.oauth.adapter.action_store.selected_oauth_account_context(
            family_id=family["family_id"], client_id=client_id,
            actor_id="admin-1", session_version=7, require_audit=False), "acct-a")
        return tokens["access_token"], client_id, family["family_id"]

    def test_oauth_http_mcp_reads_and_confirmed_create_through_plugin_manager(self):
        try:
            import httpx2
            from mcp import Client
            from mcp.client.streamable_http import streamable_http_client
            from mcp.server.auth.provider import AccessToken
            from mcp.server.transport_security import TransportSecuritySettings
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="starlette.middleware.wsgi is deprecated")
                from starlette.middleware.wsgi import WSGIMiddleware
        except ImportError as exc:
            self.skipTest(f"MCP SDK test dependency unavailable: {type(exc).__name__}")

        from mission_control_mcp.action_protocol import action_tool_name
        from mission_control_mcp.server import CoreTokenVerifier, Settings, create_server, get_access_token

        token, client_id, family_id = self._oauth_token_and_select_account()
        core_broker = self.oauth.adapter.action_runtime.broker
        accounting_plugin = self.accounting.manager._instances["accounting-manager"][0]
        action = core_broker.actions.get("accounting-manager.receivables.create")
        self.assertIsNotNone(action, {"actions": sorted(core_broker.actions),
            "manager_actions": sorted(self.accounting.manager.assistant_actions),
            "approved": self.accounting.manager.sources["accounting-manager"].approved_assistant_actions,
            "enabled": self.accounting.manager.sources["accounting-manager"].assistant_action_catalog_enabled})
        from core.assistant_actions import ActionPrincipal
        from core.contracts import ClientContext, Identity
        principal = ActionPrincipal(identity=Identity("admin-1", None, "superadmin", True),
            client=ClientContext("acct-a", "acct-a", True), client_id=client_id,
            oauth_scopes=frozenset({"mcp:read", "mcp:write"}), session_version=7,
            account_ids=("acct-a",), oauth_family_id=family_id)
        with self.oauth.app.test_request_context("/synthetic/grant", method="POST"):
            session["standalone_gateway_binding"] = "synthetic-admin-session"
            session["standalone_session_version"] = 7
            live_identity = self.accounting.identity.current_identity
            self.accounting.identity.current_identity = lambda: principal.identity
            try:
                self.accounting.resource_authorization.issue_assistant_action_grant(
                    action=action, account_id="acct-a", resource_id=self.resource.id,
                    client_id=client_id, family_id=family_id, account_ids=("acct-a",),
                    oauth_scopes=("mcp:read", "mcp:write"), session_version=7)
            finally:
                self.accounting.identity.current_identity = live_identity

        settings = Settings(public_url="https://core.test", core_url="https://core.test",
            issuer_url="https://core.test", introspection_secret="i" * 40)
        provider_state = {"access_token": token}
        core_results = []

        class LiveCoreActions:
            async def list_actions(_self):
                response = self.oauth.client.get("/oauth/mcp/v1/actions",
                    headers={"Authorization": "Bearer " + provider_state["access_token"]})
                if response.status_code != 200:
                    raise AssertionError("Core action catalog unavailable")
                return response.json["actions"]

            async def call_action(_self, action_id, arguments):
                response = self.oauth.client.post("/oauth/mcp/v1/actions/" + action_id,
                    headers={"Authorization": "Bearer " + provider_state["access_token"]},
                    json=arguments)
                result = response.get_json()
                core_results.append(result)
                return result

            async def execute_approved(_self, operation_id):
                response = self.oauth.client.post("/oauth/mcp/v1/actions/execute-approved",
                    headers={"Authorization": "Bearer " + provider_state["access_token"]},
                    json={"operation_id": operation_id})
                result = response.get_json()
                core_results.append(result)
                return result

        server = create_server(settings, action_client=LiveCoreActions())
        mcp_app = server.streamable_http_app(transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["core.test"], allowed_origins=["https://core.test"]))
        flask_app = WSGIMiddleware(self.oauth.app)

        async def combined(scope, receive, send):
            if scope["type"] == "http" and scope.get("path") == "/mcp":
                await mcp_app(scope, receive, send)
            else:
                await flask_app(scope, receive, send)

        async def verify_with_live_core(_verifier, supplied_token):
            response = self.oauth.client.post("/oauth/introspect", data={"token": supplied_token},
                headers={"Authorization": "Bearer " + "i" * 40})
            data = response.get_json(silent=True) or {}
            if response.status_code != 200 or data.get("active") is not True:
                return None
            return AccessToken(token=supplied_token, client_id=data["client_id"],
                scopes=data["scope"].split(), expires_at=data["exp"],
                resource=data["aud"], subject=data["sub"], claims=data)

        async def run_client():
            async with mcp_app.router.lifespan_context(mcp_app):
                async with httpx2.AsyncClient(
                        transport=httpx2.ASGITransport(app=combined),
                        base_url="https://core.test",
                        headers={"Authorization": "Bearer " + token}) as http_client:
                    async with Client(streamable_http_client(
                            settings.resource_uri, http_client=http_client)) as client:
                        tools = await client.list_tools()
                        names = {tool.name for tool in tools.tools}
                        list_tool = action_tool_name("accounting-manager.receivables.list")
                        aging_tool = action_tool_name("accounting-manager.receivables.aging")
                        billing_tool = action_tool_name("accounting-manager.billing.summary")
                        create_tool = action_tool_name("accounting-manager.receivables.create")
                        self.assertIn(list_tool, names)
                        self.assertIn(aging_tool, names)
                        self.assertIn(billing_tool, names)
                        self.assertIn(create_tool, names)
                        self.assertNotIn(action_tool_name("accounting-manager.payments.record"), names)
                        read = await client.call_tool(list_tool, {
                            "parameters": {"status": "all", "limit": 10},
                            "resource_id": self.resource.id,
                            "idempotency_key": "accounting-http-read-0001"})
                        self.assertFalse(read.is_error, read.content)
                        self.assertIn("Synthetic customer", read.content[0].text)
                        self.assertIn('"amount_minor":1800', read.content[0].text)

                        aging = await client.call_tool(aging_tool, {
                            "parameters": {"as_of": "2026-12-15"},
                            "resource_id": self.resource.id,
                            "idempotency_key": "accounting-http-aging-0001"})
                        self.assertFalse(aging.is_error, aging.content)
                        aging_response = json.loads(aging.content[0].text)
                        self.assertEqual(aging_response["status"], "completed")
                        aging_result = aging_response["result"]
                        self.assertEqual(aging_result["as_of"], "2026-12-15")
                        self.assertEqual(
                            aging_result["by_currency"]["EUR"]["days_1_30_minor"], 1800)

                        billing = await client.call_tool(billing_tool, {
                            "parameters": {"period": "year_to_date"},
                            "resource_id": self.resource.id,
                            "idempotency_key": "accounting-http-billing-0001"})
                        self.assertFalse(billing.is_error, billing.content)
                        billing_response = json.loads(billing.content[0].text)
                        self.assertEqual(billing_response["status"], "completed")
                        billing_result = billing_response["result"]
                        self.assertEqual(billing_result["period_start"], "2026-01-01")
                        self.assertTrue(billing_result["operational_only"])
                        self.assertEqual(billing_result["outstanding_count"], 1)
                        self.assertNotIn("margin", billing.content[0].text.lower())

                        create = await client.call_tool(create_tool, {
                            "parameters": {"customer_id": "customer-http-mcp",
                                "amount_minor": 4500, "currency": "EUR",
                                "due_date": "2026-12-20",
                                "description": "Synthetic MCP confirmed create"},
                            "resource_id": self.resource.id,
                            "idempotency_key": "accounting-http-create-0001"})
                        self.assertFalse(create.is_error, create.content)
                        pending = json.loads(create.content[0].text)
                        self.assertEqual(pending["status"], "awaiting_confirmation")
                        operation_id = pending["operation_id"]
                        confirmation = self.oauth.client.get(
                            "/dashboard/assistant-actions/" + operation_id + "/confirm")
                        self.assertEqual(confirmation.status_code, 200,
                            confirmation.get_data(as_text=True))
                        csrf = re.search(rb'name="csrf" value="([^\"]+)"',
                                          confirmation.data).group(1).decode()
                        approved = self.oauth.client.post(
                            "/dashboard/assistant-actions/" + operation_id + "/confirm",
                            data={"csrf": csrf})
                        self.assertEqual(approved.status_code, 303,
                            approved.get_data(as_text=True))
                        original_emit = core_broker.audit.emit
                        lose_ack = {"pending": True}

                        def lose_core_ack(event, fields, **kwargs):
                            if event == "assistant_action_executed" and lose_ack["pending"]:
                                lose_ack["pending"] = False
                                raise OSError("synthetic Core audit acknowledgement loss")
                            return original_emit(event, fields, **kwargs)

                        with patch.object(core_broker.audit, "emit",
                                          side_effect=lose_core_ack):
                            interrupted = await client.call_tool(
                                "assistant_actions_execute_approved",
                                {"operation_id": operation_id})
                        self.assertTrue(interrupted.is_error, interrupted.content)
                        lost_text = " ".join(block.text for block in interrupted.content
                                             if hasattr(block, "text"))
                        uncertain_claim = core_broker.authorization_coordinator.claim_for_request(
                            operation_id)
                        self.assertIsNotNone(uncertain_claim)
                        self.assertNotIn(uncertain_claim.command_id, lost_text)
                        self.assertNotIn(uncertain_claim.binding_digest, lost_text)
                        after_loss = accounting_plugin._database.list_entries(self.scope)
                        self.assertEqual(sum(row["description"] ==
                            "Synthetic MCP confirmed create" for row in after_loss), 1)

                        resolver_calls = 0
                        original_resolver = accounting_plugin._database.assistant_action_receipt

                        def count_resolver(**kwargs):
                            nonlocal resolver_calls
                            resolver_calls += 1
                            return original_resolver(**kwargs)

                        with patch.object(accounting_plugin._database,
                                          "assistant_action_receipt",
                                          side_effect=count_resolver):
                            executed = await client.call_tool(
                                "assistant_actions_execute_approved",
                                {"operation_id": operation_id})
                        self.assertFalse(executed.is_error, executed.content)
                        result = json.loads(executed.content[0].text)
                        self.assertEqual(result["status"], "completed")
                        self.assertEqual(resolver_calls, 1)
                        self.assertEqual(core_broker.authorization_coordinator.claim_for_request(
                            operation_id).state, "completed")
                        self.assertNotIn(uncertain_claim.command_id, executed.content[0].text)
                        self.assertNotIn(uncertain_claim.binding_digest, executed.content[0].text)
                        return names, result

        with patch.object(CoreTokenVerifier, "verify_token", new=verify_with_live_core):
            names, result = asyncio.run(run_client())
        self.assertEqual(result["status"], "completed")
        entries = accounting_plugin._database.list_entries(self.scope)
        self.assertEqual(sum(row["description"] == "Synthetic MCP confirmed create"
                             for row in entries), 1)
        self.assertTrue(any(event == "assistant_action_executed"
                            for event, _fields in self.oauth.audit.events))
        self.assertFalse(any("payments." in name for name in names))


if __name__ == "__main__":
    unittest.main()
