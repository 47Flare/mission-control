import re
import tempfile
from pathlib import Path
import unittest

from core.contracts import AuthorizationDecision, CoreConfig, Identity
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginManager
from core.csrf import SessionCSRF
from flask import Flask

from plugins.accounting_manager.core_adapter import create_core_source, load_manifest


class Services:
    def __init__(self, allowed=None):
        self.allowed = set(allowed or {
            "accounting:read", "accounting:manage", "accounting:payments_manage",
            "accounting:reports_read"})
        self.identity = self
        self.authorization = self
        self.audit = self
        self.plugin_ports = {}
        self.client_context = None
        self.hosting_context = None
        self.resource_context = None
        self.delegation = None

    def current_identity(self):
        return Identity("synthetic-admin", "synthetic-platform", "superadmin")

    def authorize(self, request):
        return AuthorizationDecision(request.permission in self.allowed)

    def emit(self, event, fields):
        return None


class AccountingPluginIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / "private" / "accounting.sqlite3"
        self.app, self.manager = self.create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        self.manager.shutdown()
        self.temp.cleanup()

    def create_app(self, allowed=None):
        app = Flask(__name__)
        app.secret_key = "synthetic-accounting-test-secret-32-bytes"
        app.config.update(TESTING=True)
        csrf = SessionCSRF()
        source = create_core_source(module_name="plugins.accounting_manager")
        manager = PluginManager(app, Services(allowed), config=CoreConfig({
            "accounting-manager": {"database_path": str(self.database),
                                   "ledger_scope": "platform_customer",
                                   "platform_account_id": "synthetic-platform"}}),
            trusted_plugins={"accounting-manager"}, csrf_protector=csrf)
        manager.discover((source,))
        manager.activate(("accounting-manager",))
        app.jinja_env.globals["core_csrf_token"] = csrf.token
        return app, manager

    def token(self):
        response = self.client.get("/dashboard/accounting")
        self.assertEqual(response.status_code, 200)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        if match is None and self.database.exists():
            response = self.client.get("/dashboard/accounting/revenue")
            match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def test_manifest_matches_current_host_contract(self):
        parsed = manifest_from_mapping(load_manifest())
        self.assertEqual(parsed.name, "accounting-manager")
        self.assertIn("accounting:read", parsed.permissions)
        self.assertEqual(parsed.service_entitlements["accounting_manager"],
                         (("accounting:read", "*"),))

    def test_empty_state_has_no_database_until_explicit_authorized_post(self):
        page = self.client.get("/dashboard/accounting")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Preparar área financeira".encode(), page.data)
        self.assertFalse(self.database.exists())
        self.assertEqual(self.client.post("/dashboard/accounting/initialize").status_code, 400)
        token = self.token()
        initialized = self.client.post("/dashboard/accounting/initialize",
                                       data={"csrf_token": token})
        self.assertEqual(initialized.status_code, 302)
        self.assertTrue(self.database.exists())

    def test_manual_revenue_is_saved_and_visible_with_csrf(self):
        token = self.token()
        self.client.post("/dashboard/accounting/initialize", data={"csrf_token": token})
        token = self.token()
        response = self.client.post("/dashboard/accounting/entries", data={
            "csrf_token": token, "kind": "revenue", "amount": "125,50", "currency": "EUR",
            "effective_date": "2026-12-01", "due_date": "2026-12-15",
            "description": "Synthetic hosting", "idempotency_key": "synthetic-revenue-1",
            "service_ref": "hosting-basic", "resource_ref": "server-synthetic"})
        self.assertEqual(response.status_code, 302)
        page = self.client.get("/dashboard/accounting/revenue?lang=en&start=2026-12-01&end=2026-12-31")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Synthetic hosting", page.data)
        self.assertIn(b"125.50", page.data)

    def test_authorization_and_csv_permissions_are_enforced_by_core_manager(self):
        self.manager.shutdown()
        app, manager = self.create_app(allowed={"accounting:read"})
        client = app.test_client()
        page = client.get("/dashboard/accounting")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
        self.assertEqual(client.post("/dashboard/accounting/initialize",
                         data={"csrf_token": token}).status_code, 403)
        self.assertEqual(client.get("/dashboard/accounting/export.csv").status_code, 403)
        manager.shutdown()
        self.manager = manager

    def test_csv_export_is_permission_gated_and_has_stable_columns(self):
        token = self.token()
        self.client.post("/dashboard/accounting/initialize", data={"csrf_token": token})
        response = self.client.get("/dashboard/accounting/export.csv?start=2026-12-01&end=2026-12-31")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.mimetype == "text/csv")
        self.assertIn(b"period,currency,revenue_minor,expense_minor,net_minor,entry_count", response.data)

    def test_settings_and_categories_are_editable_with_audit(self):
        token = self.token()
        self.client.post("/dashboard/accounting/initialize", data={"csrf_token": token})
        plugin = self.manager._instances["accounting-manager"][0]
        scope = __import__("plugins.accounting_manager.scope", fromlist=["FinancialScope"]).FinancialScope(
            "synthetic-platform", __import__("plugins.accounting_manager.scope", fromlist=["LedgerScope"]).LedgerScope.PLATFORM_CUSTOMER)
        category = plugin._existing_service().list_categories(scope)[0]
        token = self.token()
        response = self.client.post(f"/dashboard/accounting/categories/{category['category_id']}",
            data={"csrf_token": token, "name": "Infrastructure and compute", "kind": "expense"})
        self.assertEqual(response.status_code, 302)
        token = self.token()
        response = self.client.post("/dashboard/accounting/settings", data={
            "csrf_token": token, "base_currency": "EUR", "locale": "en"})
        self.assertEqual(response.status_code, 302)
        updated = plugin._existing_service().list_categories(scope)
        self.assertIn("Infrastructure and compute", [row["name"] for row in updated])
        self.assertEqual(plugin._existing_service().preferences(scope)["locale"], "en")

    def test_customer_and_payment_ui_shows_partial_allocation_balance(self):
        token = self.token()
        self.client.post("/dashboard/accounting/initialize", data={"csrf_token": token})
        service = self.manager._instances["accounting-manager"][0]._existing_service()
        from plugins.accounting_manager.money import Money
        from plugins.accounting_manager.scope import FinancialScope, LedgerScope
        from datetime import date
        scope = FinancialScope("synthetic-platform", LedgerScope.PLATFORM_CUSTOMER)
        party = service.add_party(scope, kind="customer", name="Customer UI", actor_ref="synthetic")
        invoice = service.post_entry(scope, kind="revenue", amount=Money(5000),
            effective_date=date.today(), due_date=date.today(), description="UI invoice",
            actor_ref="synthetic", idempotency_key="ui-invoice", party_id=party)
        service.record_payment(scope, party_id=party, amount=Money(2000),
            effective_date=date.today(), actor_ref="synthetic", idempotency_key="ui-payment",
            allocations={invoice: 2000})
        customer_page = self.client.get("/dashboard/accounting/customers")
        self.assertIn(b"Customer UI", customer_page.data)
        self.assertIn(b"30,00", customer_page.data)
        payments_page = self.client.get("/dashboard/accounting/payments")
        self.assertIn(b"Aloca\xc3\xa7\xc3\xb5es de pagamentos", payments_page.data)
        self.assertIn(invoice.encode(), payments_page.data)


if __name__ == "__main__":
    unittest.main()
