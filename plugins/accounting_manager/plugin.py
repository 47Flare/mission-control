"""Atlas Core plugin entry point for the operational Accounting Manager UI."""
from __future__ import annotations

from datetime import date
from decimal import Decimal, InvalidOperation
from pathlib import Path
from collections.abc import Mapping
import csv
import hashlib
import hmac
import io
import json
import re

from flask import Blueprint, Response, abort, current_app, redirect, render_template, request, url_for

from . import AccountingService, AccountingStore, FinancialScope, LedgerScope, ManagementReports, Money


_SECTIONS = ("overview", "revenue", "expenses", "customers", "suppliers",
             "recurring", "payments", "reports", "settings", "audit")
_LABELS = {
    "overview": {"pt": "Visão geral", "en": "Overview"},
    "revenue": {"pt": "Receitas", "en": "Revenue"},
    "expenses": {"pt": "Despesas", "en": "Expenses"},
    "customers": {"pt": "Clientes", "en": "Customers"},
    "suppliers": {"pt": "Fornecedores", "en": "Suppliers"},
    "recurring": {"pt": "Recorrentes", "en": "Recurring"},
    "payments": {"pt": "Pagamentos", "en": "Payments"},
    "reports": {"pt": "Relatórios", "en": "Reports"},
    "settings": {"pt": "Definições", "en": "Settings"},
    "audit": {"pt": "Auditoria", "en": "Audit"},
}
_DEFAULT_CATEGORIES = {
    "Receita de serviços": "revenue", "Receita extraordinária": "revenue",
    "Infraestrutura": "expense", "Licenças": "expense", "Domínios": "expense",
    "Serviços externos": "expense", "Outras despesas": "expense",
}


class AccountingManagerPlugin:
    def __init__(self):
        self._context = None
        self._database = None
        self._config = {}

    def register(self, context):
        self._context = context
        self._config = dict(context.config)
        blueprint = Blueprint("accounting_manager", __name__,
                              template_folder="templates", static_folder="static")
        blueprint.add_url_rule("/accounting", "overview", self.overview, methods=["GET"])
        blueprint.add_url_rule("/accounting/<section>", "section", self.section, methods=["GET"])
        blueprint.add_url_rule("/accounting/initialize", "initialize_storage", self.initialize_storage, methods=["POST"])
        blueprint.add_url_rule("/accounting/entries", "create_entry", self.create_entry, methods=["POST"])
        blueprint.add_url_rule("/accounting/parties", "create_party", self.create_party, methods=["POST"])
        blueprint.add_url_rule("/accounting/categories", "create_category", self.create_category, methods=["POST"])
        blueprint.add_url_rule("/accounting/categories/<category_id>", "update_category", self.update_category, methods=["POST"])
        blueprint.add_url_rule("/accounting/settings", "update_settings", self.update_settings, methods=["POST"])
        blueprint.add_url_rule("/accounting/payments", "record_payment", self.record_payment, methods=["POST"])
        blueprint.add_url_rule("/accounting/reverse/<entry_id>", "reverse_entry", self.reverse_entry, methods=["POST"])
        blueprint.add_url_rule("/accounting/recurring", "generate_recurring", self.generate_recurring, methods=["POST"])
        blueprint.add_url_rule("/accounting/export.csv", "export_csv", self.export_csv, methods=["GET"])
        context.add_blueprint(blueprint, url_prefix="/dashboard", policies={
            "static": "accounting:read",
            "overview": "accounting:read", "section": "accounting:read",
            "initialize_storage": {"POST": "accounting:manage"},
            "create_entry": {"POST": "accounting:manage"},
            "create_party": {"POST": "accounting:manage"},
            "create_category": {"POST": "accounting:manage"},
            "update_category": {"POST": "accounting:manage"},
            "update_settings": {"POST": "accounting:manage"},
            "record_payment": {"POST": "accounting:payments_manage"},
            "reverse_entry": {"POST": "accounting:manage"},
            "generate_recurring": {"POST": "accounting:manage"},
            "export_csv": "accounting:reports_read",
        })
        context.add_menu_item({"key": "accounting-manager.home",
            "label": {"pt": "Financeiro", "en": "Accounting"},
            "endpoint": "accounting_manager.overview", "permission": "accounting:read"})

    def initialize(self, _context):
        # Storage/schema is created only by the explicit, authorized setup action.
        return None

    def shutdown(self, _context):
        self._database = None
        self._context = None

    def _identity_scope(self):
        identity = self._context.services.identity.current_identity()
        if identity is None or identity.authenticated is not True:
            abort(403)
        tenant = identity.account_id
        if identity.role == "superadmin":
            tenant = self._config.get("platform_account_id") or tenant
        if not isinstance(tenant, str) or not tenant.strip():
            abort(403)
        raw_scope = self._config.get("ledger_scope", "platform_customer")
        try:
            scope = FinancialScope(tenant, LedgerScope(raw_scope))
        except (TypeError, ValueError):
            abort(503)
        actor_factory = getattr(self._context.services, "plugin_ports", {}).get(
            "accounting-manager", {})
        actor_factory = (actor_factory.get("actor_ref") if isinstance(actor_factory, Mapping)
                         else getattr(actor_factory, "actor_ref", None))
        if callable(actor_factory):
            actor_ref = actor_factory(identity)
        else:
            secret_provider = getattr(self._context.services, "secrets", None)
            audit_key = secret_provider.get_secret("accounting-manager.audit-key") if secret_provider else None
            if isinstance(audit_key, str) and audit_key:
                digest = hmac.new(audit_key.encode("utf-8"), identity.subject_id.encode("utf-8"), hashlib.sha256).hexdigest()
            else:
                digest = hashlib.sha256(identity.subject_id.encode("utf-8")).hexdigest()
            actor_ref = "principal:" + digest
        return scope, actor_ref

    def _database_path(self):
        value = self._config.get("database_path")
        if not isinstance(value, str) or not value.strip():
            abort(503)
        return Path(value)

    def _existing_service(self):
        if self._database is not None:
            return self._database
        path = self._database_path()
        if not path.is_file():
            return None
        self._database = AccountingService(AccountingStore(path))
        return self._database

    @staticmethod
    def _locale():
        selected = request.args.get("lang", "pt").lower()
        return "en" if selected.startswith("en") else "pt"

    @staticmethod
    def _period():
        today = date.today()
        start_raw = request.args.get("start")
        end_raw = request.args.get("end")
        try:
            start = date.fromisoformat(start_raw) if start_raw else date(today.year, today.month, 1)
            end = date.fromisoformat(end_raw) if end_raw else today
        except ValueError:
            abort(400)
        if end < start:
            abort(400)
        return start, end

    def _parse_money(self, value, currency):
        language = self._locale()
        raw = str(value).strip().replace(" ", "").replace(" ", "")
        if language == "pt":
            if "." in raw and "," in raw:
                raw = raw.replace(".", "").replace(",", ".")
            else:
                raw = raw.replace(",", ".")
        return Money.from_major(raw, currency)

    def overview(self):
        return self._render("overview")

    def section(self, section):
        if section not in _SECTIONS:
            abort(404)
        return self._render(section)

    def _render(self, section):
        scope, _actor = self._identity_scope()
        service = self._existing_service()
        language = self._locale()
        if service is not None and not request.args.get("lang"):
            language = service.preferences(scope).get("locale", language)
        start, end = self._period()
        data = {"section": section, "labels": _LABELS, "language": language,
                "scope": scope, "start": start.isoformat(), "end": end.isoformat(),
                "service": service, "ready": service is not None,
                "categories": [], "parties": [], "entries": [], "overview": None,
                "open_items": [], "upcoming": [], "audit": [], "preferences": {"base_currency": "EUR", "locale": language}}
        if service is not None:
            data["entries"] = service.list_entries(scope, start=start, end=end,
                party_id=request.args.get("customer"), service_ref=request.args.get("service"),
                category_id=request.args.get("category"),
                party_kind="supplier" if section == "suppliers" else None)
            data["parties"] = service.list_parties(scope)
            data["categories"] = service.list_categories(scope)
            data["preferences"] = service.preferences(scope)
            data["audit"] = service.audit_history(scope)
            data["overview"] = ManagementReports(service).management_overview(
                scope, as_of=date.today(), forecast_months=6)
            for values in data["overview"]["month_to_date"]["by_currency"].values():
                revenue = values["revenue_minor"]
                values["margin_percent"] = (str((Decimal(values["net_minor"]) * 100 / Decimal(revenue)).quantize(Decimal("0.1")))
                    if revenue else None)
            data["open_items"] = service.outstanding(scope, as_of=date.today())
            data["open_total_by_currency"] = {}
            for item in data["open_items"]:
                currency = item["currency"]
                data["open_total_by_currency"][currency] = data["open_total_by_currency"].get(currency, 0) + item["outstanding_minor"]
            data["upcoming"] = service.upcoming(scope, start=date.today(),
                end=date.fromordinal(date.today().toordinal() + 30))
            if section == "customers":
                data["profitability"] = service.profitability(scope, start=start, end=end,
                    party_id=request.args.get("customer"), service_ref=request.args.get("service"),
                    category_id=request.args.get("category"))
                data["party_totals"] = data["profitability"]
                data["customer_balances"] = {party["party_id"]: service.account_balance(scope, party["party_id"])
                    for party in data["parties"] if party["kind"] == "customer"}
            if section == "suppliers":
                data["supplier_expenses"] = service.list_entries(scope, start=start, end=end,
                    party_id=request.args.get("customer"), service_ref=request.args.get("service"),
                    category_id=request.args.get("category"), kind="expense", party_kind="supplier")
            if section == "reports":
                data["monthly"] = service.monthly_report(scope, start=start, end=end,
                    party_id=request.args.get("customer"), service_ref=request.args.get("service"),
                    category_id=request.args.get("category"))
            if section == "payments":
                data["payment_allocations"] = service.payment_allocations(scope)
        else:
            data["empty_message"] = ("Ainda não existem dados financeiros." if language == "pt"
                                      else "No financial data has been recorded yet.")
        return render_template("accounting_manager/index.html", **data)

    def initialize_storage(self):
        scope, actor_ref = self._identity_scope()
        if self._existing_service() is not None:
            return redirect(url_for("accounting_manager.section", section="settings"))
        self._database = AccountingService(AccountingStore(self._database_path()))
        for name, kind in _DEFAULT_CATEGORIES.items():
            self._database.add_category(scope, name=name, kind=kind, actor_ref=actor_ref)
        return redirect(url_for("accounting_manager.section", section="overview"))

    def create_entry(self):
        scope, actor = self._identity_scope()
        service = self._require_service()
        try:
            amount = self._parse_money(request.form.get("amount", ""), request.form.get("currency", "EUR").upper())
            entry_date = date.fromisoformat(request.form.get("effective_date", ""))
            due_raw = request.form.get("due_date", "").strip()
            due_date = date.fromisoformat(due_raw) if due_raw else None
            kind = request.form.get("kind", "")
            service.post_entry(scope, kind=kind, amount=amount, effective_date=entry_date,
                description=request.form.get("description", ""), actor_ref=actor,
                idempotency_key=request.form.get("idempotency_key", ""),
                party_id=request.form.get("party_id") or None,
                category_id=request.form.get("category_id") or None,
                service_ref=request.form.get("service_ref") or None,
                resource_ref=request.form.get("resource_ref") or None, due_date=due_date)
        except (ValueError, InvalidOperation):
            abort(400)
        return redirect(url_for("accounting_manager.section", section="revenue" if kind == "revenue" else "expenses"))

    def create_party(self):
        scope, actor = self._identity_scope()
        kind = request.form.get("kind")
        self._require_service().add_party(scope, kind=kind, name=request.form.get("name", ""),
            actor_ref=actor, external_ref=request.form.get("external_ref") or None)
        return redirect(url_for("accounting_manager.section", section="customers" if kind == "customer" else "suppliers"))

    def create_category(self):
        scope, actor = self._identity_scope()
        self._require_service().add_category(scope, name=request.form.get("name", ""),
            kind=request.form.get("kind", ""), actor_ref=actor)
        return redirect(url_for("accounting_manager.section", section="settings"))

    def update_category(self, category_id):
        scope, actor = self._identity_scope()
        try:
            self._require_service().update_category(scope, category_id,
                name=request.form.get("name", ""), kind=request.form.get("kind", ""),
                actor_ref=actor)
        except (ValueError, KeyError):
            abort(400)
        return redirect(url_for("accounting_manager.section", section="settings"))

    def update_settings(self):
        scope, actor = self._identity_scope()
        try:
            self._require_service().update_preferences(scope,
                base_currency=request.form.get("base_currency", "EUR"),
                locale=request.form.get("locale", "pt"), actor_ref=actor)
        except ValueError:
            abort(400)
        return redirect(url_for("accounting_manager.section", section="settings"))

    def record_payment(self):
        scope, actor = self._identity_scope()
        service = self._require_service()
        try:
            amount = self._parse_money(request.form["amount"], request.form.get("currency", "EUR"))
            invoice_ids = request.form.getlist("invoice_entry_id")
            allocation_amounts = request.form.getlist("allocation_amount")
            allocation = {}
            for invoice_id, allocation_value in zip(invoice_ids, allocation_amounts):
                if invoice_id and allocation_value:
                    allocation[invoice_id] = self._parse_money(
                        allocation_value, request.form.get("currency", "EUR")).minor_units
            if not allocation and request.form.get("invoice_entry_id"):
                allocation = {request.form["invoice_entry_id"]: amount.minor_units}
            service.record_payment(scope, party_id=request.form["party_id"], amount=amount,
                effective_date=date.fromisoformat(request.form["effective_date"]), actor_ref=actor,
                idempotency_key=request.form["idempotency_key"], allocations=allocation)
        except (ValueError, KeyError):
            abort(400)
        return redirect(url_for("accounting_manager.section", section="payments"))

    def reverse_entry(self, entry_id):
        scope, actor = self._identity_scope()
        try:
            self._require_service().reverse_entry(scope, entry_id, actor_ref=actor,
                idempotency_key=request.form.get("idempotency_key", ""))
        except (ValueError, KeyError):
            abort(400)
        return redirect(url_for("accounting_manager.section", section="audit"))

    def generate_recurring(self):
        scope, actor = self._identity_scope()
        try:
            self._require_service().generate_recurring_occurrences(scope,
                recurring_key=request.form["recurring_key"], kind=request.form["kind"],
            amount=self._parse_money(request.form["amount"], request.form.get("currency", "EUR")),
                description=request.form["description"], first_due=date.fromisoformat(request.form["first_due"]),
                through=date.fromisoformat(request.form["through"]),
                cadence_months=int(request.form["cadence_months"]), actor_ref=actor,
                party_id=request.form.get("party_id") or None,
                service_ref=request.form.get("service_ref") or None)
        except (ValueError, KeyError):
            abort(400)
        return redirect(url_for("accounting_manager.section", section="recurring"))

    def export_csv(self):
        scope, _actor = self._identity_scope()
        service = self._require_service()
        start, end = self._period()
        rows = service.monthly_report(scope, start=start, end=end,
            party_id=request.args.get("customer"), service_ref=request.args.get("service"),
            category_id=request.args.get("category"))
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["period", "currency", "revenue_minor", "expense_minor", "net_minor", "entry_count"])
        for row in rows:
            writer.writerow([row[key] for key in ("period", "currency", "revenue_minor", "expense_minor", "net_minor", "entry_count")])
        return Response("\ufeff" + output.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=accounting-report.csv"})

    def _require_service(self):
        service = self._existing_service()
        if service is None:
            abort(409)
        return service


def create_plugin():
    return AccountingManagerPlugin()
