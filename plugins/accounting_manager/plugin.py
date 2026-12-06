"""Atlas Core plugin entry point for the operational Accounting Manager UI."""
from __future__ import annotations

from datetime import date
from decimal import Decimal, InvalidOperation
from pathlib import Path
from collections.abc import Mapping
import csv
import hashlib
import io
import json
import re
import secrets

from flask import (Blueprint, Response, abort, after_this_request, g, make_response,
                   redirect, render_template, request, url_for)
from werkzeug.exceptions import HTTPException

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
_NOTICE_EVENT_SPECS = {
    "accounting-manager.billing.customer-notice": {
        "service_key": "accounting-manager.platform-billing",
        "permission": "accounting:read", "recipient_type": "customer"},
}
_NOTICE_DIAGNOSTIC_ERROR_CODES = frozenset({
    "account_inactive", "due_date_changed", "expired",
    "host_notification_approval_pending", "policy_disabled",
    "publish_failed", "receivable_settled", "service_inactive",
})


def _register_notice_delivery_guards(context, handler):
    """Require the Core guard contract; never load notices unguarded."""
    if not _NOTICE_EVENT_SPECS:
        return
    register_guard = getattr(context, "register_notification_delivery_guard", None)
    if not callable(register_guard):
        raise RuntimeError("notification_delivery_guard_api_unavailable")
    for event_type in _NOTICE_EVENT_SPECS:
        try:
            register_guard(event_type, handler)
        except ValueError as exc:
            # A host may intentionally leave this notification inactive until
            # its exact event policy is approved. Other registration failures
            # indicate an incompatible or invalid host contract and must abort.
            if str(exc) != "notification_delivery_guard_not_approved":
                raise

_ASSISTANT_ACTIONS = (
    {
        "id": "receivables.list",
        "service": "accounting-manager.platform-billing", "operation": "read",
        "name": {"pt": "Consultar cobranças", "en": "List receivables"},
        "description": {"pt": "Consulta cobranças pendentes da conta ativa.",
                        "en": "Lists open receivables for the active account."},
        "result": {"pt": "Cobranças pendentes, sem dados de custos internos.",
                   "en": "Open receivables without internal cost data."},
        "version": "1.0.0",
        "parameters": {"type": "object", "properties": {
            "status": {"type": "string", "enum": ["open", "overdue", "due_soon", "all"],
                       "minLength": 1, "maxLength": 16},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100}},
            "required": ["status", "limit"], "additionalProperties": False},
        "capability": "accounting:read", "scope": "resource",
        "resource_type": "financial-ledger", "risk": "low", "effect": "read",
        "confirmation_required": False,
    },
    {
        "id": "receivables.aging",
        "service": "accounting-manager.platform-billing", "operation": "read",
        "name": {"pt": "Antiguidade de cobranças", "en": "Receivables aging"},
        "description": {"pt": "Resume cobranças pendentes por antiguidade.",
                        "en": "Summarizes open receivables by age."},
        "result": {"pt": "Totais por moeda e intervalo de atraso.",
                   "en": "Currency totals by overdue age bucket."},
        "version": "1.0.0",
        "parameters": {"type": "object", "properties": {
            "as_of": {"type": "string", "minLength": 10, "maxLength": 10}},
            "required": [], "additionalProperties": False},
        "capability": "accounting:read", "scope": "resource",
        "resource_type": "financial-ledger", "risk": "low", "effect": "read",
        "confirmation_required": False,
    },
    {
        "id": "billing.summary",
        "service": "accounting-manager.platform-billing", "operation": "read",
        "name": {"pt": "Resumo de faturação", "en": "Billing summary"},
        "description": {"pt": "Resume faturação operacional da conta ativa.",
                        "en": "Summarizes operational billing for the active account."},
        "result": {"pt": "Totais de faturação, pagamentos e pendentes.",
                   "en": "Billing, payment and outstanding totals."},
        "version": "1.0.0",
        "parameters": {"type": "object", "properties": {
            "period": {"type": "string", "enum": ["month_to_date", "year_to_date"],
                       "minLength": 1, "maxLength": 16}},
            "required": ["period"], "additionalProperties": False},
        "capability": "accounting:read", "scope": "resource",
        "resource_type": "financial-ledger", "risk": "low", "effect": "read",
        "confirmation_required": False,
    },
    {
        "id": "receivables.create",
        "service": "accounting-manager.platform-billing", "operation": "create",
        "name": {"pt": "Criar cobrança", "en": "Create receivable"},
        "description": {"pt": "Regista uma cobrança no livro da conta selecionada.",
                        "en": "Records a receivable in the selected account ledger."},
        "result": {"pt": "Identificador da cobrança registada.", "en": "Identifier of the recorded receivable."},
        "version": "1.0.0",
        "parameters": {"type": "object", "properties": {
            "customer_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "amount_minor": {"type": "integer", "minimum": 1, "maximum": 1000000000000},
            "currency": {"type": "string", "enum": ["EUR", "USD", "GBP"], "minLength": 3, "maxLength": 3},
            "due_date": {"type": "string", "minLength": 10, "maxLength": 10},
            "description": {"type": "string", "minLength": 1, "maxLength": 240}},
            "required": ["customer_id", "amount_minor", "currency", "due_date", "description"],
            "additionalProperties": False},
        "capability": "accounting:manage", "scope": "resource",
        "resource_type": "financial-ledger", "risk": "high", "effect": "write",
        "confirmation_required": True,
    },
    {
        "id": "receivables.reverse",
        "service": "accounting-manager.platform-billing", "operation": "update",
        "name": {"pt": "Corrigir cobrança", "en": "Reverse receivable"},
        "description": {"pt": "Cria um movimento compensatório para uma cobrança.",
                        "en": "Creates a compensating entry for a receivable."},
        "result": {"pt": "Identificador do movimento compensatório.", "en": "Identifier of the compensating entry."},
        "version": "1.0.0",
        "parameters": {"type": "object", "properties": {
            "entry_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "effective_date": {"type": "string", "minLength": 10, "maxLength": 10}},
            "required": ["entry_id", "effective_date"], "additionalProperties": False},
        "capability": "accounting:manage", "scope": "resource",
        "resource_type": "financial-ledger", "risk": "critical", "effect": "write",
        "confirmation_required": True,
    },
    {
        "id": "payments.record",
        "service": "accounting-manager.platform-billing", "operation": "write",
        "name": {"pt": "Registar pagamento", "en": "Record payment"},
        "description": {"pt": "Regista e aloca um pagamento a uma cobrança pendente.",
                        "en": "Records and allocates a payment to an open receivable."},
        "result": {"pt": "Identificador do pagamento e alocação.", "en": "Payment and allocation identifier."},
        "version": "1.0.0",
        "parameters": {"type": "object", "properties": {
            "invoice_entry_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "amount_minor": {"type": "integer", "minimum": 1, "maximum": 1000000000000},
            "effective_date": {"type": "string", "minLength": 10, "maxLength": 10}},
            "required": ["invoice_entry_id", "amount_minor", "effective_date"],
            "additionalProperties": False},
        "capability": "accounting:payments_manage", "scope": "resource",
        "resource_type": "financial-ledger", "risk": "critical", "effect": "write",
        "confirmation_required": True,
    },
    {
        "id": "payments.confirm_report",
        "service": "accounting-manager.platform-billing", "operation": "admin",
        "name": {"pt": "Confirmar pagamento reportado", "en": "Confirm reported payment"},
        "description": {"pt": "Confirma um pagamento reportado pelo cliente.",
                        "en": "Confirms a payment reported by the customer."},
        "result": {"pt": "Identificador do movimento de pagamento.", "en": "Payment entry identifier."},
        "version": "1.0.0",
        "parameters": {"type": "object", "properties": {
            "report_id": {"type": "string", "minLength": 1, "maxLength": 128}},
            "required": ["report_id"], "additionalProperties": False},
        "capability": "accounting:payments_manage", "scope": "resource",
        "resource_type": "financial-ledger", "risk": "critical", "effect": "write",
        "confirmation_required": True,
    },
    {
        "id": "payments.reject_report",
        "service": "accounting-manager.platform-billing", "operation": "admin",
        "name": {"pt": "Rejeitar pagamento reportado", "en": "Reject reported payment"},
        "description": {"pt": "Rejeita um pagamento reportado pelo cliente.",
                        "en": "Rejects a payment reported by the customer."},
        "result": {"pt": "Confirmação da rejeição.", "en": "Rejection confirmation."},
        "version": "1.0.0",
        "parameters": {"type": "object", "properties": {
            "report_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "reason": {"type": "string", "minLength": 0, "maxLength": 240}},
            "required": ["report_id", "reason"], "additionalProperties": False},
        "capability": "accounting:payments_manage", "scope": "resource",
        "resource_type": "financial-ledger", "risk": "high", "effect": "write",
        "confirmation_required": True,
    },
)


class AccountingManagerPlugin:
    def __init__(self):
        self._context = None
        self._database = None

    def register(self, context):
        self._context = context
        blueprint = Blueprint("accounting_manager", __name__,
                              template_folder="templates", static_folder="static",
                              static_url_path="/accounting/assets")
        @blueprint.errorhandler(HTTPException)
        def accounting_http_error(error):
            status = error.code if isinstance(error.code, int) else 500
            return render_template("accounting_manager/error.html",
                status=status, language=self._locale()), status
        blueprint.add_url_rule("/accounting", "overview", self.overview, methods=["GET"])
        blueprint.add_url_rule("/accounting/<section>", "section", self.section, methods=["GET"])
        blueprint.add_url_rule("/accounting/provision", "provision_setup", self.provision_setup, methods=["GET"])
        blueprint.add_url_rule("/accounting/provision", "provision_ledger", self.provision_ledger, methods=["POST"])
        blueprint.add_url_rule("/accounting/initialize", "initialize_storage", self.initialize_storage, methods=["POST"])
        blueprint.add_url_rule("/accounting/entries", "create_entry", self.create_entry, methods=["POST"])
        blueprint.add_url_rule("/accounting/parties", "create_party", self.create_party, methods=["POST"])
        blueprint.add_url_rule("/accounting/categories", "create_category", self.create_category, methods=["POST"])
        blueprint.add_url_rule("/accounting/categories/<category_id>", "update_category", self.update_category, methods=["POST"])
        blueprint.add_url_rule("/accounting/settings", "update_settings", self.update_settings, methods=["POST"])
        blueprint.add_url_rule("/accounting/payments", "record_payment", self.record_payment, methods=["POST"])
        blueprint.add_url_rule("/accounting/payment-reports", "report_payment", self.report_payment, methods=["POST"])
        blueprint.add_url_rule("/accounting/payment-reports/<report_id>/confirm", "confirm_payment_report", self.confirm_payment_report, methods=["POST"])
        blueprint.add_url_rule("/accounting/payment-reports/<report_id>/reject", "reject_payment_report", self.reject_payment_report, methods=["POST"])
        blueprint.add_url_rule("/accounting/reverse/<entry_id>", "reverse_entry", self.reverse_entry, methods=["POST"])
        blueprint.add_url_rule("/accounting/recurring", "generate_recurring", self.generate_recurring, methods=["POST"])
        blueprint.add_url_rule("/accounting/reminders", "save_reminder_policy", self.save_reminder_policy, methods=["POST"])
        blueprint.add_url_rule("/accounting/reminders/defaults", "seed_reminder_policies", self.seed_reminder_policies, methods=["POST"])
        blueprint.add_url_rule("/accounting/reminders/<policy_id>/delete", "delete_reminder_policy", self.delete_reminder_policy, methods=["POST"])
        blueprint.add_url_rule("/accounting/notices/<entry_id>", "save_notice_draft", self.save_notice_draft, methods=["POST"])
        blueprint.add_url_rule("/accounting/export.csv", "export_csv", self.export_csv, methods=["GET"])
        context.add_blueprint(blueprint, url_prefix="/dashboard", policies={
            "static": "accounting:read",
            "overview": "accounting:read", "section": "accounting:read",
            "provision_setup": {"GET": "accounting:manage"},
            "provision_ledger": {"POST": "accounting:manage"},
            "initialize_storage": {"POST": "accounting:manage"},
            "create_entry": {"POST": "accounting:manage"},
            "create_party": {"POST": "accounting:manage"},
            "create_category": {"POST": "accounting:manage"},
            "update_category": {"POST": "accounting:manage"},
            "update_settings": {"POST": "accounting:manage"},
            "record_payment": {"POST": "accounting:payments_manage"},
            "report_payment": {"POST": "accounting:payment_report"},
            "confirm_payment_report": {"POST": "accounting:payments_manage"},
            "reject_payment_report": {"POST": "accounting:payments_manage"},
            "reverse_entry": {"POST": "accounting:manage"},
            "generate_recurring": {"POST": "accounting:manage"},
            "save_reminder_policy": {"POST": "accounting:manage"},
            "seed_reminder_policies": {"POST": "accounting:manage"},
            "delete_reminder_policy": {"POST": "accounting:manage"},
            "save_notice_draft": {"POST": "accounting:payments_manage"},
            "export_csv": "accounting:reports_read",
        })
        context.add_menu_item({"key": "accounting-manager.home",
            "label": {"pt": "Financeiro", "en": "Accounting"},
            "endpoint": "accounting_manager.overview", "permission": "accounting:read"})
        for action in _ASSISTANT_ACTIONS:
            context.register_assistant_action(action["id"], self._assistant_action_handler(action["id"]))
        context.register_periodic_task("deliver-domain-events", self.flush_domain_events)
        _register_notice_delivery_guards(context, self._notification_delivery_guard)

    def _assistant_action_handler(self, action_id):
        handlers = {
            "receivables.list": self._assistant_list_receivables,
            "receivables.aging": self._assistant_receivables_aging,
            "billing.summary": self._assistant_billing_summary,
            "receivables.create": self._assistant_create_receivable,
            "receivables.reverse": self._assistant_reverse_receivable,
            "payments.record": self._assistant_record_payment,
            "payments.confirm_report": self._assistant_confirm_payment_report,
            "payments.reject_report": self._assistant_reject_payment_report,
        }
        return handlers[action_id]

    def assistant_action_availability(self, action, client):
        identity = self._context.services.identity.current_identity()
        if action.effect == "write" and (identity is None or identity.role != "superadmin"):
            return False
        return True

    @staticmethod
    def _assistant_require_current(action_context):
        require_current = getattr(action_context, "require_current", None)
        if not callable(require_current):
            raise PermissionError("live assistant action context required")
        if require_current() is False:
            raise PermissionError("assistant action authorization is no longer live")

    def _assistant_domain_call(self, access, method, *args, **kwargs):
        """Revalidate the ephemeral Core lease immediately before domain access."""
        self._assistant_require_current(access["assistant_action_context"])
        return method(*args, **kwargs)

    def _assistant_resolve_scope(self, principal, resource_id, permission="accounting:read",
                                 expected_action_id=None, assistant_action_context=None):
        """Bind handler work to the explicit, Core-minted call-scoped capability."""
        if self._database is None:
            raise PermissionError("accounting service unavailable")
        action_context = assistant_action_context
        self._assistant_require_current(action_context)
        expected_version = next((item["version"] for item in _ASSISTANT_ACTIONS
            if item["id"] == expected_action_id), None)
        if (not isinstance(expected_action_id, str) or not expected_action_id
                or action_context.plugin_id != "accounting-manager"
                or action_context.action_id != "accounting-manager." + expected_action_id
                or action_context.action_version != expected_version):
            raise PermissionError("live assistant action context required")
        if (action_context.service_key != "accounting-manager.platform-billing"
                or action_context.capability != permission
                or action_context.client is None):
            raise PermissionError("live assistant action context required")
        # Core v1 deliberately exposes the actor through the broker's principal,
        # while the ephemeral context carries only the selected account and
        # action binding. Do not expect identity or service_id on that context.
        identity = getattr(principal, "identity", None)
        client = action_context.client
        if (identity is None or identity.authenticated is not True
                or not isinstance(getattr(client, "owner_account_id", None), str)
                or not isinstance(getattr(client, "access_account_id", None), str)):
            raise PermissionError("action principal does not match Core context")
        if (identity.role not in {"client", "superadmin"}
                or client.owner_account_id != client.access_account_id
                or (identity.role == "client" and
                    (client.delegated is not False
                     or identity.account_id != client.access_account_id))):
            raise PermissionError("active account context required")
        scope = FinancialScope(client.access_account_id, LedgerScope.PLATFORM_CUSTOMER)
        service_key = "accounting-manager.platform-billing"
        entitlements = self._context.services.plugin_ports.get("core.service_entitlements")
        if (action_context.service_key != service_key
                or action_context.resource_type != "financial-ledger"
                or action_context.resource_id != resource_id):
            raise PermissionError("billing service unavailable")
        try:
            self._assistant_require_current(action_context)
            resources = self._context.services.resources
            service_id = resources.resolve_service_id(
                service_key, permission=permission, context=client)
            self._assistant_require_current(action_context)
            registered_resource = resources.get(
                resource_id, permission=permission, context=client)
            self._assistant_require_current(action_context)
            limits = entitlements.limits_for_service(service_key,
                permission=permission, context=client)
        except Exception as exc:
            raise PermissionError("billing service unavailable") from exc
        if (not isinstance(service_id, str) or not service_id
                or registered_resource is None
                or getattr(registered_resource, "account_id", None)
                    != client.access_account_id
                or getattr(registered_resource, "provider_id", None)
                    != "accounting-manager"
                or getattr(registered_resource, "service_id", None) != service_id
                or getattr(registered_resource, "type", None) != "financial-ledger"
                or getattr(registered_resource, "status", None) != "active"
                or getattr(registered_resource, "metadata", {}).get("ledger_scope")
                    != "platform_customer"
                or not isinstance(limits, Mapping)):
            raise PermissionError("billing service unavailable")
        # Core resolves and authorizes the Registry resource for the selected
        # account and permission. The call-scoped capability rechecks the
        # action/reference binding before each subsequent domain operation.
        expected_id = resource_id
        if not isinstance(expected_id, str) or not expected_id.startswith("res_"):
            raise PermissionError("billing ledger does not match the active account")
        binding = self._assistant_domain_call(access={
            "assistant_action_context": action_context},
            method=self._database.store.ledger_binding, scope=scope)
        if (not binding or binding.get("state") != "active"
                or binding.get("resource_id") != expected_id
                or binding.get("service_key") != service_key
                or binding.get("service_id") != service_id):
            raise PermissionError("billing ledger binding is inactive")
        if identity.role == "client" and permission != "accounting:read":
            raise PermissionError("customer cannot modify platform billing records")
        return {"scope": scope, "client": client, "service_id": service_id,
                "service_key": service_key, "resource_id": expected_id,
                "permission": permission,
                "assistant_action_context": action_context,
                "actor_ref": self._actor_ref(identity), "identity": identity}

    def _assistant_finish_authorization(self, access):
        """Require the Core action/service/resource binding to remain live."""
        self._assistant_require_current(access["assistant_action_context"])

    def _assistant_finish_write(self, access):
        self._assistant_finish_authorization(access)

    def _assistant_finish_read(self, access):
        self._assistant_finish_authorization(access)

    def _assistant_list_receivables(self, *, parameters, principal, resource_id,
                                    assistant_action_context=None, **_kwargs):
        access = self._assistant_resolve_scope(principal, resource_id,
            expected_action_id="receivables.list",
            assistant_action_context=assistant_action_context)
        scope = access["scope"]
        today = date.today()
        parties = {row["party_id"]: row["name"] for row in
                   self._assistant_domain_call(access, self._database.list_parties,
                       scope, kind="customer")}
        rows = []
        for item in self._assistant_domain_call(access, self._database.outstanding,
                scope, as_of=today):
            due = date.fromisoformat(item["due_date"])
            days = (due - today).days
            status = "overdue" if days < 0 else ("due_soon" if days <= 10 else "open")
            requested = parameters["status"]
            if requested not in {"all", status}:
                continue
            rows.append({"entry_id": item["entry_id"],
                "customer": parties.get(item.get("party_id")),
                "due_date": due.isoformat(), "days_until_due": days,
                "currency": item["currency"], "amount_minor": item["amount_minor"],
                "outstanding_minor": item["outstanding_minor"], "status": status})
            if len(rows) >= parameters["limit"]:
                break
        self._assistant_finish_read(access)
        return {"as_of": today.isoformat(), "items": rows}

    def _assistant_receivables_aging(self, *, parameters, principal, resource_id,
                                     assistant_action_context=None, **_kwargs):
        from collections import defaultdict
        access = self._assistant_resolve_scope(principal, resource_id,
            expected_action_id="receivables.aging",
            assistant_action_context=assistant_action_context)
        scope = access["scope"]
        as_of = date.fromisoformat(parameters["as_of"]) if parameters.get("as_of") else date.today()
        buckets = defaultdict(lambda: {"current_minor": 0, "days_1_30_minor": 0,
            "days_31_60_minor": 0, "days_61_90_minor": 0, "over_90_minor": 0})
        for item in self._assistant_domain_call(access, self._database.outstanding,
                scope, as_of=as_of):
            days = (as_of - date.fromisoformat(item["due_date"])).days
            key = ("current_minor" if days <= 0 else "days_1_30_minor" if days <= 30
                   else "days_31_60_minor" if days <= 60 else
                   "days_61_90_minor" if days <= 90 else "over_90_minor")
            buckets[item["currency"]][key] += item["outstanding_minor"]
        self._assistant_finish_read(access)
        return {"as_of": as_of.isoformat(), "by_currency": dict(buckets)}

    def _assistant_billing_summary(self, *, parameters, principal, resource_id,
                                   assistant_action_context=None, **_kwargs):
        from calendar import monthrange
        access = self._assistant_resolve_scope(principal, resource_id,
            expected_action_id="billing.summary",
            assistant_action_context=assistant_action_context)
        scope = access["scope"]
        today = date.today()
        if parameters["period"] == "month_to_date":
            start = date(today.year, today.month, 1)
        else:
            start = date(today.year, 1, 1)
        result = self._assistant_domain_call(access,
            ManagementReports(self._database).customer_billing_projection,
            scope, start=start, end=today, as_of=today)
        # Return only aggregate billing figures; never internal cost or margin data.
        self._assistant_finish_read(access)
        return {"period_start": start.isoformat(), "period_end": today.isoformat(),
            "by_currency": result["by_currency"],
            "receivable_count": len(result["invoices"]),
            "outstanding_count": len(result["outstanding"]),
            "due_soon_count": len(result["due_soon"]),
            "operational_only": True}

    def _assistant_create_receivable(self, *, parameters, principal, resource_id,
                                     idempotency_key, assistant_action_context=None, **_kwargs):
        access = self._assistant_resolve_scope(principal, resource_id, "accounting:manage",
            expected_action_id="receivables.create",
            assistant_action_context=assistant_action_context)
        scope = access["scope"]
        party = next((row for row in self._assistant_domain_call(access,
                      self._database.list_parties, scope, kind="customer")
                      if row["party_id"] == parameters["customer_id"]), None)
        if party is None:
            raise ValueError("customer is unavailable in this ledger")
        due = date.fromisoformat(parameters["due_date"])
        self._assistant_finish_write(access)
        entry_id = self._assistant_domain_call(access, self._database.post_entry,
            scope, kind="revenue",
            amount=Money(parameters["amount_minor"], parameters["currency"]),
            effective_date=date.today(), due_date=due, description=parameters["description"],
            party_id=party["party_id"], actor_ref=access["actor_ref"],
            idempotency_key=idempotency_key, event_service_id=access["service_id"])
        self._record_assistant_audit(access, "assistant.receivable.created")
        return {"entry_id": entry_id}

    def _assistant_reverse_receivable(self, *, parameters, principal, resource_id,
                                      idempotency_key, assistant_action_context=None, **_kwargs):
        access = self._assistant_resolve_scope(principal, resource_id, "accounting:manage",
            expected_action_id="receivables.reverse",
            assistant_action_context=assistant_action_context)
        scope = access["scope"]
        entry = next((row for row in self._assistant_domain_call(access,
                      self._database.list_entries, scope)
                      if row["entry_id"] == parameters["entry_id"]
                      and row["kind"] == "revenue"), None)
        if entry is None:
            raise ValueError("receivable is unavailable in this ledger")
        self._assistant_finish_write(access)
        reversal = self._assistant_domain_call(access, self._database.reverse_entry,
            scope, entry["entry_id"],
            actor_ref=access["actor_ref"], idempotency_key=idempotency_key,
            effective_date=date.fromisoformat(parameters["effective_date"]))
        self._record_assistant_audit(access, "assistant.receivable.reversed")
        return {"compensating_entry_id": reversal}

    def _assistant_record_payment(self, *, parameters, principal, resource_id,
                                  idempotency_key, assistant_action_context=None, **_kwargs):
        access = self._assistant_resolve_scope(principal, resource_id, "accounting:payments_manage",
            expected_action_id="payments.record",
            assistant_action_context=assistant_action_context)
        scope = access["scope"]
        invoice = next((row for row in self._assistant_domain_call(access,
                        self._database.list_entries, scope, kind="revenue")
                        if row["entry_id"] == parameters["invoice_entry_id"]), None)
        outstanding = next((row for row in self._assistant_domain_call(access,
                            self._database.outstanding, scope, as_of=date.today())
                            if row["entry_id"] == parameters["invoice_entry_id"]), None)
        amount = parameters["amount_minor"]
        if (invoice is None or outstanding is None or amount > outstanding["outstanding_minor"]
                or not invoice.get("party_id")):
            raise ValueError("payment does not match an open receivable")
        self._assistant_finish_write(access)
        payment = self._assistant_domain_call(access, self._database.record_payment,
            scope, party_id=invoice["party_id"],
            amount=Money(amount, invoice["currency"]),
            effective_date=date.fromisoformat(parameters["effective_date"]),
            actor_ref=access["actor_ref"], idempotency_key=idempotency_key,
            allocations={invoice["entry_id"]: amount}, event_service_id=access["service_id"])
        self._record_assistant_audit(access, "assistant.payment.recorded")
        return {"payment_entry_id": payment}

    def _assistant_confirm_payment_report(self, *, parameters, principal, resource_id,
                                          idempotency_key, assistant_action_context=None, **_kwargs):
        access = self._assistant_resolve_scope(principal, resource_id,
            "accounting:payments_manage", expected_action_id="payments.confirm_report",
            assistant_action_context=assistant_action_context)
        self._assistant_finish_write(access)
        payment = self._assistant_domain_call(access,
            self._database.confirm_payment_report, access["scope"], parameters["report_id"],
            actor_ref=access["actor_ref"], event_service_id=access["service_id"],
            idempotency_key=idempotency_key)
        self._record_assistant_audit(access, "assistant.payment_report.confirmed")
        return {"payment_entry_id": payment}

    def _assistant_reject_payment_report(self, *, parameters, principal, resource_id,
                                         idempotency_key, assistant_action_context=None, **_kwargs):
        access = self._assistant_resolve_scope(principal, resource_id,
            "accounting:payments_manage", expected_action_id="payments.reject_report",
            assistant_action_context=assistant_action_context)
        self._assistant_finish_write(access)
        self._assistant_domain_call(access,
            self._database.reject_payment_report, access["scope"], parameters["report_id"],
            actor_ref=access["actor_ref"], reason=parameters["reason"],
            idempotency_key=idempotency_key)
        self._record_assistant_audit(access, "assistant.payment_report.rejected")
        return {"rejected": True}

    def _record_assistant_audit(self, access, operation):
        self._assistant_require_current(access["assistant_action_context"])
        self._context.services.audit.emit("financial_operation", {
            "category": "operations", "result": "success", "severity": "info",
            "metadata": {"operation": operation,
                         "service": access["service_key"]}}, context=access["client"])

    def _notification_delivery_guard(self, eligibility):
        from core.contracts import NotificationEligibilityDecision

        if self._database is None:
            return NotificationEligibilityDecision(False, "resource_unavailable")
        try:
            code = self._database.check_notice_eligibility(
                plugin_id=eligibility.plugin_id,
                account_id=eligibility.account_id,
                event_type=eligibility.event_type,
                service_key=eligibility.service_key,
                service_id=eligibility.service_id,
                permission=eligibility.permission,
                resource_id=eligibility.resource_id,
                notification_ref=eligibility.notification_ref,
                channel=eligibility.channel,
                event_specs=_NOTICE_EVENT_SPECS,
                as_of=date.today())
        except Exception:
            # Guard contract is fail-closed and exposes no accounting details.
            code = "resource_unavailable"
        return NotificationEligibilityDecision(code == "eligible", code)

    def initialize(self, context):
        ports = getattr(context.services, "plugin_ports", {})
        storage = ports.get("core.plugin_storage") if isinstance(ports, Mapping) else None
        entitlements = ports.get("core.service_entitlements") if isinstance(ports, Mapping) else None
        accounts = ports.get("core.account_context") if isinstance(ports, Mapping) else None
        platform_context = ports.get("core.platform_context") if isinstance(ports, Mapping) else None
        resources = getattr(context, "resources", None)
        resource_auth = ports.get("core.resource_authorization") if isinstance(ports, Mapping) else None
        events = getattr(context, "events", None)
        if (storage is None or entitlements is None or not callable(accounts)
                or not callable(getattr(platform_context, "resolve", None))
                or resources is None or resource_auth is None or events is None):
            raise RuntimeError("Accounting Manager host ports are incomplete")
        self._database = AccountingService(AccountingStore(storage))
        self._database.store.migrate()

    def shutdown(self, _context):
        self._database = None
        self._context = None

    @staticmethod
    def _permission_for_request():
        endpoint = (request.endpoint or "").rsplit(".", 1)[-1]
        return {
            "static": "accounting:read", "overview": "accounting:read",
            "section": "accounting:read", "provision_setup": "accounting:manage",
            "provision_ledger": "accounting:manage", "initialize_storage": "accounting:manage",
            "create_entry": "accounting:manage", "create_party": "accounting:manage",
            "create_category": "accounting:manage", "update_category": "accounting:manage",
            "update_settings": "accounting:manage", "record_payment": "accounting:payments_manage",
            "report_payment": "accounting:payment_report",
            "confirm_payment_report": "accounting:payments_manage",
            "reject_payment_report": "accounting:payments_manage",
            "reverse_entry": "accounting:manage", "generate_recurring": "accounting:manage",
            "save_reminder_policy": "accounting:manage",
            "delete_reminder_policy": "accounting:manage",
            "save_notice_draft": "accounting:payments_manage",
            "export_csv": "accounting:reports_read",
        }.get(endpoint, "accounting:read")

    @staticmethod
    def _service_key(ledger):
        if ledger == LedgerScope.TENANT_BOOKS:
            return "accounting-manager.tenant-books"
        if ledger == LedgerScope.PLATFORM_CUSTOMER:
            return "accounting-manager.platform-billing"
        if ledger == LedgerScope.PLATFORM_INTERNAL:
            return "accounting-manager.tenant-books"
        abort(403)

    @staticmethod
    def _resolve_financial_ledger_resource(resources, account_id, service_id,
                                           ledger, permission, client):
        """Resolve exactly one already-provisioned, active host Registry row."""
        ledger_scope = ledger.value
        try:
            resources_found = resources.discover("financial-ledger",
                permission=permission, context=client)
        except Exception:
            abort(503)
        matching = [resource for resource in resources_found
            if getattr(resource, "provider_id", None) == "accounting-manager"
            and getattr(resource, "service_id", None) == service_id
            and isinstance(getattr(resource, "metadata", None), Mapping)
            and resource.metadata.get("ledger_scope") == ledger_scope]
        if len(matching) != 1:
            abort(403)
        resource = matching[0]
        resource_id = getattr(resource, "id", None)
        if (not isinstance(resource_id, str) or not resource_id.startswith("res_")
                or getattr(resource, "type", None) != "financial-ledger"
                or getattr(resource, "account_id", None) != account_id
                or getattr(resource, "status", None) != "active"):
            abort(403)
        return resource_id

    @staticmethod
    def _actor_ref(identity):
        digest = hashlib.sha256(identity.subject_id.encode("utf-8", "replace")).hexdigest()
        return "principal:" + digest

    @staticmethod
    def _superadmin_context(account_id, ledger, ports):
        """Resolve a tenant account or the private host-bound platform account."""
        if ledger == LedgerScope.PLATFORM_INTERNAL:
            if isinstance(account_id, str) and account_id.strip():
                abort(403)
            provider = ports.get("core.platform_context")
            resolve = getattr(provider, "resolve", None)
            if not callable(resolve):
                abort(503)
            client = resolve("accounting-manager.tenant-books")
            access_id = getattr(client, "access_account_id", None)
            if (client is None or not isinstance(access_id, str) or not access_id
                    or getattr(client, "owner_account_id", None) != access_id
                    or getattr(client, "delegated", False) is not True):
                abort(403)
            return client
        resolver = ports.get("core.account_context")
        if not callable(resolver) or not isinstance(account_id, str) or not account_id.strip():
            abort(403)
        client = resolver(account_id.strip())
        if (client is None or getattr(client, "access_account_id", None) != account_id.strip()
                or getattr(client, "owner_account_id", None) != account_id.strip()):
            abort(403)
        return client

    def _provision_access(self, account_id, ledger):
        """Authorize explicit Superadmin provisioning before any local/Core write."""
        services = self._context.services
        identity = services.identity.current_identity()
        if identity is None or identity.authenticated is not True or identity.role != "superadmin":
            abort(403)
        ports = getattr(services, "plugin_ports", {})
        if not isinstance(ports, Mapping):
            abort(503)
        client = self._superadmin_context(account_id, ledger, ports)
        account_id = getattr(client, "access_account_id", None)
        permission = "accounting:manage"
        service_key = self._service_key(ledger)
        resources = getattr(self._context, "resources", None)
        entitlements = ports.get("core.service_entitlements")
        if resources is None or entitlements is None:
            abort(503)
        try:
            service_id = resources.resolve_service_id(
                service_key, permission=permission, context=client)
            if not service_id:
                abort(403)
            limits = entitlements.limits_for_service(
                service_key, permission=permission, context=client)
            if not isinstance(limits, Mapping):
                abort(503)
            from core.contracts import AuthorizationRequest
            decision = services.authorization.authorize(AuthorizationRequest(
                identity=identity, permission=permission, client=client,
                resource_id=service_id, resource_type="service"))
            if getattr(decision, "allowed", False) is not True:
                abort(403)
        except Exception as exc:
            if getattr(exc, "code", None) in (403, 503):
                raise
            abort(403)
        return {"identity": identity, "client": client,
                "scope": FinancialScope(account_id, ledger),
                "service_key": service_key, "service_id": service_id,
                "permission": permission, "limits": limits,
                "actor_ref": self._actor_ref(identity),
                "is_platform_internal": ledger == LedgerScope.PLATFORM_INTERNAL}

    def _emit_provision_audit(self, access, operation, result):
        fields = {"category": "operations", "result": result, "severity": "info",
                  "metadata": {"operation": operation,
                               "service": access["service_key"],
                               "state": access["scope"].ledger_scope.value}}
        try:
            self._context.services.audit.emit(
                "financial_operation", fields, context=access["client"])
        except Exception:
            abort(503)

    def _provision_registry_resources(self, access):
        try:
            rows = self._context.resources.discover("financial-ledger",
                permission=access["permission"], context=access["client"])
        except Exception:
            abort(503)
        return [row for row in rows
            if getattr(row, "provider_id", None) == "accounting-manager"
            and getattr(row, "account_id", None) == access["scope"].tenant_account_id
            and isinstance(getattr(row, "metadata", None), Mapping)]

    def provision_setup(self):
        if self._database is None:
            abort(503)
        raw_scope = request.args.get("ledger_scope", LedgerScope.TENANT_BOOKS.value)
        try:
            ledger = LedgerScope(raw_scope)
        except ValueError:
            abort(400)
        access = self._provision_access(request.args.get("account_id"), ledger)
        binding = self._database.store.ledger_binding(access["scope"])
        matches = [row for row in self._provision_registry_resources(access)
                   if row.metadata.get("ledger_scope") == ledger.value]
        state = "unprovisioned"
        if len(matches) > 1:
            state = "ambiguous"
        elif matches and matches[0].service_id != access["service_id"]:
            state = "service_mismatch"
        elif binding and binding.get("resource_id"):
            if (not matches or matches[0].id != binding["resource_id"]
                    or binding["state"] != "active"):
                state = "unavailable"
        elif binding and binding.get("state") == "pending":
            state = "ready_to_bind" if matches else "pending"
        elif matches:
            state = "ready_to_bind"
        status = request.args.get("status", "")
        allowed_status = {"provisioned", "already_active", "pending", "needs_confirmation",
                          "blocked", "failed"}
        if status not in allowed_status:
            status = ""
        pending = self._database.store.pending_ledger_provision(access["scope"])
        retry_key = pending.get("idempotency_key") if pending else None
        return render_template("accounting_manager/provision.html",
            access=access, binding=binding, state=state, status=status,
            language=self._locale(), idempotency_key=retry_key or
                "ledger-" + secrets.token_urlsafe(24))

    def provision_ledger(self):
        if self._database is None:
            abort(503)
        try:
            ledger = LedgerScope(request.form.get("ledger_scope", ""))
        except ValueError:
            abort(400)
        access = self._provision_access(request.form.get("account_id"), ledger)
        if request.form.get("confirm_provision") != "yes":
            abort(400)
        idempotency_key = request.form.get("idempotency_key", "")
        if not re.fullmatch(r"ledger-[A-Za-z0-9._:-]{12,100}", idempotency_key):
            abort(400)
        new_incarnation = request.form.get("confirm_new_incarnation") == "yes"
        self._emit_provision_audit(access,
            "ledger.registry.new_incarnation_requested" if new_incarnation
            else "ledger.registry.provision_requested", "recorded")
        scope = access["scope"]
        store = self._database.store
        binding = store.ledger_binding(scope)
        try:
            store.validate_ledger_provision_idempotency(scope,
                service_key=access["service_key"], service_id=access["service_id"],
                actor_ref=access["actor_ref"], idempotency_key=idempotency_key,
                action="new_incarnation" if new_incarnation else "provision")
            discovered = [row for row in self._provision_registry_resources(access)
                          if row.metadata.get("ledger_scope") == ledger.value]
            if len(discovered) > 1:
                raise ValueError("registry_resource_ambiguous")
            if discovered and discovered[0].service_id != access["service_id"]:
                raise ValueError("registry_service_mismatch")
            if discovered:
                resource = discovered[0]
                if binding and binding.get("resource_id") and binding["resource_id"] != resource.id:
                    raise ValueError("registry_incarnation_mismatch")
                # Check the durable idempotency tuple even when the binding is
                # already active, so reusing a key with a different actor/action/
                # account/scope/service cannot be treated as a harmless replay.
                prepared = store.begin_ledger_provision(scope,
                    service_key=access["service_key"], service_id=access["service_id"],
                    actor_ref=access["actor_ref"], idempotency_key=idempotency_key)
                if prepared.get("needs_explicit_incarnation"):
                    raise ValueError("registry_provision_retry_mismatch")
                if (binding and binding.get("state") == "active"
                        and binding.get("resource_id") == resource.id):
                    result = "already_active"
                else:
                    operation = prepared["operation_id"]
                    store.complete_ledger_provision(scope, operation_id=operation,
                        resource_id=resource.id, actor_ref=access["actor_ref"])
                    result = "provisioned"
            else:
                # ResourceRegistry.discover returns active resources only. A missing
                # result cannot distinguish revoked from unavailable/stale, so never
                # create a new incarnation for a previously bound/attempted ledger.
                if binding and (binding.get("resource_id") or binding.get("registry_attempted")):
                    raise ValueError("registry_revocation_status_unavailable")
                if new_incarnation:
                    raise ValueError("registry_revocation_status_unavailable")
                prepared = store.begin_ledger_provision(scope,
                    service_key=access["service_key"], service_id=access["service_id"],
                    actor_ref=access["actor_ref"], idempotency_key=idempotency_key)
                if prepared.get("already_active"):
                    raise ValueError("registry_resource_unavailable")
                if prepared.get("needs_explicit_incarnation"):
                    raise ValueError("registry_reprovision_confirmation_required")
                operation = prepared["operation_id"]
                if not store.mark_registry_provision_attempt(scope, operation):
                    raise ValueError("registry_provision_operation_changed")
                external_ref = f"accounting-manager/financial-ledger/{ledger.value}"
                resource = self._context.resources.register(
                    scope.tenant_account_id, access["service_id"], "financial-ledger",
                    external_ref, {"ledger_scope": ledger.value})
                if (getattr(resource, "type", None) != "financial-ledger"
                        or getattr(resource, "id", "").startswith("res_") is not True
                        or getattr(resource, "account_id", None) != scope.tenant_account_id
                        or getattr(resource, "provider_id", None) != "accounting-manager"
                        or getattr(resource, "service_id", None) != access["service_id"]
                        or getattr(resource, "status", None) != "active"
                        or getattr(resource, "metadata", {}).get("ledger_scope") != ledger.value):
                    raise ValueError("registry_resource_validation_failed")
                store.complete_ledger_provision(scope, operation_id=operation,
                    resource_id=resource.id, actor_ref=access["actor_ref"])
                result = "provisioned"
        except Exception as exc:
            self._emit_provision_audit(access, "ledger.registry.provision_failed", "denied")
            code = str(exc)
            status = ("pending" if "attempted" in code or "status_unavailable" in code
                      else "needs_confirmation" if "confirmation_required" in code
                      or "unavailable" in code else "blocked")
            return redirect(url_for("accounting_manager.provision_setup",
                account_id=(None if ledger == LedgerScope.PLATFORM_INTERNAL
                            else scope.tenant_account_id), ledger_scope=ledger.value,
                status=status, lang=self._locale()), code=303)
        self._emit_provision_audit(access,
            "ledger.registry.provisioned" if result == "provisioned"
            else "ledger.registry.provision_idempotent", "recorded")
        return redirect(url_for("accounting_manager.provision_setup",
            account_id=(None if ledger == LedgerScope.PLATFORM_INTERNAL
                        else scope.tenant_account_id), ledger_scope=ledger.value,
            status=result, lang=self._locale()), code=303)

    def _request_access(self):
        cached = getattr(g, "accounting_access", None)
        if cached is not None:
            return cached
        services = self._context.services
        identity = services.identity.current_identity()
        if identity is None or identity.authenticated is not True:
            abort(403)
        ports = getattr(services, "plugin_ports", {})
        if not isinstance(ports, Mapping):
            abort(503)
        permission = self._permission_for_request()
        raw_scope = request.values.get("ledger_scope", "")
        if not raw_scope:
            raw_scope = ("platform_internal" if identity.role == "superadmin"
                         else "tenant_books")
        try:
            ledger = LedgerScope(raw_scope)
        except ValueError:
            abort(403)
        if identity.role == "superadmin":
            client = self._superadmin_context(
                request.values.get("account_id"), ledger, ports)
        else:
            if identity.role != "client" or ledger == LedgerScope.PLATFORM_INTERNAL:
                abort(403)
            resolver = getattr(services, "client_context", None)
            client = resolver() if callable(resolver) else None
            if client is None:
                abort(403)
            selected_account = request.values.get("account_id")
            if selected_account and selected_account != getattr(client, "access_account_id", None):
                abort(403)
        account_id = getattr(client, "access_account_id", None)
        owner_id = getattr(client, "owner_account_id", None)
        if (not isinstance(account_id, str) or not account_id
                or not isinstance(owner_id, str) or not owner_id):
            abort(403)
        if identity.role == "client" and identity.account_id != owner_id:
            abort(403)
        scope = FinancialScope(account_id, ledger)
        service_key = self._service_key(ledger)
        resources = getattr(self._context, "resources", None)
        entitlements = ports.get("core.service_entitlements")
        resource_auth = ports.get("core.resource_authorization")
        if resources is None or entitlements is None or resource_auth is None:
            abort(503)
        try:
            service_id = resources.resolve_service_id(service_key, permission=permission, context=client)
            if not service_id:
                abort(403)
            limits = entitlements.limits_for_service(service_key, permission=permission, context=client)
            if not isinstance(limits, Mapping):
                abort(503)
            if identity.role != "superadmin":
                from core.contracts import AuthorizationRequest
                decision = services.authorization.authorize(AuthorizationRequest(
                    identity=identity, permission=permission, client=client,
                    resource_id=service_id, resource_type="service"))
                if getattr(decision, "allowed", False) is not True:
                    abort(403)
            resource_id = self._resolve_financial_ledger_resource(
                resources, account_id, service_id, ledger, permission, client)
            binding = (self._database.store.ledger_binding(scope)
                       if self._database is not None else None)
            if binding and (binding.get("state") != "active"
                            or binding.get("resource_id") != resource_id
                            or binding.get("service_key") != service_key
                            or binding.get("service_id") != service_id):
                abort(403)
            grant = None
            operation = permission.replace(":", ".")
            if identity.role == "superadmin":
                grant = resource_auth.authorize(account_id=account_id,
                    resource_type="financial-ledger",
                    resource_id=resource_id,
                    operation=operation, service_key=service_key, ttl_seconds=60)
                if not getattr(grant, "authorization_ref", None):
                    abort(403)
        except Exception as exc:
            if getattr(exc, "code", None) in (403, 503):
                raise
            abort(403)
        limits_by_key = {key: value for key, value in limits.items()
                         if isinstance(value, Mapping)}
        access = {"identity": identity, "client": client, "scope": scope,
                  "service_key": service_key, "service_id": service_id,
                  "resource_id": resource_id,
                  "permission": permission, "operation": operation,
                  "limits": limits_by_key, "grant": grant,
                  "actor_ref": self._actor_ref(identity),
                  "is_platform_internal": ledger == LedgerScope.PLATFORM_INTERNAL}
        g.accounting_access = access
        if not getattr(g, "accounting_finalizer_registered", False):
            g.accounting_finalizer_registered = True

            @after_this_request
            def finalize(response):
                if grant is not None:
                    try:
                        valid = resource_auth.revalidate(grant.authorization_ref,
                            operation=access["operation"],
                            resource_id=access["resource_id"],
                            service_key=access["service_key"],
                            resource_type="financial-ledger")
                    except Exception:
                        valid = False
                    try:
                        resource_auth.revoke(grant.authorization_ref)
                    except Exception:
                        pass
                    if not valid:
                        response = make_response(render_template(
                            "accounting_manager/error.html", status=403,
                            language=self._locale()), 403)
                elif identity.role == "client" and self._database is not None:
                    self._publish_pending_events(access)
                return response
        return access

    def _identity_scope(self):
        access = self._request_access()
        return access["scope"], access["actor_ref"]

    def _record_host_audit(self, operation):
        access = self._request_access()
        fields = {"category": "operations", "result": "recorded", "severity": "info",
                  "metadata": {"operation": operation, "service": access["service_key"],
                               "state": access["scope"].ledger_scope.value}}
        try:
            self._context.services.audit.emit("financial_operation", fields,
                                               context=access["client"])
        except Exception:
            abort(503)

    def _check_entry_limit(self, scope):
        access = self._request_access()
        limit = access["limits"].get("max_entries")
        if isinstance(limit, Mapping) and limit.get("unit") == "count":
            maximum = limit.get("value")
            if type(maximum) is int and self._database.store.counts(scope)["entries"] >= maximum:
                abort(409)

    def _publish_pending_events(self, access):
        publisher = getattr(self._context, "events", None)
        if publisher is None or not callable(getattr(publisher, "publish", None)):
            return
        scope = access["scope"]
        for event in self._database.pending_events(scope):
            try:
                publisher.publish(event["event_type"],
                    idempotency_key=event["idempotency_key"],
                    permission=("accounting:payments_manage" if "payment." in event["event_type"]
                                else "accounting:manage"),
                    payload=json.loads(event["payload_json"]))
                self._database.mark_event_enqueued(scope, event["event_id"])
            except Exception:
                self._database.mark_event_attempt(scope, event["event_id"])

    def flush_domain_events(self):
        """Materialize local reminder drafts and enqueue domain events from the host worker."""
        publisher = getattr(self._context, "events", None)
        publish = getattr(publisher, "publish_from_worker", None)
        if self._database is None or not callable(publish):
            return 0
        service = self._database
        today = date.today()
        for binding in self._database.store.active_ledger_bindings():
            try:
                ledger = LedgerScope(binding["ledger_scope"])
                scope = FinancialScope(binding["tenant_account_id"], ledger)
                if (binding["service_key"] != self._service_key(ledger)
                        or not binding["service_id"]):
                    continue
                service.queue_due_reminders(scope, service_id=binding["service_id"],
                    as_of=today, language=service.preferences(scope).get("locale", "pt"))
            except Exception:
                # Worker loops are best-effort per bound ledger. No entry or
                # event is synthesized when a binding/policy cannot be checked.
                continue
        enqueued = 0
        for event in self._database.pending_events_all(limit=100):
            scope = FinancialScope(event["tenant_account_id"],
                                   LedgerScope(event["ledger_scope"]))
            if not event["service_id"]:
                self._database.mark_event_attempt(scope, event["event_id"])
                continue
            permission = ("accounting:payments_manage" if "payment." in event["event_type"]
                          else "accounting:manage")
            try:
                publish(event["event_type"],
                    account_id=event["tenant_account_id"],
                    service_id=event["service_id"],
                    idempotency_key=event["idempotency_key"],
                    permission=permission,
                    payload=json.loads(event["payload_json"]))
                if self._database.mark_event_enqueued(scope, event["event_id"]):
                    enqueued += 1
            except Exception:
                self._database.mark_event_attempt(scope, event["event_id"])
        for notice in self._database.pending_notices_all(limit=100):
            spec = _NOTICE_EVENT_SPECS.get(notice["event_type"])
            if spec is None:
                # External parties in autonomous books are not Core identities.
                continue
            scope = FinancialScope(notice["tenant_account_id"],
                                   LedgerScope(notice["ledger_scope"]))
            try:
                binding = self._database.store.ledger_binding(scope)
                if (notice["permission"] != spec["permission"]
                        or not isinstance(notice["registry_resource_id"], str)
                        or not binding or binding.get("state") != "active"
                        or binding.get("service_key") != spec["service_key"]
                        or binding.get("service_id") != notice["service_id"]
                        or binding.get("resource_id") != notice["registry_resource_id"]):
                    self._database.mark_notice_attempt(scope, notice["notice_id"],
                        error_code="service_inactive")
                    continue
                payload = {"resource_id": notice["registry_resource_id"],
                    "notification_ref": notice["notice_id"],
                    "notifications_suppressed": False,
                    "message": notice["message"], "due_date": notice["due_date"],
                    "days_delta": notice["days_delta"]}
                core_event_id = publish(notice["event_type"],
                    account_id=notice["tenant_account_id"],
                    service_id=notice["service_id"],
                    idempotency_key=notice["idempotency_key"],
                    permission=spec["permission"], payload=payload)
                if self._database.record_notice_core_event(scope,
                        notice["notice_id"], core_event_id):
                    enqueued += 1
            except Exception:
                self._database.mark_notice_attempt(scope, notice["notice_id"])
        return enqueued

    def _existing_service(self):
        return self._database

    def _refresh_customer_notice_status(self, scope, service):
        """Poll only the authenticated client's own Core event status view."""
        events = getattr(self._context, "events", None)
        status_reader = getattr(events, "notification_status", None)
        if not callable(status_reader):
            return self._decorate_notice_statuses(
                service.latest_notices(scope, recipient_type="customer"), self._locale())
        latest = service.latest_notices(scope, recipient_type="customer")
        for notice in latest.values():
            event_id = notice.get("core_event_id")
            if not event_id:
                continue
            try:
                status = status_reader(event_id)
                if status is not None:
                    service.record_notice_core_status(scope, notice["notice_id"], status)
            except Exception:
                # Status is advisory; the Core dispatcher remains authoritative.
                continue
        return self._decorate_notice_statuses(
            service.latest_notices(scope, recipient_type="customer"), self._locale())

    @staticmethod
    def _notice_history_for_view(rows, *, is_superadmin):
        """Keep retry diagnostics scoped to the current ledger and Superadmins."""
        result = []
        for row in rows:
            item = dict(row)
            if is_superadmin:
                count = item.get("attempt_count")
                item["attempt_count"] = count if type(count) is int and count >= 0 else 0
                code = item.get("last_error_code")
                item["last_error_code"] = (code if isinstance(code, str)
                    and code in _NOTICE_DIAGNOSTIC_ERROR_CODES else None)
            else:
                item["attempt_count"] = None
                item["last_error_code"] = None
            result.append(item)
        return result

    @staticmethod
    def _decorate_notice_statuses(notices, language):
        labels = {
            "queued": ("Na fila do Core", "Queued in Core"),
            "prepared": ("Preparado localmente; aguarda fila do Core",
                         "Prepared locally; awaiting Core queue"),
            "pending": ("Pendente", "Pending"),
            "processing": ("A processar", "Processing"),
            "partial": ("Parcial", "Partial"),
            "accepted": ("Aceite pelo Core", "Accepted by Core"),
            "suppressed": ("Suprimido", "Suppressed"),
            "failed": ("Falhou", "Failed"),
            "uncertain": ("Inconclusivo", "Uncertain"),
        }
        channel_labels = {
            "accepted": ("Aceite", "Accepted"), "queued": ("Na fila", "Queued"),
            "sending": ("A enviar", "Sending"), "cancelled": ("Cancelado", "Cancelled"),
            "failed": ("Falhou", "Failed"), "uncertain": ("Inconclusivo", "Uncertain"),
            "disabled": ("Desativado", "Disabled"), "partial": ("Parcial", "Partial"),
        }
        for notice in notices.values():
            state = notice.get("core_status")
            if not state:
                state = "queued" if notice.get("state") == "enqueued" else "prepared"
            pair = labels.get(state, (state, state))
            notice["core_status_label"] = pair[0 if language == "pt" else 1]
            notice["core_channel_labels"] = {
                channel: channel_labels.get(value, (value, value))[0 if language == "pt" else 1]
                for channel, value in notice.get("core_channels", {}).items()}
        return notices

    @staticmethod
    def _locale():
        selected = request.values.get("lang", "").lower()
        if selected.startswith(("pt", "en")):
            return "en" if selected.startswith("en") else "pt"
        # Mission Control sets this request-local value from the authenticated
        # user's preference. Browser negotiation is only the fallback.
        preferred = getattr(g, "core_preferences_language", None)
        if preferred in {"pt", "en"}:
            return preferred
        return "en" if request.accept_languages.best_match(["en", "pt"]) == "en" else "pt"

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
        access = self._request_access()
        scope = access["scope"]
        service = self._existing_service()
        language = self._locale()
        if service is not None and not request.args.get("lang"):
            language = service.preferences(scope).get("locale", language)
        start, end = self._period()
        if scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER and access["identity"].role == "client":
            if section not in {"overview", "revenue", "payments", "reports"}:
                abort(404)
            billing = ManagementReports(service).customer_billing_projection(
                scope, start=start, end=end, as_of=date.today()) if service else None
            latest_notices = self._refresh_customer_notice_status(scope, service) if service else {}
            payment_reports = service.payment_reports(scope) if service else []
            self._record_host_audit("billing.read")
            payment_report_keys = {item["entry_id"]: "payment-report-" + secrets.token_urlsafe(24)
                for item in (billing["outstanding"] if billing else [])}
            status = request.args.get("status") if request.args.get("status") == "payment_reported" else ""
            return render_template("accounting_manager/customer_billing.html",
                section=section, language=language, scope=scope,
                is_superadmin=access["identity"].role == "superadmin",
                start=start.isoformat(), end=end.isoformat(), ready=service is not None,
                today_iso=date.today().isoformat(), payment_report_keys=payment_report_keys,
                billing=billing, payment_reports=payment_reports,
                latest_notices=latest_notices, status=status,
                is_platform_internal=False)
        data = {"section": section, "labels": _LABELS, "language": language,
                "scope": scope, "start": start.isoformat(), "end": end.isoformat(),
                "today_iso": date.today().isoformat(),
                "payment_form_key": "payment-" + secrets.token_urlsafe(24),
                "entry_form_key": "ui-" + secrets.token_urlsafe(24),
                "payment_report_key": "payment-report-" + secrets.token_urlsafe(24),
                "is_platform_internal": scope.ledger_scope == LedgerScope.PLATFORM_INTERNAL,
                "is_superadmin": access["identity"].role == "superadmin",
                "service": service, "ready": service is not None,
                "categories": [], "parties": [], "entries": [], "overview": None,
                "open_items": [], "operational_items": [], "payment_form_keys": {},
                "overdue_total_by_currency": {}, "overdue_count": 0,
                "upcoming": [], "audit": [], "reminder_policies": [],
                "notice_history": [], "notice_form_keys": {},
                "status": request.args.get("status", ""),
                "preferences": {"base_currency": "EUR", "locale": language}}
        if service is not None:
            data["entries"] = service.list_entries(scope, start=start, end=end,
                party_id=request.args.get("customer"), service_ref=request.args.get("service"),
                category_id=request.args.get("category"),
                party_kind="supplier" if section == "suppliers" else None)
            data["parties"] = service.list_parties(scope)
            data["categories"] = service.list_categories(scope)
            data["preferences"] = service.preferences(scope)
            data["audit"] = service.audit_history(scope)
            data["reminder_policies"] = service.reminder_policies(scope)
            data["notice_history"] = self._notice_history_for_view(
                service.notice_history(scope), is_superadmin=data["is_superadmin"])
            data["latest_notices"] = self._decorate_notice_statuses(
                service.latest_notices(scope), language)
            data["overview"] = ManagementReports(service).management_overview(
                scope, as_of=date.today(), forecast_months=6)
            for values in data["overview"]["month_to_date"]["by_currency"].values():
                revenue = values["revenue_minor"]
                values["margin_percent"] = (str((Decimal(values["net_minor"]) * 100 / Decimal(revenue)).quantize(Decimal("0.1")))
                    if revenue else None)
            data["open_items"] = service.outstanding(scope, as_of=date.today())
            party_names = {party["party_id"]: party["name"] for party in data["parties"]}
            operational_items = []
            today = date.today()
            for item in data["open_items"]:
                item = dict(item)
                due = date.fromisoformat(item["due_date"])
                days = (due - today).days
                item["paid_minor"] = item["amount_minor"] - item["outstanding_minor"]
                item["customer_name"] = party_names.get(item.get("party_id"), "—")
                item["days_to_due"] = days
                item["ui_status"] = ("partially_paid" if item["paid_minor"] > 0 else
                    "overdue" if days < 0 else "due_today" if days == 0 else
                    "due_soon" if days <= 30 else "scheduled")
                if (not request.args.get("customer") or request.args.get("customer") == item.get("party_id")) \
                        and (not request.args.get("service") or request.args.get("service") == item.get("service_ref")) \
                        and (not request.args.get("category") or request.args.get("category") == item.get("category_id")):
                    operational_items.append(item)
            data["operational_items"] = operational_items
            data["payment_form_keys"] = {item["entry_id"]: "ui-" + secrets.token_urlsafe(24)
                for item in operational_items}
            data["notice_form_keys"] = {item["entry_id"]: "notice-" + secrets.token_urlsafe(24)
                for item in operational_items}
            for item in operational_items:
                item["latest_notice"] = data["latest_notices"].get(item["entry_id"])
                item["notice_preview"] = service._notice_message(item["days_to_due"],
                    item["due_date"], language=language, recipient_type="customer",
                    renewal=bool(item.get("recurring_key")))
            data["open_total_by_currency"] = {}
            data["overdue_total_by_currency"] = {}
            for item in data["open_items"]:
                currency = item["currency"]
                data["open_total_by_currency"][currency] = data["open_total_by_currency"].get(currency, 0) + item["outstanding_minor"]
            overdue_items = [item for item in data["operational_items"] if item["ui_status"] == "overdue"]
            data["overdue_count"] = len(overdue_items)
            for item in overdue_items:
                currency = item["currency"]
                data["overdue_total_by_currency"][currency] = data["overdue_total_by_currency"].get(currency, 0) + item["outstanding_minor"]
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
                data["payment_reports"] = (service.payment_reports(scope, state="reported")
                    if access["identity"].role == "superadmin" else [])
        else:
            data["empty_message"] = ("Ainda não existem dados financeiros." if language == "pt"
                                      else "No financial data has been recorded yet.")
        self._record_host_audit("ledger.read")
        return render_template("accounting_manager/index.html", **data)

    def initialize_storage(self):
        scope, actor_ref = self._identity_scope()
        if self._database is None:
            abort(503)
        if self._request_access()["identity"].role == "client" and scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER:
            abort(403)
        if self._database.list_categories(scope):
            abort(409)
        for name, kind in _DEFAULT_CATEGORIES.items():
            self._database.add_category(scope, name=name, kind=kind, actor_ref=actor_ref)
        self._record_host_audit("categories.initialize")
        return self._redirect_section("overview")

    def create_entry(self):
        scope, actor = self._identity_scope()
        service = self._require_service()
        try:
            amount = self._parse_money(request.form.get("amount", ""), request.form.get("currency", "EUR").upper())
            entry_date = date.fromisoformat(request.form.get("effective_date", ""))
            due_raw = request.form.get("due_date", "").strip()
            due_date = date.fromisoformat(due_raw) if due_raw else None
            kind = request.form.get("kind", "")
            if self._request_access()["identity"].role == "client" and scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER:
                abort(403)
            self._check_entry_limit(scope)
            service.post_entry(scope, kind=kind, amount=amount, effective_date=entry_date,
                description=request.form.get("description", ""), actor_ref=actor,
                idempotency_key=request.form.get("idempotency_key", ""),
                party_id=request.form.get("party_id") or None,
                category_id=request.form.get("category_id") or None,
                service_ref=request.form.get("service_ref") or None,
                resource_ref=request.form.get("resource_ref") or None, due_date=due_date,
                external_reference=request.form.get("external_reference") or None,
                document_reference=request.form.get("document_reference") or None,
                event_service_id=self._request_access()["service_id"])
        except (ValueError, InvalidOperation):
            abort(400)
        self._record_host_audit("entry.create")
        return self._redirect_section("revenue" if kind == "revenue" else "expenses")

    def create_party(self):
        scope, actor = self._identity_scope()
        kind = request.form.get("kind")
        if self._request_access()["identity"].role == "client" and scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER:
            abort(403)
        self._require_service().add_party(scope, kind=kind, name=request.form.get("name", ""),
            actor_ref=actor, external_ref=request.form.get("external_ref") or None)
        self._record_host_audit("party.create")
        return self._redirect_section("customers" if kind == "customer" else "suppliers")

    def create_category(self):
        scope, actor = self._identity_scope()
        if self._request_access()["identity"].role == "client" and scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER:
            abort(403)
        self._require_service().add_category(scope, name=request.form.get("name", ""),
            kind=request.form.get("kind", ""), actor_ref=actor)
        self._record_host_audit("category.create")
        return self._redirect_section("settings")

    def update_category(self, category_id):
        scope, actor = self._identity_scope()
        if self._request_access()["identity"].role == "client" and scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER:
            abort(403)
        try:
            self._require_service().update_category(scope, category_id,
                name=request.form.get("name", ""), kind=request.form.get("kind", ""),
                actor_ref=actor)
        except (ValueError, KeyError):
            abort(400)
        self._record_host_audit("category.update")
        return self._redirect_section("settings")

    def update_settings(self):
        scope, actor = self._identity_scope()
        if self._request_access()["identity"].role == "client" and scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER:
            abort(403)
        try:
            self._require_service().update_preferences(scope,
                base_currency=request.form.get("base_currency", "EUR"),
                locale=request.form.get("locale", "pt"), actor_ref=actor)
        except ValueError:
            abort(400)
        self._record_host_audit("settings.update")
        return self._redirect_section("settings")

    def record_payment(self):
        scope, actor = self._identity_scope()
        service = self._require_service()
        if self._request_access()["identity"].role == "client" and scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER:
            abort(403)
        try:
            currency = request.form.get("currency", "EUR").upper()
            amount_raw = request.form.get("amount", "").strip()
            invoice_ids = request.form.getlist("invoice_entry_id")
            allocation_amounts = request.form.getlist("allocation_amount")
            allocation = {}
            for invoice_id, allocation_value in zip(invoice_ids, allocation_amounts):
                if invoice_id and allocation_value:
                    if invoice_id in allocation:
                        raise ValueError("duplicate payment allocation")
                    allocation[invoice_id] = self._parse_money(
                        allocation_value, currency).minor_units
            if not allocation and request.form.get("invoice_entry_id") and amount_raw:
                amount = self._parse_money(amount_raw, currency)
                allocation = {request.form["invoice_entry_id"]: amount.minor_units}
            elif amount_raw:
                amount = self._parse_money(amount_raw, currency)
            elif allocation:
                amount = Money(sum(allocation.values()), currency)
            else:
                raise ValueError("payment amount required")
            service.record_payment(scope, party_id=request.form["party_id"], amount=amount,
                effective_date=date.fromisoformat(request.form["effective_date"]), actor_ref=actor,
                idempotency_key=request.form["idempotency_key"], allocations=allocation,
                payment_method=request.form.get("payment_method") or None,
                payment_reference=request.form.get("payment_reference") or None,
                note=request.form.get("note") or None,
                document_reference=request.form.get("document_reference") or None,
                event_service_id=self._request_access()["service_id"])
        except (ValueError, KeyError):
            abort(400)
        self._record_host_audit("payment.record")
        return self._redirect_section("payments")

    def report_payment(self):
        scope, actor = self._identity_scope()
        access = self._request_access()
        if (access["identity"].role != "client"
                or scope.ledger_scope != LedgerScope.PLATFORM_CUSTOMER):
            abort(403)
        try:
            amount = self._parse_money(request.form.get("amount", ""),
                                       request.form.get("currency", "EUR").upper())
            reported_date = date.fromisoformat(request.form.get("reported_date", ""))
            report_id = self._require_service().submit_payment_report(scope,
                invoice_entry_id=request.form.get("invoice_entry_id", ""),
                amount=amount, reported_date=reported_date, actor_ref=actor,
                idempotency_key=request.form.get("idempotency_key", ""),
                payment_method=request.form.get("payment_method") or None,
                payment_reference=request.form.get("payment_reference") or None,
                note=request.form.get("note") or None,
                document_reference=request.form.get("document_reference") or None)
        except (ValueError, KeyError, InvalidOperation):
            abort(400)
        self._record_host_audit("billing.payment_report")
        return redirect(url_for("accounting_manager.overview",
            ledger_scope=scope.ledger_scope.value, status="payment_reported"), code=303)

    def confirm_payment_report(self, report_id):
        scope, actor = self._identity_scope()
        access = self._request_access()
        if access["identity"].role != "superadmin" or scope.ledger_scope != LedgerScope.PLATFORM_CUSTOMER:
            abort(403)
        try:
            self._require_service().confirm_payment_report(scope, report_id,
                actor_ref=actor, event_service_id=access["service_id"])
        except (ValueError, KeyError):
            abort(409)
        self._record_host_audit("payment_report.confirm")
        return self._redirect_section("payments")

    def reject_payment_report(self, report_id):
        scope, actor = self._identity_scope()
        access = self._request_access()
        if access["identity"].role != "superadmin" or scope.ledger_scope != LedgerScope.PLATFORM_CUSTOMER:
            abort(403)
        try:
            self._require_service().reject_payment_report(scope, report_id,
                actor_ref=actor, reason=request.form.get("reason", ""))
        except (ValueError, KeyError):
            abort(409)
        self._record_host_audit("payment_report.reject")
        return self._redirect_section("payments")

    def reverse_entry(self, entry_id):
        scope, actor = self._identity_scope()
        if self._request_access()["identity"].role == "client" and scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER:
            abort(403)
        try:
            self._require_service().reverse_entry(scope, entry_id, actor_ref=actor,
                idempotency_key=request.form.get("idempotency_key", ""))
        except (ValueError, KeyError):
            abort(400)
        self._record_host_audit("entry.correct")
        return self._redirect_section("audit")

    def generate_recurring(self):
        scope, actor = self._identity_scope()
        if self._request_access()["identity"].role == "client" and scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER:
            abort(403)
        try:
            self._require_service().generate_recurring_occurrences(scope,
                recurring_key=request.form["recurring_key"], kind=request.form["kind"],
            amount=self._parse_money(request.form["amount"], request.form.get("currency", "EUR")),
                description=request.form["description"], first_due=date.fromisoformat(request.form["first_due"]),
                through=date.fromisoformat(request.form["through"]),
                cadence_months=int(request.form["cadence_months"]), actor_ref=actor,
                party_id=request.form.get("party_id") or None,
                service_ref=request.form.get("service_ref") or None,
                event_service_id=self._request_access()["service_id"])
        except (ValueError, KeyError):
            abort(400)
        self._record_host_audit("recurring.materialize")
        return self._redirect_section("recurring")

    def save_reminder_policy(self):
        scope, actor = self._identity_scope()
        access = self._request_access()
        if (scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER
                and access["identity"].role != "superadmin"):
            abort(403)
        selector_type = request.form.get("selector_type", "")
        selector_ref = request.form.get("selector_ref") or None
        try:
            days_offset = int(request.form.get("days_offset", ""))
            enabled = request.form.get("enabled") == "yes"
            self._require_service().save_reminder_policy(scope,
                selector_type=selector_type, selector_ref=selector_ref,
                recipient_type=request.form.get("recipient_type", ""),
                days_offset=days_offset, enabled=enabled,
                message=request.form.get("message") or None, actor_ref=actor,
                policy_id=request.form.get("policy_id") or None)
        except (ValueError, KeyError):
            abort(400)
        self._record_host_audit("reminder.policy_save")
        return self._redirect_section("settings")

    def seed_reminder_policies(self):
        scope, actor = self._identity_scope()
        access = self._request_access()
        if access["identity"].role != "superadmin":
            abort(403)
        try:
            self._require_service().seed_default_reminder_policies(scope, actor_ref=actor)
        except ValueError:
            abort(400)
        self._record_host_audit("reminder.defaults_added")
        return self._redirect_section("settings")

    def delete_reminder_policy(self, policy_id):
        scope, actor = self._identity_scope()
        access = self._request_access()
        if (scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER
                and access["identity"].role != "superadmin"):
            abort(403)
        try:
            self._require_service().delete_reminder_policy(scope, policy_id, actor_ref=actor)
        except KeyError:
            abort(404)
        self._record_host_audit("reminder.policy_delete")
        return self._redirect_section("settings")

    def save_notice_draft(self, entry_id):
        scope, actor = self._identity_scope()
        access = self._request_access()
        recipient = request.form.get("recipient_type", "customer")
        if (access["identity"].role != "superadmin"
                and scope.ledger_scope != LedgerScope.TENANT_BOOKS):
            abort(403)
        if recipient != "customer":
            abort(400)
        try:
            self._require_service().queue_manual_notice(scope, entry_id=entry_id,
                recipient_type=recipient, message=request.form.get("message", ""),
                as_of=date.today(), service_id=access["service_id"],
                idempotency_key=request.form.get("idempotency_key", ""), actor_ref=actor)
        except (ValueError, KeyError):
            abort(409)
        self._record_host_audit("billing.notice_draft_saved")
        status = ("notice_prepared" if scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER
                  else "notice_draft_saved")
        return self._redirect_section("overview", status=status)

    def export_csv(self):
        access = self._request_access()
        scope = access["scope"]
        service = self._require_service()
        start, end = self._period()
        if scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER and access["identity"].role == "client":
            billing = ManagementReports(service).customer_billing_projection(
                scope, start=start, end=end, as_of=date.today())
            output = io.StringIO(newline="")
            writer = csv.writer(output)
            writer.writerow(["period", "currency", "invoiced_minor", "allocated_minor", "outstanding_minor"])
            period = f"{start.isoformat()}/{end.isoformat()}"
            for currency, totals in sorted(billing["by_currency"].items()):
                writer.writerow([period, currency, totals["invoiced_minor"],
                                 totals["allocated_minor"], totals["outstanding_minor"]])
            self._record_host_audit("billing.export")
            return Response("\ufeff" + output.getvalue(), mimetype="text/csv",
                headers={"Content-Disposition": "attachment; filename=47flare-billing-report.csv"})
        rows = service.monthly_report(scope, start=start, end=end,
            party_id=request.args.get("customer"), service_ref=request.args.get("service"),
            category_id=request.args.get("category"))
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["period", "currency", "revenue_minor", "expense_minor", "net_minor", "entry_count"])
        for row in rows:
            writer.writerow([row[key] for key in ("period", "currency", "revenue_minor", "expense_minor", "net_minor", "entry_count")])
        self._record_host_audit("ledger.export")
        return Response("\ufeff" + output.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=accounting-report.csv"})

    def _require_service(self):
        service = self._existing_service()
        if service is None:
            abort(503)
        return service

    def _redirect_section(self, section, **query):
        scope, _actor = self._identity_scope()
        return redirect(url_for("accounting_manager.section", section=section,
            account_id=(None if scope.ledger_scope == LedgerScope.PLATFORM_INTERNAL
                        else scope.tenant_account_id),
            ledger_scope=scope.ledger_scope.value, **query), code=303)


def create_plugin():
    return AccountingManagerPlugin()
