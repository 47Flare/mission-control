"""Atlas Plugin Contract v1 adapter. Integration stays fail-closed by default."""

from __future__ import annotations

import re

from flask import Blueprint, abort, current_app, render_template_string, request
from jinja2 import TemplateNotFound

from .models import ManagerKind, OperationalState, filter_inventory


class SslManagerPlugin:
    def register(self, context) -> None:
        self.context = context
        blueprint = Blueprint("ssl_manager", __name__)
        blueprint.add_url_rule("/ssl-manager", "index", self.index, methods=["GET"])
        blueprint.add_url_rule("/ssl-manager/certificate", "detail", self.detail, methods=["GET"])
        context.add_blueprint(blueprint, policies={
            "index": {"GET": "ssl-manager:view"},
            "detail": {"GET": "ssl-manager:view"},
        })
        task_registry = getattr(context, "register_periodic_task", None)
        if callable(task_registry):
            task_registry("monitor_inventory", self.monitor_inventory)
        context.add_menu_item({
            "key": "ssl-manager.home",
            "label": {"pt": "Certificados SSL", "en": "SSL certificates"},
            "endpoint": "ssl_manager.index",
            "permission": "ssl-manager:view",
        })

    def initialize(self, context) -> None:
        self.context = context
        self._storage = context.services.plugin_ports.get("core.plugin_storage")
        if self._storage is not None:
            # The host binds this port to the approved plugin ID and private
            # data directory. Migrations never access the Core database.
            self._storage.migrate({1: self._migration_1, 2: self._migration_2})

    @staticmethod
    def _migration_1(db) -> None:
        db.execute("""
            CREATE TABLE IF NOT EXISTS ssl_certificates (
                certificate_id TEXT PRIMARY KEY,
                identity_key TEXT NOT NULL UNIQUE,
                primary_name TEXT NOT NULL,
                sans_json TEXT NOT NULL,
                manager TEXT NOT NULL,
                issuer TEXT,
                issued_at TEXT,
                expires_at TEXT,
                fingerprint_sha256 TEXT,
                chain_trusted INTEGER,
                auto_renewal INTEGER,
                last_checked_at TEXT,
                last_issued_at TEXT,
                operational_state TEXT NOT NULL,
                ownership_confirmed INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS ssl_certificates_name ON ssl_certificates(primary_name)")
        db.execute("CREATE INDEX IF NOT EXISTS ssl_certificates_expiry ON ssl_certificates(expires_at)")
        db.execute("""
            CREATE TABLE IF NOT EXISTS ssl_alerts (
                alert_id TEXT PRIMARY KEY,
                dedupe_key TEXT NOT NULL UNIQUE,
                domain_name TEXT NOT NULL,
                code TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                summary TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                resolved_at TEXT,
                occurrence_count INTEGER NOT NULL DEFAULT 1
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS ssl_alerts_open ON ssl_alerts(status,severity,last_seen_at)")

    @staticmethod
    def _migration_2(db) -> None:
        db.execute("""
            CREATE TABLE IF NOT EXISTS ssl_certificate_observations (
                observation_id TEXT PRIMARY KEY,
                certificate_id TEXT NOT NULL,
                server_ref TEXT NOT NULL,
                source TEXT NOT NULL,
                sni TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                observation_state TEXT NOT NULL DEFAULT 'current',
                metadata_json TEXT NOT NULL,
                UNIQUE(server_ref,source,sni,certificate_id)
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS ssl_observations_server ON ssl_certificate_observations(server_ref,observed_at)")

    def shutdown(self, context) -> None:
        return None

    def monitor_inventory(self):
        """Reconcile read-only inventory through host-scoped worker capabilities.

        The declared task is deliberately the same ID as the Core worker scope.
        Until storage, the task-bound reader, and a host-approved inventory
        reconciler are injected, the callback fails closed without side effects.
        """
        services = getattr(self.context, "services", None)
        ports = getattr(services, "plugin_ports", {}) if services else {}
        reader = ports.get("core.worker_resource_reader") if hasattr(ports, "get") else None
        monitor = ports.get("ssl_manager.monitor") if hasattr(ports, "get") else None
        reconcile = getattr(monitor, "reconcile_inventory", None)
        if (reader is None or not callable(reconcile)
                or getattr(self, "_storage", None) is None):
            return {"status": "integration_unavailable", "checked": 0}
        result = reconcile(reader=reader, storage=self._storage)
        if not isinstance(result, dict) or result.get("status") != "ok":
            return result if isinstance(result, dict) else {
                "status": "integration_unavailable", "checked": 0}
        expiry = self._monitor_expiry(monitor)
        return {"status": "ok", "checked": result.get("checked", 0),
                "expiry": expiry}

    @staticmethod
    def _monitor_expiry(monitor):
        """Run the expiry check only as a sub-step of full inventory reconciliation."""
        check_due_certificates = getattr(monitor, "check_due_certificates", None)
        if not callable(check_due_certificates):
            return {"status": "integration_unavailable", "checked": 0}
        return check_due_certificates()

    def emit_worker_notification(self, event_type: str, *, idempotency_key: str,
                                 payload: dict[str, object]):
        """Publish through Atlas's scoped event outbox; never choose recipients.

        The host validates the declared notification policy, active account,
        active `ssl.hosting` association and resource before dispatch. This
        helper does not write to the event store or Notification Dispatcher.
        """
        events = getattr(self.context, "events", None)
        if (not isinstance(payload, dict)
                or not isinstance(payload.get("account_id"), str)
                or not isinstance(payload.get("domain"), str)
                or not isinstance(payload.get("resource_id"), str)
                or not isinstance(idempotency_key, str)
                or not 8 <= len(idempotency_key) <= 128):
            raise ValueError("worker_notification_context_invalid")
        if events is None or not callable(getattr(events, "emit", None)):
            return {"status": "integration_unavailable"}
        event_id = events.emit(event_type, payload, idempotency_key)
        return {"status": "queued", "event_id": event_id}

    @staticmethod
    def require_service_entitlement(context, *, service_key: str, permission: str,
                                    client_context=None):
        """Fail-closed entitlement lookup for a Core-resolved account/service."""
        entitlements = context.services.plugin_ports.get("core.service_entitlements")
        if entitlements is None:
            raise RuntimeError("service entitlement provider is unavailable")
        limits = entitlements.limits_for_service(
            service_key, permission=permission, context=client_context)
        if not limits:
            raise PermissionError("SSL entitlement is not active for this service")
        return limits

    def index(self):
        identity_service = getattr(self.context.services, "identity", None)
        identity = identity_service.current_identity() if identity_service and hasattr(identity_service, "current_identity") else None
        settings = getattr(self.context, "settings", None)
        language = settings.get("language", "pt") if settings and hasattr(settings, "get") else "pt"
        title = "SSL Manager" if language == "en" else "Gestor de certificados SSL"
        read_port = self.context.services.plugin_ports.get("ssl_manager.read")
        all_records = ()
        if read_port is not None and identity is not None:
            # The host-owned port must derive the selected account from Core.
            # The plugin never accepts account IDs from URL/query/body.
            all_records = tuple(read_port.list_for_current_account())
        query = request.args.get("q", "")[:120]
        state_value = request.args.get("state", "")[:40]
        manager_value = request.args.get("manager", "")[:40]
        try:
            state = OperationalState(state_value) if state_value else None
            manager = ManagerKind(manager_value) if manager_value else None
            offset = max(0, min(int(request.args.get("offset", "0")), 100000))
        except (ValueError, TypeError):
            state, manager, offset = None, None, 0
        try:
            page_window = filter_inventory(all_records, query=query, state=state, manager=manager,
                                           sort_by="primary_name", limit=101, offset=offset)
            records = page_window[:100]
            has_next = len(page_window) > 100
        except ValueError:
            records = ()
            has_next = False
        english = str(language).lower().startswith("en")
        message = ((f"{len(records)} certificate(s) in the selected account."
                    if english else f"{len(records)} certificado(s) na conta selecionada.")
                   if read_port is not None else
                   ("Awaiting approved certificate inventory integration."
                    if english else "A aguardar integração aprovada do inventário de certificados."))
        return _render_native_shell(
            _PAGE_SHELL + _INVENTORY_TEMPLATE,
            lang="en" if english else "pt-PT",
            title=title,
            message=message,
            records=records,
            q=query, state_filter=state_value, manager_filter=manager_value,
            next_offset=offset + len(records), has_next=has_next,
            states=tuple(item.value for item in OperationalState),
            english=english,
        )

    def detail(self):
        identity_service = getattr(self.context.services, "identity", None)
        identity = identity_service.current_identity() if identity_service and hasattr(identity_service, "current_identity") else None
        read_port = self.context.services.plugin_ports.get("ssl_manager.read")
        domain = request.args.get("domain", "")[:253]
        if not domain or read_port is None or identity is None:
            abort(404)
        # The adapter resolves account ownership from Core context. A domain in
        # the URL is only a lookup key and never an authorization claim.
        getter = getattr(read_port, "get_for_current_account", None)
        record = getter(domain=domain) if callable(getter) else next(
            (item for item in read_port.list_for_current_account()
             if item.primary_name.casefold() == domain.casefold()), None)
        if record is None:
            abort(404)
        settings = getattr(self.context, "settings", None)
        language = settings.get("language", "pt") if settings and hasattr(settings, "get") else "pt"
        english = str(language).lower().startswith("en")
        return _render_native_shell(
            _PAGE_SHELL + _DETAIL_TEMPLATE,
            lang="en" if english else "pt-PT", english=english, record=record,
            title=("Certificate details" if english else "Detalhe do certificado"),
        )


_PAGE_SHELL = """<!doctype html><html lang='{{ lang }}'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<title>{{ title }}</title><style>
*{box-sizing:border-box}.muted{color:var(--muted)}.card{border:1px solid var(--line);border-radius:18px;padding:18px;margin:16px 0;background:var(--panel)}
.toolbar,.filters{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.filters{margin-top:16px}.filters input,.filters select{min-height:40px;padding:8px 10px;border:1px solid var(--line);border-radius:9px;background:var(--bg);color:var(--text)}
.button,button{display:inline-flex;align-items:center;justify-content:center;min-height:40px;padding:8px 14px;border:1px solid var(--line);border-radius:10px;background:var(--accent);color:var(--bg);text-decoration:none;font:inherit;cursor:pointer}
.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:680px}th,td{text-align:left;padding:12px;border-bottom:1px solid var(--line)}th{font-size:.85rem;color:var(--muted)}td a{color:var(--text);text-decoration-color:var(--accent);text-underline-offset:3px}.badge{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:3px 9px;font-size:.82rem}
dl{display:grid;grid-template-columns:minmax(130px,220px) 1fr;gap:12px;margin:0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}@media(max-width:560px){dl{grid-template-columns:1fr;gap:5px}dd{margin-bottom:12px}}
</style></head><body><main>{% autoescape true %}"""


def _render_native_shell(source: str, **values):
    """Render plugin content inside Mission Control's native themed shell."""
    try:
        current_app.jinja_env.get_template("client_base.html")
    except TemplateNotFound:
        # The minimal Plugin Contract harness has no Dashboard templates. Keep
        # its standalone rendering useful while using the host shell in DEV.
        return render_template_string(source, **values)
    style = re.search(r"<style>(.*?)</style>", source, re.DOTALL)
    opening = re.search(r"<main(?:\s[^>]*)?>", source, re.IGNORECASE)
    closing = source.lower().rfind("</main>")
    if not opening or closing < opening.end():
        raise RuntimeError("ssl_manager_shell_template_invalid")
    css = style.group(1) if style else ""
    for selector in (r":root", r"html\[data-theme=light\]", r"\*", r"body", r"main"):
        css = re.sub(selector + r"\s*\{[^{}]*\}", "", css, flags=re.IGNORECASE)
    content = source[opening.end():closing]
    template = ("{% extends 'client_base.html' %}{% block title %}{{ title }}{% endblock %}"
                "{% block content %}<style>" + css + "</style>" + content + "{% endblock %}")
    return render_template_string(template, **values)

_INVENTORY_TEMPLATE = """
<header><h1>{{ 'SSL certificate inventory' if english else 'Inventário de certificados SSL' }}</h1>
<p class="muted">{{ message }}</p></header>
{% if records or q or state_filter or manager_filter %}<form class="filters" method="get" action="/ssl-manager">
<input name="q" maxlength="120" value="{{ q }}" placeholder="{{ 'Domain or SAN' if english else 'Domínio ou SAN' }}" aria-label="{{ 'Search certificates' if english else 'Pesquisar certificados' }}">
<select name="manager" aria-label="{{ 'Manager' if english else 'Gestor' }}"><option value="">{{ 'All managers' if english else 'Todos os gestores' }}</option>
{% for value in ('caddy','certbot','unknown') %}<option value="{{ value }}" {% if manager_filter==value %}selected{% endif %}>{{ value }}</option>{% endfor %}</select>
<select name="state" aria-label="{{ 'Status' if english else 'Estado' }}"><option value="">{{ 'All statuses' if english else 'Todos os estados' }}</option>
{% for value in states %}<option value="{{ value }}" {% if state_filter==value %}selected{% endif %}>{{ value|replace('_',' ') }}</option>{% endfor %}</select>
<button type="submit">{{ 'Filter' if english else 'Filtrar' }}</button></form>{% endif %}
<section class="card"><div class="table-wrap"><table><thead><tr><th>{{ 'Domain' if english else 'Domínio' }}</th><th>{{ 'Manager' if english else 'Gestor' }}</th><th>{{ 'Issuer' if english else 'Emissor' }}</th><th>{{ 'Expires' if english else 'Expiração' }}</th><th>{{ 'Renewal' if english else 'Renovação' }}</th><th>{{ 'State' if english else 'Estado' }}</th></tr></thead><tbody>
{% for record in records %}<tr><td><a href="/ssl-manager/certificate?domain={{ record.primary_name|urlencode }}">{{ record.primary_name }}</a></td><td><span class="badge">{{ record.manager.value }}</span></td><td>{{ record.issuer or '—' }}</td><td>{{ record.expires_at or '—' }}</td><td>{{ ('Automatic' if english else 'Automática') if record.auto_renewal else (('Unknown' if english else 'Desconhecida') if record.auto_renewal is none else ('Manual' if english else 'Manual')) }}</td><td>{{ record.operational_state.value|replace('_',' ') }}</td></tr>
{% else %}<tr><td colspan="6" class="muted">{{ 'No certificates match this view.' if english else 'Não existem certificados nesta vista.' }}</td></tr>{% endfor %}</tbody></table></div></section>
{% if has_next %}<nav class="toolbar"><a class="button" href="/ssl-manager?q={{ q|urlencode }}&manager={{ manager_filter|urlencode }}&state={{ state_filter|urlencode }}&offset={{ next_offset }}">{{ 'Load more' if english else 'Carregar mais' }}</a></nav>{% endif %}{% endautoescape %}</main></body></html>"""

_DETAIL_TEMPLATE = """
<nav><a href="/ssl-manager">{{ 'Back to inventory' if english else 'Voltar ao inventário' }}</a></nav>
<header><h1>{{ record.primary_name }}</h1><p class="muted">{{ 'Certificate details' if english else 'Detalhe do certificado' }}</p></header>
<section class="card"><dl>
<dt>{{ 'Manager' if english else 'Gestor' }}</dt><dd>{{ record.manager.value }}</dd>
<dt>{{ 'State' if english else 'Estado' }}</dt><dd><span class="badge">{{ record.operational_state.value|replace('_',' ') }}</span></dd>
<dt>{{ 'Subject alternative names' if english else 'Nomes alternativos (SAN)' }}</dt><dd>{{ record.sans|join(', ') or '—' }}</dd>
<dt>{{ 'Issuer' if english else 'Emissor' }}</dt><dd>{{ record.issuer or '—' }}</dd>
<dt>{{ 'Valid from' if english else 'Válido desde' }}</dt><dd>{{ record.issued_at or '—' }}</dd>
<dt>{{ 'Expires' if english else 'Expira em' }}</dt><dd>{{ record.expires_at or '—' }}</dd>
<dt>SHA-256</dt><dd>{{ record.fingerprint_sha256 or '—' }}</dd>
<dt>{{ 'Chain trusted' if english else 'Cadeia validada' }}</dt><dd>{{ record.chain_trusted if record.chain_trusted is not none else ('Unknown' if english else 'Desconhecida') }}</dd>
<dt>{{ 'Native renewal' if english else 'Renovação nativa' }}</dt><dd>{{ ('Automatic' if english else 'Automática') if record.auto_renewal else (('Unknown' if english else 'Desconhecida') if record.auto_renewal is none else ('Manual' if english else 'Manual')) }}</dd>
<dt>{{ 'Observation source' if english else 'Origem da observação' }}</dt><dd>{{ record.source }}</dd>
<dt>{{ 'Last checked' if english else 'Última verificação' }}</dt><dd>{{ record.last_checked_at or '—' }}</dd>
</dl></section>
<p class="muted">{{ 'The installed origin certificate and the public endpoint certificate are separate observations; neither is inferred from this inventory record.' if english else 'O certificado instalado na origem e o certificado do endpoint público são observações distintas; este registo de inventário não infere nenhum deles.' }}</p>
{% endautoescape %}</main></body></html>"""
