"""Independent Atlas plugin for operational server inventory."""

from pathlib import Path
from datetime import datetime, timezone
import re
import sys
from urllib.parse import quote

from flask import (Blueprint, abort, current_app, redirect, render_template_string,
                   jsonify, request, send_from_directory, url_for)
from markupsafe import Markup

from .audit import (emit_operation_refused, emit_registry_sync_failure,
                    local_resource_hash)
from .application import InventoryApplication
from .store import (InventoryStore, InventoryValidationError, RegistryRelationFailure,
                    RegistrySyncError)


def _sync_error_fields(exc):
    """Return only validated error identifiers for operational logs."""
    if isinstance(exc, RegistryRelationFailure):
        return exc.registry_error_class, exc.registry_error_code
    error_class = type(exc).__name__
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", error_class):
        error_class = "UnknownError"
    error_code = "unclassified"
    if isinstance(exc, RegistrySyncError):
        candidate = str(exc)
        if re.fullmatch(r"[a-z][a-z0-9_]{0,79}", candidate):
            error_code = candidate
    return error_class, error_code


def _log_sync_pending(event, exc, audit_sink=None):
    error_class, error_code = _sync_error_fields(exc)
    current_app.logger.warning("%s error_class=%s error_code=%s",
                               event, error_class, error_code)
    if audit_sink is not None and isinstance(exc, RegistrySyncError):
        emit_registry_sync_failure(audit_sink, error_code=error_code)


def _package_root():
    package = sys.modules.get(__package__)
    origin = getattr(getattr(package, "__spec__", None), "origin", None)
    if not isinstance(origin, str):
        raise RuntimeError("servers_manager_package_origin_unavailable")
    return str(Path(origin).resolve().parent)


def _identity(context, audit_sink=None):
    service = context.services.identity
    identity = service.current_identity() if callable(getattr(service, "current_identity", None)) else None
    if identity is None or identity.authenticated is not True:
        if audit_sink is not None:
            emit_operation_refused(audit_sink, operation="inventory_access",
                                   reason_code="authentication_required")
        abort(401)
    if identity.role != "superadmin":
        if audit_sink is not None:
            emit_operation_refused(audit_sink, operation="inventory_access",
                                   reason_code="admin_authorization_denied")
        abort(403)
    return identity


_REGISTRY_REASON_LABELS = {
    "resource_revoked": ("Referência revogada no Registry", "Registry reference revoked"),
    "provider_missing": ("Provider ausente no Registry", "Provider missing from Registry"),
    "provider_inactive": ("Provider inativo no Registry", "Provider inactive in Registry"),
    "provider_epoch_mismatch": (
        "A referência pertence a uma época anterior do provider; o registo normal do recurso pode reconciliá-la.",
        "The reference belongs to an older provider epoch; normal resource registration can reconcile it."),
    "resource_unavailable": ("Recurso indisponível no Registry", "Resource unavailable in Registry"),
    "resource_stale": ("Recurso marcado como desatualizado no Registry", "Resource marked stale in Registry"),
    "resource_not_active": ("Recurso não está ativo no Registry", "Resource is not active in Registry"),
    "plugin_inactive": ("Plugin inativo no Core", "Plugin inactive in Core"),
    "service_inactive": ("Associação de serviço inativa nesta conta", "Service association inactive for this account"),
}

_REGISTRY_STATUS_PANEL = r"""<section class="card" aria-label="{{ title }}"><h2>{{ title }}</h2>
<p>{{ distinction }}</p>{% if rows %}<ul>{% for row in rows %}<li><strong>{{ row.resource_label }} — {{ row.account_id }}</strong>
<ul><li>{{ row.effective_label }}: {{ row.effective }}</li>
{% if row.reason %}<li>{{ row.reason }}{% if row.reason_code %} (<code>{{ row.reason_code }}</code>){% endif %}</li>{% endif %}
{% if row.persisted %}<li>{{ row.persisted_label }}: {{ row.persisted }}</li>{% endif %}
{% if row.epochs %}<li>{{ row.epoch_label }}: {{ row.epochs }}</li>{% endif %}
{% if row.activity %}<li>{{ row.activity }}</li>{% endif %}
{% if row.reconcile_action %}<li><form method="post" action="{{ row.reconcile_action }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}"><button type="submit">{{ row.reconcile_label }}</button></form></li>{% endif %}</ul></li>{% endfor %}</ul>
{% else %}<p>{{ empty }}</p>{% endif %}</section>"""


def _filter_rows(rows, *, query="", status="", environment="", account_id="", host="", host_ref="", resource_type=""):
    """Filter the administrative inventory already authorized for Superadmin."""
    query = (query or "").strip().casefold()
    result = []
    for row in rows:
        row_type = next((str(row[key]) for key in
            ("server_type", "kind", "hosting_type", "application_type", "directory_type", "engine", "database_engine")
            if row.get(key) not in (None, "")), "")
        if resource_type and row_type != resource_type:
            continue
        if status in {"active", "inactive", "archived"} and row.get("status") != status:
            continue
        if environment in {"production", "staging", "development"} and row.get("environment") != environment:
            continue
        if account_id and account_id not in [str(value) for value in row.get("accounts", ())]:
            continue
        if host_ref and host_ref != f"{row.get('host_kind', '')}:{row.get('host_id', '')}":
            continue
        if host and host.casefold() not in " ".join(str(row.get(key, "")) for key in
                ("host_name", "parent_name", "hierarchy_path")).casefold():
            continue
        if query:
            haystack = " ".join(str(value) for key, value in row.items()
                                if key not in {"url", "values"} and value is not None).casefold()
            if query not in haystack:
                continue
        result.append(row)
    return result


def _outbox_count(store):
    """Count pending Registry work in this plugin's own persistence only."""
    db = store._connect()
    try:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        names = ("registry_outbox", "instance_registry_outbox", "hosting_registry_outbox",
                 "site_registry_outbox", "directory_registry_outbox", "database_registry_outbox")
        return sum(db.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
                   for name in names if name in tables)
    finally:
        db.close()


def _shell_template(source):
    """Turn a legacy full-page fragment into a child of the host Dashboard shell."""
    style = re.search(r"<style>(.*?)</style>", source, re.DOTALL)
    opening = re.search(r"<main(?:\s[^>]*)?>", source, re.IGNORECASE)
    closing = source.lower().rfind("</main>")
    if not opening or closing < opening.end():
        raise RuntimeError("servers_manager_shell_template_invalid")

    css = style.group(1) if style else ""
    # client_base.html owns the palette, page frame, typography, controls and
    # responsive shell. Keep only inventory-specific presentation rules here.
    for selector in (r":root", r"html\[data-theme=light\]", r"\*", r"body", r"main"):
        css = re.sub(selector + r"\s*\{[^{}]*\}", "", css, flags=re.IGNORECASE)
    body = source[opening.end():closing]
    return (
        "{% extends 'client_base.html' %}"
        "{% block title %}{{ title }}{% endblock %}"
        "{% block content %}<style>" + css + "</style>" + body + _LANGUAGE_PREFERENCE_BRIDGE + "{% endblock %}"
    )


def _render_shell(source, **values):
    """Render plugin content inside the official host shell and its navigation."""
    values.setdefault("csrf", current_app.extensions["47flare.csrf"].token())
    return render_template_string(_shell_template(source), **values)


_LANGUAGE_PREFERENCE_BRIDGE = r'''<script src="{{ url_for('servers_manager.language_bridge_asset') }}" data-rendered-language="{{ lang|default('pt') }}" defer></script>'''


_PAGE = r"""<!doctype html><html lang="{{ lang }}"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }}</title>
<script src="/dashboard/preferences.js" defer></script>
<style>
:root{font:16px system-ui,sans-serif;color-scheme:dark;--bg:#071210;--text:#eff6f4;--muted:#a8bbb7;--line:#29453e;--panel:#13221e;--accent:#8bded2}
html[data-theme=light]{color-scheme:light;--bg:#f2f7f5;--text:#132c27;--muted:#526e67;--line:#b4cbc4;--panel:#fff;--accent:#087e76}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text)}main{max-width:1050px;margin:2rem auto;padding:0 1rem}
a{color:var(--accent)}.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1rem;margin:1rem 0}
label{display:block;margin:.7rem 0 .25rem}input,textarea,select{width:100%;padding:.65rem;border-radius:6px;border:1px solid var(--line);background:var(--bg);color:var(--text)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,230px),1fr));gap:.7rem}button,.button{display:inline-block;padding:.5rem .8rem;border:0;border-radius:6px;background:var(--accent);color:#06251f;font-weight:650;text-decoration:none;cursor:pointer;margin-top:.55rem}.server-form{max-width:860px;padding-bottom:5rem;margin-bottom:8rem;scroll-margin-bottom:7rem}.server-form fieldset{min-width:0;border:1px solid var(--line);border-radius:10px;padding:.7rem .9rem;margin:.75rem 0}.server-form legend{padding:0 .35rem;font-weight:700}.server-form label{margin:.4rem 0 .2rem}.server-form input,.server-form textarea,.server-form select{max-width:100%;padding:.52rem}.server-form textarea{min-height:5rem}.server-form .hint{display:block;color:var(--muted);font-size:.9rem;margin-top:.25rem}.server-form .compact-actions{position:relative;z-index:1}.server-form details{margin:.6rem 0}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:.65rem;border-bottom:1px solid var(--line);vertical-align:top}.muted{color:var(--muted)}.error{color:#ff8a80}.ok{color:#49b79b}html[data-theme=light] .error{color:#aa2118}html[data-theme=light] .ok{color:#176d57}
@media(max-width:650px){table,tbody,tr,td{display:block}thead{display:none}td{border:0;padding:.3rem}.row{border-bottom:1px solid #344253;padding:.6rem 0}}
</style><main><h1>{{ title }}</h1>
{% if message %}<p class="{{ 'error' if error else 'ok' }}" role="status">{{ message }}</p>{% endif %}
{% if mode == 'list' %}<p class="muted">{{ subtitle }}</p><nav aria-label="{{ 'Inventário' if lang=='pt' else 'Inventory' }}"><a class="button" href="{{ url_for('servers_manager.new_server') }}">{{ add_label }}</a> <a class="button" href="{{ url_for('servers_manager.instance_index') }}">{{ 'Instâncias VM e containers' if lang == 'pt' else 'VMs and containers' }}</a> <a class="button" href="{{ url_for('servers_manager.hosting_index') }}">{{ 'Alojamentos' if lang == 'pt' else 'Hosting' }}</a> <a class="button" href="{{ url_for('servers_manager.site_index') }}">{{ 'Sites' if lang == 'pt' else 'Sites' }}</a> <a class="button" href="{{ url_for('servers_manager.directory_index') }}">{{ 'Diretórios' if lang == 'pt' else 'Directories' }}</a> <a class="button" href="{{ url_for('servers_manager.database_service_index') }}">{{ 'Serviços de bases de dados' if lang == 'pt' else 'Database services' }}</a> <a class="button" href="{{ url_for('servers_manager.database_index') }}">{{ 'Bases de dados' if lang == 'pt' else 'Databases' }}</a></nav>
<div class="grid">{% for label,value in summary %}<section class="card"><strong>{{ label }}</strong><p>{{ value }}</p></section>{% endfor %}</div>
<form class="card grid" method="get"><div><label for="q">{{ 'Pesquisar' if lang=='pt' else 'Search' }}</label><input id="q" name="q" value="{{ filters.q }}"></div><div><label for="status">{{ 'Estado' if lang=='pt' else 'Status' }}</label><select id="status" name="status"><option value="">{{ 'Todos' if lang=='pt' else 'All' }}</option>{% for v in ('active','inactive','archived') %}<option value="{{ v }}" {% if filters.status==v %}selected{% endif %}>{{ v }}</option>{% endfor %}</select></div><div><label for="environment">{{ 'Ambiente' if lang=='pt' else 'Environment' }}</label><select id="environment" name="environment"><option value="">{{ 'Todos' if lang=='pt' else 'All' }}</option>{% for v in ('production','staging','development') %}<option value="{{ v }}" {% if filters.environment==v %}selected{% endif %}>{{ v }}</option>{% endfor %}</select></div><div><label for="account_id">{{ 'Conta associada' if lang=='pt' else 'Associated account' }}</label><select id="account_id" name="account_id"><option value="">{{ 'Todas' if lang=='pt' else 'All' }}</option>{% for a in accounts %}<option value="{{ a.id }}" {% if filters.account_id==a.id %}selected{% endif %}>{{ a.name }} ({{ a.id }})</option>{% endfor %}</select></div><div><label for="type">{{ 'Classificação legada' if lang=='pt' else 'Legacy classification' }}</label><select id="type" name="type"><option value="">{{ 'Todas' if lang=='pt' else 'All' }}</option>{% for type_value in filter_types %}<option value="{{ type_value }}" {% if filters.type==type_value %}selected{% endif %}>{{ type_value }}</option>{% endfor %}</select></div><button>{{ 'Filtrar' if lang=='pt' else 'Filter' }}</button></form>
{% if rows %}<div class="card"><table><thead><tr>{% for head in headers %}<th>{{ head }}</th>{% endfor %}</tr></thead><tbody>
{% for row in rows %}<tr><td><a href="{{ url_for('servers_manager.detail', server_id=row.id) }}">{{ row.name }}</a></td><td><code>{{ row.id }}</code></td><td>{{ row.environment }}</td><td>{{ row.status }}</td><td>{{ row.host or '—' }}</td><td>{{ row.accounts_display }}</td><td>{{ row.registry_sync }}</td></tr>{% endfor %}</tbody></table></div>{% else %}<p class="card">{{ empty }}</p>{% endif %}
{% elif mode == 'form' %}<p><a href="{{ url_for('servers_manager.index') }}">{{ back }}</a></p><form class="card server-form" method="post" action="{{ action }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}">
<fieldset><legend>{{ 'Identificação' if lang=='pt' else 'Identification' }}</legend><div class="grid"><div><label for="name">{{ labels.name }}</label><input id="name" name="name" required maxlength="120" value="{{ server.name if server else '' }}"></div>
<div><label for="hostname">{{ 'Domínio ou hostname' if lang=='pt' else 'Domain or hostname' }}</label><input id="hostname" name="hostname" maxlength="253" autocomplete="off" placeholder="node.example.test" value="{{ server.hostname or '' if server else '' }}"></div>
<div><label for="ip_address">{{ labels.ip }}</label><input id="ip_address" name="ip_address" maxlength="45" inputmode="url" placeholder="192.0.2.10 ou 2001:db8::10" value="{{ server.ip_address or '' if server else '' }}"></div></div>
<label for="description">{{ labels.description }}</label><textarea id="description" name="description" maxlength="1000">{{ server.description if server else '' }}</textarea></fieldset>
<fieldset><legend>{{ 'Conectividade' if lang=='pt' else 'Connectivity' }}</legend><div class="grid"><div><label for="management_protocol">{{ labels.protocol }}</label><select id="management_protocol" name="management_protocol"><option value="ssh" {% if not server or server.management_protocol=='ssh' %}selected{% endif %}>SSH — {{ 'perfil guardado, operação indisponível' if lang=='pt' else 'saved profile, operation unavailable' }}</option>{% if server and server.management_protocol and server.management_protocol!='ssh' %}<option value="{{ server.management_protocol }}" selected>{{ 'Valor legado (não suportado): ' if lang=='pt' else 'Legacy value (unsupported): ' }}{{ server.management_protocol }}</option>{% endif %}</select><small class="hint">{{ 'O inventário pode guardar o perfil SSH; o host não disponibiliza um executor de ligação para este plugin.' if lang=='pt' else 'The inventory can store an SSH profile; the host does not provide a connection executor to this plugin.' }}</small></div>
<div><label for="port_preset">{{ 'Porta guardada' if lang=='pt' else 'Saved port' }}</label><select id="port_preset" name="port_preset"><option value="">{{ 'Porta personalizada' if lang=='pt' else 'Custom port' }}</option>{% for preset in port_presets %}<option value="{{ preset.id }}" {% if server and server.management_port==preset.port %}selected{% elif not server and preset.name=='SSH' %}selected{% endif %}>{{ preset.name }} · {{ preset.port }}</option>{% endfor %}</select></div><div><label for="management_port">{{ labels.port }}</label><input id="management_port" name="management_port" type="number" min="1" max="65535" value="{{ server.management_port or 22 if server else 22 }}"><small class="hint">{{ 'Porta predefinida: 22. Porta guardada selecionada acima; pode introduzir uma porta personalizada.' if lang=='pt' else 'Default port: 22. Select a saved port above or enter a custom port.' }}</small></div>
<div><label>{{ 'Transporte de rede' if lang=='pt' else 'Network transport' }}</label><span class="hint">{{ 'Não há catálogo de túneis WireGuard autorizado disponível; nenhuma ligação é executada.' if lang=='pt' else 'No authorized WireGuard tunnel catalog is available; no connection is executed.' }}</span></div></div><p class="hint" role="note">{{ 'A resolução A/AAAA e o teste de ligação ficam indisponíveis até o host fornecer adaptadores aprovados. Nenhum endereço será contactado ao guardar.' if lang=='pt' else 'A/AAAA resolution and connection tests are unavailable until the host provides approved adapters. Saving does not contact any address.' }}</p></fieldset>
<fieldset><legend>{{ 'Sistema' if lang=='pt' else 'System' }}</legend><div class="grid"><div><label for="operating_system">{{ labels.os }}</label><select id="operating_system" name="operating_system"><option value="" {% if not server or not server.operating_system %}selected{% endif %}>{{ 'Por detetar' if lang=='pt' else 'Undetected' }}</option>{% for os_value in ('Linux','Windows','FreeBSD','Other') %}<option value="{{ os_value }}" {% if server and server.operating_system==os_value %}selected{% endif %}>{{ ('Outro' if lang=='pt' else 'Other') if os_value=='Other' else os_value }}</option>{% endfor %}{% if server and server.operating_system and server.operating_system not in ('Linux','Windows','FreeBSD','Other') %}<option value="{{ server.operating_system }}" selected>{{ server.operating_system }} ({{ 'atual' if lang=='pt' else 'current' }})</option>{% endif %}</select><small class="hint">{{ 'Opcional. A deteção automática não está disponível sem executor autorizado.' if lang=='pt' else 'Optional. Automatic detection is unavailable without an authorized executor.' }}</small></div><div><label for="environment">{{ labels.environment }}</label><select id="environment" name="environment">{% for value,label in environments %}<option value="{{ value }}" {% if server and server.environment==value %}selected{% endif %}>{{ label }}</option>{% endfor %}</select></div><div><label for="status">{{ labels.status }}</label><select id="status" name="status">{% for value,label in statuses %}<option value="{{ value }}" {% if server and server.status==value %}selected{% endif %}>{{ label }}</option>{% endfor %}</select></div></div>
<details><summary>{{ 'Classificação legada (opcional)' if lang=='pt' else 'Legacy classification (optional)' }}</summary><label for="server_type">{{ labels.type }}</label><select id="server_type" name="server_type">{% for value,label in types %}<option value="{{ value }}" {% if server and server.server_type==value or not server and value=='unclassified' %}selected{% endif %}>{{ label }}</option>{% endfor %}</select></details></fieldset>
<fieldset><legend>{{ 'Autenticação' if lang=='pt' else 'Authentication' }}</legend><p class="hint">{{ 'O SDK atual não oferece armazenamento de credenciais por servidor. Chaves privadas/passphrases não são aceites nem guardadas.' if lang=='pt' else 'The current SDK has no per-server credential storage. Private keys/passphrases are not accepted or stored.' }}</p><p><strong>{{ 'Fingerprint SSH existente' if lang=='pt' else 'Existing SSH fingerprint' }}:</strong> {{ server.ssh_fingerprint if server and server.ssh_fingerprint else '—' }}<small class="hint">{{ 'Campo legado; não é validado como fingerprint da host key nem como chave de cliente.' if lang=='pt' else 'Legacy field; not validated as a host key or client key fingerprint.' }}</small></p></fieldset>
<fieldset><legend>{{ labels.accounts }}</legend><select id="account_ids" name="account_ids" multiple size="5">{% for account in available_accounts %}<option value="{{ account.id }}" {% if account.id in selected_accounts %}selected{% endif %}>{{ account.name }} ({{ account.id }})</option>{% endfor %}</select><small class="hint">{{ labels.account_hint }}</small></fieldset>
<div class="compact-actions"><button type="submit">{{ labels.save }}</button></div></form><details class="card"><summary>{{ 'Guardar uma porta predefinida com nome' if lang=='pt' else 'Save a named default port' }}</summary><p class="hint">{{ 'Catálogo global apenas para Superadmin. Não altera configurações de rede.' if lang=='pt' else 'Global Superadmin-only catalog. This does not change network configuration.' }}</p><form method="post" action="{{ url_for('servers_manager.add_port_preset') }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}"><label for="preset_name">{{ 'Nome' if lang=='pt' else 'Name' }}</label><input id="preset_name" name="name" maxlength="40" required><label for="preset_port">{{ labels.port }}</label><input id="preset_port" name="port" type="number" min="1" max="65535" required><button>{{ 'Guardar porta' if lang=='pt' else 'Save port' }}</button></form></details>
{% elif mode == 'detail' %}<p><a href="{{ url_for('servers_manager.index') }}">{{ back }}</a></p><section class="card"><p>{{ server.description or '—' }}</p><dl>{% for key,value in detail.items() %}<dt>{{ key }}</dt><dd>{{ value if value else '—' }}</dd>{% endfor %}</dl>{% if account_links %}<h2>{{ 'Clientes / contas Atlas' if lang=='pt' else 'Customers / Atlas accounts' }}</h2><ul>{% for account in account_links %}<li><a href="{{ account.url }}">{{ account.name }}</a> — {{ 'ID da conta Atlas' if lang=='pt' else 'Atlas account ID' }}: <code>{{ account.id }}</code></li>{% endfor %}</ul><small>{{ 'O ID local do plugin e o ID Registry são distintos; a ficha do Core apresenta o estado efetivo do recurso.' if lang=='pt' else 'The plugin local ID and Registry ID are distinct; the Core account page shows the resource effective status.' }}</small>{% endif %}{% if children %}<h2>{{ 'Recursos dependentes' if lang=='pt' else 'Dependent resources' }}</h2><ul>{% for child in children %}<li><a href="{{ child.url }}">{{ child.name }}</a></li>{% endfor %}</ul>{% endif %}<p>{{ labels.accounts }}: {{ accounts|join(', ') if accounts else '—' }}</p><p>{{ labels.registry }}: {{ server.registry_sync }}</p><a class="button" href="{{ url_for('servers_manager.edit', server_id=server.id) }}">{{ labels.edit }}</a>
{% if server.status != 'archived' %}<form method="post" action="{{ url_for('servers_manager.archive', server_id=server.id) }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}"><button type="submit">{{ labels.archive }}</button></form>{% endif %}</section>{{ registry_status_panel or '' }}{% endif %}</main></html>"""

_INSTANCE_PAGE = r"""<!doctype html><html lang="{{ lang }}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }}</title><script src="/dashboard/preferences.js" defer></script><style>:root{font:16px system-ui;color-scheme:dark;--bg:#071210;--text:#eff6f4;--line:#29453e;--panel:#13221e;--accent:#8bded2}html[data-theme=light]{color-scheme:light;--bg:#f2f7f5;--text:#132c27;--line:#b4cbc4;--panel:#fff;--accent:#087e76}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text)}main{max-width:1050px;margin:2rem auto;padding:0 1rem}a{color:var(--accent)}.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1rem;margin:1rem 0}label{display:block;margin:.7rem 0 .25rem}input,textarea,select{width:100%;padding:.65rem;border-radius:6px;border:1px solid var(--line);background:var(--bg);color:var(--text)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.7rem}button,.button{display:inline-block;padding:.65rem 1rem;border:0;border-radius:6px;background:var(--accent);color:#06251f;font-weight:650;text-decoration:none;cursor:pointer;margin-top:.8rem}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:.65rem;border-bottom:1px solid var(--line)}@media(max-width:650px){table,tbody,tr,td{display:block}thead{display:none}td{border:0;padding:.3rem}.row{border-bottom:1px solid var(--line);padding:.6rem 0}}</style><main><p><a href="{{ url_for('servers_manager.index') }}">{{ back_servers }}</a> · <a href="{{ url_for('servers_manager.hosting_index') }}">{{ 'Alojamentos' if lang=='pt' else 'Hosting' }}</a> · <a href="{{ url_for('servers_manager.site_index') }}">Sites</a> · <a href="{{ url_for('servers_manager.directory_index') }}">{{ 'Diretórios' if lang=='pt' else 'Directories' }}</a></p><h1>{{ title }}</h1>{% if message %}<p role="status">{{ message }}</p>{% endif %}
{% if mode=='list' %}<a class="button" href="{{ url_for('servers_manager.instance_new', kind='virtual_machine') }}">{{ add_vm }}</a> <a class="button" href="{{ url_for('servers_manager.instance_new', kind='container') }}">{{ add_container }}</a> <a class="button" href="{{ url_for('servers_manager.directory_index') }}">{{ 'Diretórios' if lang=='pt' else 'Directories' }}</a><form class="card grid" method="get"><input name="q" aria-label="Search" placeholder="{{ 'Pesquisar' if lang=='pt' else 'Search' }}" value="{{ filters.q }}"><select name="status"><option value="">{{ 'Todos os estados' if lang=='pt' else 'All statuses' }}</option>{% for v in ('active','inactive','archived') %}<option value="{{ v }}" {% if filters.status==v %}selected{% endif %}>{{ v }}</option>{% endfor %}</select><select name="environment"><option value="">{{ 'Todos os ambientes' if lang=='pt' else 'All environments' }}</option>{% for v in ('production','staging','development') %}<option value="{{ v }}" {% if filters.environment==v %}selected{% endif %}>{{ v }}</option>{% endfor %}</select><select name="account_id"><option value="">{{ 'Todas as contas' if lang=='pt' else 'All accounts' }}</option>{% for a in accounts %}<option value="{{ a.id }}" {% if filters.account_id==a.id %}selected{% endif %}>{{ a.name }}</option>{% endfor %}</select><select name="type" aria-label="{{ 'Tipo' if lang=='pt' else 'Type' }}"><option value="">{{ 'Todos os tipos' if lang=='pt' else 'All types' }}</option>{% for type_value in filter_types %}<option value="{{ type_value }}" {% if filters.type==type_value %}selected{% endif %}>{{ type_value }}</option>{% endfor %}</select><input name="host" aria-label="Host" placeholder="{{ 'Anfitriao' if lang=='pt' else 'Host' }}" value="{{ filters.host }}"><button>{{ 'Filtrar' if lang=='pt' else 'Filter' }}</button></form><h2>{{ hierarchy_label }}</h2>{% if rows %}<div class="card"><table><thead><tr><th>{{ name_label }}</th><th>{{ kind_label }}</th><th>{{ path_label }}</th><th>{{ accounts_label }}</th><th>{{ status_label }}</th><th>{{ registry_label }}</th></tr></thead><tbody>{% for row in rows %}<tr><td><a href="{{ url_for('servers_manager.instance_detail', instance_id=row.id) }}">{{ row.name }}</a></td><td>{{ row.kind_label }}</td><td>{{ row.hierarchy_path }}</td><td>{{ row.accounts|join(', ') }}</td><td>{{ row.status }}</td><td>{{ row.registry_sync }}</td></tr>{% endfor %}</tbody></table></div>{% else %}<p class="card">{{ empty }}</p>{% endif %}
{% elif mode=='form' %}<form class="card" method="post" action="{{ action }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}"><div class="grid"><div><label>{{ name_label }}</label><input name="name" required maxlength="120" value="{{ instance.name if instance else '' }}"></div><div><label>{{ status_label }}</label><select name="status">{% for value in ('active','inactive','archived') %}<option value="{{ value }}" {% if instance and instance.status==value or not instance and value=='active' %}selected{% endif %}>{{ value }}</option>{% endfor %}</select></div><div><label>{{ environment_label }}</label><select name="environment">{% for value in ('production','staging','development') %}<option value="{{ value }}" {% if instance and instance.environment==value or not instance and value=='development' %}selected{% endif %}>{{ value }}</option>{% endfor %}</select></div><div><label>{{ host_label }}</label><select name="host_ref" required>{% for host in hosts %}<option value="{{ host.kind }}:{{ host.id }}" {% if instance and instance.host_kind==host.kind and instance.host_id==host.id or not instance and loop.first %}selected{% endif %}>{{ host.name }} ({{ host.kind }})</option>{% endfor %}</select></div><div><label>{{ os_label }}</label><input name="operating_system" maxlength="100" value="{{ instance.operating_system if instance else '' }}"></div><div><label>{{ technology_label }}</label><input name="virtualization_technology" maxlength="100" value="{{ instance.virtualization_technology if instance else '' }}"></div><div><label>{{ external_label }}</label><input name="external_id" maxlength="255" value="{{ instance.external_id if instance else '' }}"></div></div><label>{{ description_label }}</label><textarea name="description" maxlength="1000">{{ instance.description if instance else '' }}</textarea><label>{{ accounts_label }}</label><select name="account_ids" multiple size="8">{% for account in available_accounts %}<option value="{{ account.id }}" {% if instance and account.id in instance.accounts %}selected{% endif %}>{{ account.name }} ({{ account.id }})</option>{% endfor %}</select><button>{{ save_label }}</button></form>
{% elif mode=='detail' %}<section class="card"><h2>{{ instance.name }}</h2><dl>{% for label,value in details %}<dt>{{ label }}</dt><dd>{% if label in ('Host','Anfitrião') and host_url %}<a href="{{ host_url }}">{{ value }}</a>{% else %}{{ value or '—' }}{% endif %}</dd>{% endfor %}</dl>{% if children %}<h3>{{ 'Recursos dependentes' if lang=='pt' else 'Dependent resources' }}</h3><ul>{% for child in children %}<li><a href="{{ child.url }}">{{ child.name }}</a></li>{% endfor %}</ul>{% endif %}<a class="button" href="{{ url_for('servers_manager.instance_edit', instance_id=instance.id) }}">{{ edit_label }}</a>{% if instance.status!='archived' %}<form method="post" action="{{ url_for('servers_manager.instance_archive', instance_id=instance.id) }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}"><button>{{ archive_label }}</button></form>{% endif %}</section>{{ registry_status_panel or '' }}{% endif %}</main></html>"""

_LOGICAL_PAGE = r"""<!doctype html><html lang="{{ lang }}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }}</title><script src="/dashboard/preferences.js" defer></script><style>:root{font:16px system-ui;color-scheme:dark;--bg:#071210;--text:#eff6f4;--line:#29453e;--panel:#13221e;--accent:#8bded2}html[data-theme=light]{color-scheme:light;--bg:#f2f7f5;--text:#132c27;--line:#b4cbc4;--panel:#fff;--accent:#087e76}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text)}main{max-width:1050px;margin:2rem auto;padding:0 1rem}a{color:var(--accent)}.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1rem;margin:1rem 0}label{display:block;margin:.7rem 0 .25rem}input,textarea,select{width:100%;padding:.65rem;border-radius:6px;border:1px solid var(--line);background:var(--bg);color:var(--text)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.7rem}button,.button{display:inline-block;padding:.65rem 1rem;border:0;border-radius:6px;background:var(--accent);color:#06251f;font-weight:650;text-decoration:none;cursor:pointer;margin-top:.8rem}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:.65rem;border-bottom:1px solid var(--line)}@media(max-width:650px){table,tbody,tr,td{display:block}thead{display:none}td{border:0;padding:.3rem}.row{border-bottom:1px solid var(--line);padding:.6rem 0}}</style><main><p><a href="{{ url_for('servers_manager.index') }}">{{ back_servers }}</a> · <a href="{{ url_for('servers_manager.instance_index') }}">{{ 'Instâncias' if lang=='pt' else 'Instances' }}</a> · <a href="{{ url_for('servers_manager.hosting_index') }}">{{ 'Alojamentos' if lang=='pt' else 'Hosting' }}</a> · <a href="{{ url_for('servers_manager.site_index') }}">Sites</a> · <a href="{{ url_for('servers_manager.directory_index') }}">{{ 'Diretórios' if lang=='pt' else 'Directories' }}</a></p><h1>{{ title }}</h1>{% if message %}<p role="status">{{ message }}</p>{% endif %}
{% if mode=='list' %}<a class="button" href="{{ new_url }}">{{ add_label }}</a><form class="card grid" method="get"><input name="q" aria-label="Search" placeholder="{{ 'Pesquisar' if lang=='pt' else 'Search' }}" value="{{ filters.q }}"><select name="status"><option value="">{{ 'Todos os estados' if lang=='pt' else 'All statuses' }}</option>{% for v in ('active','inactive','archived') %}<option value="{{ v }}" {% if filters.status==v %}selected{% endif %}>{{ v }}</option>{% endfor %}</select><select name="environment"><option value="">{{ 'Todos os ambientes' if lang=='pt' else 'All environments' }}</option>{% for v in ('production','staging','development') %}<option value="{{ v }}" {% if filters.environment==v %}selected{% endif %}>{{ v }}</option>{% endfor %}</select><select name="account_id"><option value="">{{ 'Todas as contas' if lang=='pt' else 'All accounts' }}</option>{% for a in accounts %}<option value="{{ a.id }}" {% if filters.account_id==a.id %}selected{% endif %}>{{ a.name }}</option>{% endfor %}</select><select name="type" aria-label="{{ 'Tipo' if lang=='pt' else 'Type' }}"><option value="">{{ 'Todos os tipos' if lang=='pt' else 'All types' }}</option>{% for type_value in filter_types %}<option value="{{ type_value }}" {% if filters.type==type_value %}selected{% endif %}>{{ type_value }}</option>{% endfor %}</select>{% if kind=='hosting' %}<select name="host_ref" aria-label="{{ 'Servidor anfitrião' if lang=='pt' else 'Host server' }}"><option value="">{{ 'Todos os anfitriões' if lang=='pt' else 'All hosts' }}</option>{% for host in host_options %}<option value="{{ host.kind }}:{{ host.id }}" {% if filters.host_ref==host.kind ~ ':' ~ host.id %}selected{% endif %}>{{ host.name }} ({{ host.kind }})</option>{% endfor %}</select>{% else %}<input name="host" aria-label="Host" placeholder="{{ 'Anfitrião' if lang=='pt' else 'Host' }}" value="{{ filters.host }}">{% endif %}<button>{{ 'Filtrar' if lang=='pt' else 'Filter' }}</button></form>{% if rows %}<div class="card"><table><thead><tr>{% for header in headers %}<th>{{ header }}</th>{% endfor %}</tr></thead><tbody>{% for row in rows %}<tr><td><a href="{{ row.url }}">{{ row.name }}</a></td><td><code>{{ row.id }}</code></td><td>{{ row.category }}</td><td>{{ row.parent_name }}</td><td>{{ row.accounts_display|default(row.accounts|join(', ')) }}</td><td>{{ row.status }}</td><td>{{ row.registry_sync }}</td></tr>{% endfor %}</tbody></table></div>{% else %}<p class="card">{{ empty }}</p>{% endif %}
{% elif mode=='form' %}<form class="card" method="post" action="{{ action }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}"><div class="grid"><div><label>{{ name_label }}</label><input name="name" maxlength="120" required value="{{ item.name if item else '' }}"></div><div><label>{{ status_label }}</label><select name="status">{% for v in ('active','inactive','archived') %}<option value="{{ v }}" {% if item and item.status==v or not item and v=='active' %}selected{% endif %}>{{ v }}</option>{% endfor %}</select></div><div><label>{{ environment_label }}</label><select name="environment">{% for v in ('production','staging','development') %}<option value="{{ v }}" {% if item and item.environment==v or not item and v=='development' %}selected{% endif %}>{{ v }}</option>{% endfor %}</select></div>{% if kind=='hosting' %}<div><label>{{ type_label }}</label><input name="hosting_type" maxlength="80" required value="{{ item.hosting_type if item else '' }}"></div><div><label>{{ host_label }}</label><select name="host_ref" required>{% for host in hosts %}<option value="{{ host.kind }}:{{ host.id }}" {% if item and item.host_kind==host.kind and item.host_id==host.id or not item and loop.first %}selected{% endif %}>{{ host.name }} ({{ host.kind }})</option>{% endfor %}</select></div>{% else %}<div><label>{{ type_label }}</label><input name="application_type" maxlength="80" value="{{ item.application_type if item else '' }}"></div><div><label>{{ parent_label }}</label><select name="hosting_id" required>{% for hosting in hostings %}<option value="{{ hosting.id }}" {% if item and item.hosting_id==hosting.id or not item and loop.first %}selected{% endif %}>{{ hosting.name }} ({{ hosting.host_name }})</option>{% endfor %}</select></div>{% endif %}</div><label>{{ description_label }}</label><textarea name="description" maxlength="1000">{{ item.description if item else '' }}</textarea><label>{{ accounts_label }}</label><select name="account_ids" multiple size="8">{% for account in available_accounts %}<option value="{{ account.id }}" {% if item and account.id in item.accounts %}selected{% endif %}>{{ account.name }} ({{ account.id }})</option>{% endfor %}</select><small>{{ account_hint }}</small><button>{{ save_label }}</button></form>
{% elif mode=='detail' %}<section class="card"><h2>{{ item.name }}</h2><dl>{% for label,value in details %}<dt>{{ label }}</dt><dd>{% if label in ('Anfitrião','Host') and host_url %}<a href="{{ host_url }}">{{ value }}</a>{% else %}{{ value or '—' }}{% endif %}</dd>{% endfor %}</dl>{% if account_links %}<h3>{{ 'Clientes / contas Atlas' if lang=='pt' else 'Customers / Atlas accounts' }}</h3><ul>{% for account in account_links %}<li><a href="{{ account.url }}">{{ account.name }}</a> — {{ 'ID da conta Atlas' if lang=='pt' else 'Atlas account ID' }}: <code>{{ account.id }}</code></li>{% endfor %}</ul><small>{{ 'Os IDs Registry abaixo são os últimos conhecidos pelo plugin; a ficha do Core apresenta o estado efetivo dos recursos.' if lang=='pt' else 'The Registry IDs below are the latest known to the plugin; the Core account page shows the resources effective status.' }}</small>{% endif %}{% if kind=='hosting' %}<section class="card"><h3>{{ 'Medição de armazenamento' if lang=='pt' else 'Storage measurement' }}</h3><p>{{ 'A unidade medida é o alojamento completo; os sites não são contabilizados novamente. Resultados incompletos permanecem desconhecidos.' if lang=='pt' else 'The complete hosting is the measurement unit; sites are not counted again. Incomplete results remain unknown.' }}</p>{% if storage_message %}<p role="status">{{ storage_message }}</p>{% endif %}{% if storage_port_available %}<form method="post" action="{{ storage_action }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}"><button>{{ 'Medir agora' if lang=='pt' else 'Measure now' }}</button></form>{% else %}<p role="status">{{ 'Porta Core de medição indisponível ou ainda não aprovada pelo host.' if lang=='pt' else 'Core measurement port is unavailable or has not been host-approved.' }}</p>{% endif %}</section>{% endif %}<a class="button" href="{{ edit_url }}">{{ edit_label }}</a>{% if item.status!='archived' %}<form method="post" action="{{ archive_url }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}"><button>{{ archive_label }}</button></form>{% endif %}{% if children %}<h3>{{ children_label }}</h3><ul>{% for child in children %}<li><a href="{{ child.url if child.url is defined else url_for('servers_manager.site_detail', site_id=child.id) }}">{{ child.name }}</a> — {{ child.accounts|join(', ') if child.accounts is defined else child.extra }}</li>{% endfor %}</ul>{% endif %}</section>{{ registry_status_panel or '' }}{% endif %}</main></html>"""

_DIRECTORY_PAGE = r"""<!doctype html><html lang="{{ lang }}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }}</title><script src="/dashboard/preferences.js" defer></script><style>:root{font:16px system-ui;color-scheme:dark;--bg:#071210;--text:#eff6f4;--line:#29453e;--panel:#13221e;--accent:#8bded2}html[data-theme=light]{color-scheme:light;--bg:#f2f7f5;--text:#132c27;--line:#b4cbc4;--panel:#fff;--accent:#087e76}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text)}main{max-width:1050px;margin:2rem auto;padding:0 1rem}a{color:var(--accent)}.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1rem;margin:1rem 0}label{display:block;margin:.7rem 0 .25rem}input,textarea,select{width:100%;padding:.65rem;border-radius:6px;border:1px solid var(--line);background:var(--bg);color:var(--text)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.7rem}button,.button{display:inline-block;padding:.65rem 1rem;border:0;border-radius:6px;background:var(--accent);color:#06251f;font-weight:650;text-decoration:none;cursor:pointer;margin-top:.8rem}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:.65rem;border-bottom:1px solid var(--line)}@media(max-width:650px){table,tbody,tr,td{display:block}thead{display:none}td{border:0;padding:.3rem}.row{border-bottom:1px solid var(--line);padding:.6rem 0}}</style><main><p><a href="{{ url_for('servers_manager.index') }}">{{ 'Servidores' if lang=='pt' else 'Servers' }}</a> · <a href="{{ url_for('servers_manager.instance_index') }}">{{ 'Instâncias' if lang=='pt' else 'Instances' }}</a> · <a href="{{ url_for('servers_manager.hosting_index') }}">{{ 'Alojamentos' if lang=='pt' else 'Hosting' }}</a> · <a href="{{ url_for('servers_manager.site_index') }}">Sites</a> · <a href="{{ url_for('servers_manager.directory_index') }}">{{ 'Diretórios' if lang=='pt' else 'Directories' }}</a></p><h1>{{ title }}</h1>{% if mode=='list' %}<p>{{ 'Os caminhos são metadados privados do inventário e não são publicados no Registry.' if lang=='pt' else 'Paths are private inventory metadata and are not published to the Registry.' }}</p><a class="button" href="{{ url_for('servers_manager.directory_new') }}">{{ 'Registar diretório' if lang=='pt' else 'Register directory' }}</a><form class="card grid" method="get"><input name="q" aria-label="Search" placeholder="{{ 'Pesquisar' if lang=='pt' else 'Search' }}" value="{{ filters.q }}"><select name="status"><option value="">{{ 'Todos os estados' if lang=='pt' else 'All statuses' }}</option>{% for v in ('active','inactive','archived') %}<option value="{{ v }}" {% if filters.status==v %}selected{% endif %}>{{ v }}</option>{% endfor %}</select><select name="environment"><option value="">{{ 'Todos os ambientes' if lang=='pt' else 'All environments' }}</option>{% for v in ('production','staging','development') %}<option value="{{ v }}" {% if filters.environment==v %}selected{% endif %}>{{ v }}</option>{% endfor %}</select><select name="account_id"><option value="">{{ 'Todas as contas' if lang=='pt' else 'All accounts' }}</option>{% for a in accounts %}<option value="{{ a.id }}" {% if filters.account_id==a.id %}selected{% endif %}>{{ a.name }}</option>{% endfor %}</select><select name="type" aria-label="{{ 'Tipo' if lang=='pt' else 'Type' }}"><option value="">{{ 'Todos os tipos' if lang=='pt' else 'All types' }}</option>{% for type_value in filter_types %}<option value="{{ type_value }}" {% if filters.type==type_value %}selected{% endif %}>{{ type_value }}</option>{% endfor %}</select><input name="host" aria-label="Host" placeholder="{{ 'Anfitriao' if lang=='pt' else 'Host' }}" value="{{ filters.host }}"><button>{{ 'Filtrar' if lang=='pt' else 'Filter' }}</button></form>{% if rows %}<div class="card"><table><thead><tr><th>{{ 'Nome' if lang=='pt' else 'Name' }}</th><th>{{ 'Tipo' if lang=='pt' else 'Type' }}</th><th>{{ 'Caminho (privado)' if lang=='pt' else 'Path (private)' }}</th><th>{{ 'Anfitrião' if lang=='pt' else 'Host' }}</th><th>{{ 'Sites / raiz documental' if lang=='pt' else 'Sites / document root' }}</th><th>{{ 'Estado Registry' if lang=='pt' else 'Registry status' }}</th></tr></thead><tbody>{% for row in rows %}<tr><td><a href="{{ url_for('servers_manager.directory_detail', directory_key=row.id) }}">{{ row.name }}</a></td><td>{{ row.directory_type }}</td><td>{{ row.path }}</td><td>{{ row.host_name }} ({{ row.host_kind }})</td><td>{% for site in row.sites %}{{ site.name }}{% if site.is_document_root %} — {{ 'raiz documental' if lang=='pt' else 'document root' }}{% endif %}<br>{% endfor %}</td><td>{{ row.registry_sync }}</td></tr>{% endfor %}</tbody></table></div>{% else %}<p class="card">{{ 'Ainda não existem diretórios.' if lang=='pt' else 'No directories yet.' }}</p>{% endif %}{% elif mode=='form' %}<form class="card" method="post" action="{{ action }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}"><div class="grid"><div><label>{{ 'Nome' if lang=='pt' else 'Name' }}</label><input name="name" required maxlength="120" value="{{ item.name if item else '' }}"></div><div><label>{{ 'Tipo extensível (slug)' if lang=='pt' else 'Extensible type (slug)' }}</label><input name="directory_type" required maxlength="40" pattern="[a-z][a-z0-9_.-]{0,39}" placeholder="document_root" value="{{ item.directory_type if item else 'document_root' }}"></div><div><label>{{ 'Estado' if lang=='pt' else 'Status' }}</label><select name="status">{% for s in ('active','inactive','archived') %}<option value="{{ s }}" {% if item and item.status==s or not item and s=='active' %}selected{% endif %}>{{ s }}</option>{% endfor %}</select></div><div><label>{{ 'Ambiente' if lang=='pt' else 'Environment' }}</label><select name="environment">{% for s in ('production','staging','development') %}<option value="{{ s }}" {% if item and item.environment==s or not item and s=='development' %}selected{% endif %}>{{ s }}</option>{% endfor %}</select></div><div><label>{{ 'Caminho absoluto (privado)' if lang=='pt' else 'Absolute path (private)' }}</label><input name="path" required maxlength="2048" value="{{ item.path if item else '' }}"><small>{{ 'Não é consultado no sistema de ficheiros nem publicado no Registry.' if lang=='pt' else 'Not read from the filesystem or published to Registry.' }}</small></div><div><label>{{ 'Estilo do caminho' if lang=='pt' else 'Path style' }}</label><select name="path_style"><option value="" {% if not item %}selected{% endif %}>{{ 'Inferir automaticamente' if lang=='pt' else 'Auto-detect' }}</option><option value="posix" {% if item and item.path_style=='posix' %}selected{% endif %}>POSIX</option><option value="windows" {% if item and item.path_style=='windows' %}selected{% endif %}>Windows</option></select></div><div><label>{{ 'Anfitrião operacional direto' if lang=='pt' else 'Direct operational host' }}</label><select name="host_ref" required>{% for host in hosts %}<option value="{{ host.kind }}:{{ host.id }}" {% if item and item.host_kind==host.kind and item.host_id==host.id or not item and loop.first %}selected{% endif %}>{{ host.name }} ({{ host.kind }})</option>{% endfor %}</select></div><div><label>{{ 'Alojamento opcional' if lang=='pt' else 'Optional hosting' }}</label><select name="hosting_id"><option value="">—</option>{% for h in hostings %}<option value="{{ h.id }}" {% if item and item.hosting_id==h.id %}selected{% endif %}>{{ h.name }}</option>{% endfor %}</select></div></div><label>{{ 'Notas / descrição' if lang=='pt' else 'Notes / description' }}</label><textarea name="description" maxlength="1000">{{ item.description if item else '' }}</textarea><label>{{ 'Contas explicitamente associadas' if lang=='pt' else 'Explicitly associated accounts' }}</label><select name="account_ids" multiple size="7">{% for a in accounts %}<option value="{{ a.id }}" {% if item and a.id in item.accounts %}selected{% endif %}>{{ a.name }} ({{ a.id }})</option>{% endfor %}</select><label>{{ 'Sites associados (vários permitidos)' if lang=='pt' else 'Associated sites (multiple allowed)' }}</label><select name="site_ids" multiple size="7">{% for s in sites %}<option value="{{ s.id }}" {% if item and s.id in item.site_ids %}selected{% endif %}>{{ s.name }} ({{ s.id }})</option>{% endfor %}</select><label>{{ 'Sites cuja raiz documental é este diretório' if lang=='pt' else 'Sites using this directory as document root' }}</label><select name="document_root_site_ids" multiple size="5">{% for s in sites %}<option value="{{ s.id }}" {% if item and s.id in item.root_site_ids %}selected{% endif %}>{{ s.name }} ({{ s.id }})</option>{% endfor %}</select><button>{{ 'Guardar' if lang=='pt' else 'Save' }}</button></form>{% elif mode=='detail' %}<section class="card"><dl>{% for label,value in details %}<dt>{{ label }}</dt><dd>{% if label in ('Direct host','Anfitrião direto') and direct_host %}<a href="{{ direct_host.url }}">{{ value }}</a>{% elif label in ('Hosting','Alojamento') and hosting %}<a href="{{ hosting.url }}">{{ value }}</a>{% else %}{{ value or '—' }}{% endif %}</dd>{% endfor %}</dl><h2>{{ 'Sites / hierarquia' if lang=='pt' else 'Sites / hierarchy' }}</h2><ul>{% for s in related %}<li><a href="{{ s.url }}">{{ s.name }}</a>{% if s.extra %} — {{ 'raiz documental' if lang=='pt' else 'document root' }}{% endif %}</li>{% endfor %}</ul><a class="button" href="{{ url_for('servers_manager.directory_edit', directory_key=item.id) }}">{{ 'Editar' if lang=='pt' else 'Edit' }}</a>{% if item.status!='archived' %}<form method="post" action="{{ url_for('servers_manager.directory_archive', directory_key=item.id) }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}"><button>{{ 'Arquivar' if lang=='pt' else 'Archive' }}</button></form>{% endif %}</section>{{ registry_status_panel or '' }}{% endif %}</main></html>"""


_DATABASE_PAGE = r"""<!doctype html>
<html lang="{{ lang }}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ title }}</title><script src="/dashboard/preferences.js" defer></script>
<style>
:root{font:16px system-ui;color-scheme:dark;--bg:#071210;--text:#eff6f4;--line:#29453e;--panel:#13221e;--accent:#8bded2}
html[data-theme=light]{color-scheme:light;--bg:#f2f7f5;--text:#132c27;--line:#b4cbc4;--panel:#fff;--accent:#087e76}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text)}main{max-width:1050px;margin:2rem auto;padding:0 1rem}
a{color:var(--accent)}.muted{opacity:.78}.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1rem;margin:1rem 0}
label{display:block;margin:.7rem 0 .25rem}input,textarea,select{width:100%;padding:.65rem;border-radius:6px;border:1px solid var(--line);background:var(--bg);color:var(--text)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.7rem}button,.button{display:inline-block;padding:.65rem 1rem;border:0;border-radius:6px;background:var(--accent);color:#06251f;font-weight:650;text-decoration:none;cursor:pointer;margin-top:.8rem}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:.65rem;border-bottom:1px solid var(--line)}
@media(max-width:650px){table,tbody,tr,td{display:block}thead{display:none}td{border:0;padding:.3rem}}
</style><main>
<p><a href="{{ url_for('servers_manager.index') }}">{{ 'Servidores' if lang=='pt' else 'Servers' }}</a> ·
<a href="{{ url_for('servers_manager.instance_index') }}">{{ 'Instâncias' if lang=='pt' else 'Instances' }}</a> ·
<a href="{{ url_for('servers_manager.hosting_index') }}">{{ 'Alojamentos' if lang=='pt' else 'Hosting' }}</a> ·
<a href="{{ url_for('servers_manager.site_index') }}">Sites</a> ·
<a href="{{ url_for('servers_manager.directory_index') }}">{{ 'Diretórios' if lang=='pt' else 'Directories' }}</a> ·
<a href="{{ url_for('servers_manager.database_service_index') }}">{{ 'Serviços de bases de dados' if lang=='pt' else 'Database services' }}</a> ·
<a href="{{ url_for('servers_manager.database_index') }}">{{ 'Bases de dados' if lang=='pt' else 'Databases' }}</a></p>
<h1>{{ title }}</h1><p class="muted">{{ 'Inventário declarativo; não confirma disponibilidade nem executa operações SQL.' if lang=='pt' else 'Declarative inventory; it does not verify availability or execute SQL operations.' }}</p>
{% if error %}<p class="card" role="status">{{ 'A publicação no Registry ficou pendente e será repetida.' if lang=='pt' else 'Registry publication is pending and will be retried.' }}</p>{% endif %}
{% if mode=='list' %}<a class="button" href="{{ new_url }}">{{ add_label }}</a><form class="card grid" method="get"><input name="q" aria-label="Search" placeholder="{{ 'Pesquisar' if lang=='pt' else 'Search' }}" value="{{ filters.q }}"><select name="status"><option value="">{{ 'Todos os estados' if lang=='pt' else 'All statuses' }}</option>{% for v in ('active','inactive','archived') %}<option value="{{ v }}" {% if filters.status==v %}selected{% endif %}>{{ v }}</option>{% endfor %}</select><select name="environment"><option value="">{{ 'Todos os ambientes' if lang=='pt' else 'All environments' }}</option>{% for v in ('production','staging','development') %}<option value="{{ v }}" {% if filters.environment==v %}selected{% endif %}>{{ v }}</option>{% endfor %}</select><select name="account_id"><option value="">{{ 'Todas as contas' if lang=='pt' else 'All accounts' }}</option>{% for a in accounts %}<option value="{{ a.id }}" {% if filters.account_id==a.id %}selected{% endif %}>{{ a.name }}</option>{% endfor %}</select><select name="type" aria-label="{{ 'Tipo' if lang=='pt' else 'Type' }}"><option value="">{{ 'Todos os tipos' if lang=='pt' else 'All types' }}</option>{% for type_value in filter_types %}<option value="{{ type_value }}" {% if filters.type==type_value %}selected{% endif %}>{{ type_value }}</option>{% endfor %}</select><input name="host" aria-label="Host" placeholder="{{ 'Anfitriao' if lang=='pt' else 'Host' }}" value="{{ filters.host }}"><button>{{ 'Filtrar' if lang=='pt' else 'Filter' }}</button></form>
{% if rows %}<div class="card"><table><thead><tr>{% for header in headers %}<th>{{ header }}</th>{% endfor %}</tr></thead><tbody>
{% for row in rows %}<tr><td><a href="{{ row.url }}">{{ row.name }}</a></td>{% for value in row["values"] %}<td>{{ value }}</td>{% endfor %}</tr>{% endfor %}
</tbody></table></div>{% else %}<p class="card">{{ empty }}</p>{% endif %}
{% elif mode=='form' %}<form class="card" method="post" action="{{ action }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}">
<div class="grid"><div><label>{{ 'Nome administrativo' if lang=='pt' else 'Administrative name' }}</label><input name="name" required maxlength="120" value="{{ item.name if item else '' }}"></div>
{% if kind=='service' %}
<div><label>{{ 'Motor (slug extensível)' if lang=='pt' else 'Engine (extensible slug)' }}</label><input name="engine" required maxlength="40" pattern="[a-z][a-z0-9_.+-]{0,39}" placeholder="mariadb" value="{{ item.engine if item else '' }}"></div>
<div><label>{{ 'Versão (opcional)' if lang=='pt' else 'Version (optional)' }}</label><input name="engine_version" maxlength="80" value="{{ item.engine_version if item else '' }}"></div>
<div><label>{{ 'Anfitrião (opcional)' if lang=='pt' else 'Host (optional)' }}</label><select name="host_ref"><option value="">{{ 'Serviço externo / sem anfitrião' if lang=='pt' else 'External service / no host' }}</option>
{% for host in hosts %}<option value="{{ host.kind }}:{{ host.id }}" {% if item and item.host_kind==host.kind and item.host_id==host.id %}selected{% endif %}>{{ host.name }} ({{ host.kind }})</option>{% endfor %}</select></div>
<div><label>Endpoint</label><input name="endpoint" maxlength="253" value="{{ item.endpoint if item else '' }}"></div>
<div><label>{{ 'Porta' if lang=='pt' else 'Port' }}</label><input name="port" type="number" min="1" max="65535" value="{{ item.port if item and item.port else '' }}"></div>
<div><label>{{ 'Protocolo' if lang=='pt' else 'Protocol' }}</label><input name="protocol" maxlength="40" value="{{ item.protocol if item else '' }}"></div>
<div><label>{{ 'Propriedade' if lang=='pt' else 'Ownership' }}</label><select name="ownership">{% for v in ('internal','external','client') %}<option value="{{ v }}" {% if item and item.ownership==v or not item and v=='internal' %}selected{% endif %}>{{ v }}</option>{% endfor %}</select></div>
{% else %}
<div><label>{{ 'Nome real da base (privado)' if lang=='pt' else 'Real database name (private)' }}</label><input name="database_name" required maxlength="128" value="{{ item.database_name if item else '' }}"></div>
<div><label>{{ 'Serviço principal' if lang=='pt' else 'Primary service' }}</label><select name="database_service_id" required>{% for service in services %}<option value="{{ service.id }}" {% if item and item.database_service_id==service.id or not item and loop.first %}selected{% endif %}>{{ service.name }} — {{ service.engine }} ({{ service.host_name }})</option>{% endfor %}</select></div>
{% endif %}
<div><label>{{ 'Estado administrativo' if lang=='pt' else 'Administrative status' }}</label><select name="status">{% for v in ('active','inactive','archived') %}<option value="{{ v }}" {% if item and item.status==v or not item and v=='active' %}selected{% endif %}>{{ v }}</option>{% endfor %}</select></div>
<div><label>{{ 'Ambiente' if lang=='pt' else 'Environment' }}</label><select name="environment">{% for v in ('production','staging','development') %}<option value="{{ v }}" {% if item and item.environment==v or not item and v=='development' %}selected{% endif %}>{{ v }}</option>{% endfor %}</select></div></div>
<label>{{ 'Descrição' if lang=='pt' else 'Description' }}</label><textarea name="description" maxlength="1000">{{ item.description if item else '' }}</textarea>
<label>{{ 'Contas explicitamente associadas' if lang=='pt' else 'Explicitly associated accounts' }}</label><select name="account_ids" multiple size="7">{% for a in accounts %}<option value="{{ a.id }}" {% if item and a.id in item.accounts %}selected{% endif %}>{{ a.name }} ({{ a.id }})</option>{% endfor %}</select><small>{{ account_hint }}</small>
{% if kind=='database' %}<label>{{ 'Sites associados (vários permitidos)' if lang=='pt' else 'Associated sites (multiple allowed)' }}</label><select name="site_ids" multiple size="7">{% for s in sites %}<option value="{{ s.id }}" {% if item and s.id in item.site_ids %}selected{% endif %}>{{ s.name }} ({{ s.id }})</option>{% endfor %}</select>{% endif %}
<button>{{ 'Guardar' if lang=='pt' else 'Save' }}</button></form>
{% elif mode=='detail' %}<section class="card"><dl>{% for label,value in details %}<dt>{{ label }}</dt><dd>{{ value or '—' }}</dd>{% endfor %}</dl>
{% if children %}<h2>{{ children_label }}</h2><ul>{% for child in children %}<li><a href="{{ child.url }}">{{ child.name }}</a>{% if child.extra %} — {{ child.extra }}{% endif %}</li>{% endfor %}</ul>{% endif %}
<a class="button" href="{{ edit_url }}">{{ 'Editar' if lang=='pt' else 'Edit' }}</a>
{% if item.status!='archived' %}<form method="post" action="{{ archive_url }}"><input type="hidden" name="csrf_token" value="{{ core_csrf_token() }}"><button>{{ 'Arquivar' if lang=='pt' else 'Archive' }}</button></form>{% endif %}</section>{{ registry_status_panel or '' }}{% endif %}</main></html>"""


class ServersManagerPlugin:
    def __init__(self):
        self._store = None
        self._application = None
        self._services = None
        self._resources = None
        self._account_directory = None
        self._account_context = None
        self._customer_storage = None

    def register(self, context):
        self._services = context.services
        settings = context.settings
        path = settings.get("servers-manager.database_path") if settings else None
        if not isinstance(path, str) or not path.strip():
            path = None
        self._store = InventoryStore(path)
        self._resources = context.resources
        ports = context.services.plugin_ports
        self._customer_storage = ports.get("core.customer_storage")
        self._account_directory = ports.get("core.account_directory")
        self._account_context = ports.get("core.account_context")
        self._account_resolver = (self._account_context.resolve
                                  if callable(getattr(self._account_context, "resolve", None))
                                  else self._account_context if callable(self._account_context) else None)
        if self._resources is None:
            raise RuntimeError("servers_manager_resource_registry_unavailable")
        self._application = InventoryApplication(
            store=self._store, resources=self._resources,
            account_directory=self._account_directory,
            account_resolver=self._account_resolver,
            audit_sink=context.services.audit,
            action_context_provider=lambda: getattr(
                self._services, "assistant_action_context", None),
            failure_reporter=lambda effect, exc: _log_sync_pending(
                f"servers_manager_application_{effect}_pending", exc,
                context.services.audit if effect == "registry" else None))
        bp = Blueprint("servers_manager", __name__, root_path=_package_root())

        @bp.get("/servers-manager/static/language-bridge.js")
        def language_bridge_asset():
            return send_from_directory(Path(_package_root()) / "static", "language_bridge.js",
                                      mimetype="application/javascript", max_age=3600)

        @bp.errorhandler(400)
        def invalid_request(_error):
            emit_operation_refused(context.services.audit, operation="inventory_request",
                                   reason_code="operation_not_approved")
            pt = localized() != "en"
            return _render_shell("<main><h1>{{ title }}</h1><p role='alert'>{{ message }}</p><a href='/servers-manager'>{{ back }}</a></main>",
                lang="pt" if pt else "en", title="Gestor de Servidores" if pt else "Servers Manager",
                message="Os dados ou a associação indicada são inválidos. Verifique os campos e tente novamente." if pt else "The submitted data or association is invalid. Check the fields and try again.",
                back="Voltar ao inventário" if pt else "Back to inventory"), 400

        @bp.errorhandler(404)
        def missing_resource(_error):
            pt = localized() != "en"
            return _render_shell("<main><h1>{{ title }}</h1><p role='status'>{{ message }}</p><a href='/servers-manager'>{{ back }}</a></main>",
                lang="pt" if pt else "en", title="Gestor de Servidores" if pt else "Servers Manager",
                message="O recurso solicitado não existe ou já não está disponível." if pt else "The requested resource does not exist or is no longer available.",
                back="Voltar ao inventário" if pt else "Back to inventory"), 404

        def log_sync_pending(event, exc):
            _log_sync_pending(event, exc, context.services.audit)

        def flush_audit():
            try:
                self._store.flush_audit(context.services.audit, self._account_resolver)
            except Exception as exc:
                error_class = type(exc).__name__
                if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", error_class):
                    error_class = "UnknownError"
                candidate = str(exc)
                error_code = candidate if candidate in {
                    "plugin_audit_context_invalid", "plugin_audit_fields_invalid",
                    "plugin_audit_metadata_invalid", "plugin_audit_event_invalid",
                    "plugin_audit_reason_invalid", "audit_account_context_unavailable",
                } else "unclassified"
                current_app.logger.warning(
                    "servers_manager_audit_delivery_pending error_class=%s error_code=%s",
                    error_class, error_code)

        def localized():
            requested = request.args.get("_sm_lang", "").lower()
            saved = request.cookies.get("servers_manager_lang", "").lower()
            if requested in {"pt", "en"}:
                return requested
            if saved in {"pt", "en"}:
                return saved
            return "en" if request.accept_languages.best_match(["pt", "en"]) == "en" else "pt"

        def page(mode, **values):
            lang = localized()
            t = {
                "pt": {"title": "Gestor de Servidores", "subtitle": "Inventário de infraestrutura", "add": "Registar servidor", "empty": "Ainda não existem servidores.", "back": "Voltar", "error": "Não foi possível guardar ou sincronizar todas as alterações. O inventário foi preservado; a sincronização será repetida.", "saved": "Inventário guardado; a outbox Registry foi processada.", "created": "Servidor registado.", "updated": "Servidor atualizado.", "archived": "Servidor arquivado.", "name": "Nome", "type": "Tipo", "environment": "Ambiente", "status": "Estado", "hostname": "Hostname", "ip": "Endereço IP", "port": "Porta de gestão", "protocol": "Protocolo de gestão", "os": "Sistema operativo", "ownership": "Propriedade", "description": "Descrição", "fingerprint": "Fingerprint SSH", "accounts": "Contas Atlas associadas", "account_hint": "Selecione contas ativas disponibilizadas pelo diretório do Core.", "save": "Guardar", "registry": "Outbox Registry (estado local)", "edit": "Editar", "archive": "Arquivar", "active": "Ativo", "inactive": "Inativo", "archived_status": "Arquivado", "physical": "Físico", "virtual": "Virtual", "vps": "VPS", "external": "Externo", "production": "Produção", "staging": "Pré-produção", "development": "Desenvolvimento", "internal": "Interno", "client": "Cliente", "third_party": "Terceiro"},
                "en": {"title": "Servers Manager", "subtitle": "Infrastructure inventory", "add": "Register server", "empty": "No servers yet.", "back": "Back", "error": "Could not complete all changes or Registry sync. Inventory was preserved and synchronization will be retried.", "saved": "Inventory saved; the Registry outbox was processed.", "created": "Server registered.", "updated": "Server updated.", "archived": "Server archived.", "name": "Name", "type": "Type", "environment": "Environment", "status": "Status", "hostname": "Hostname", "ip": "IP address", "port": "Management port", "protocol": "Management protocol", "os": "Operating system", "ownership": "Ownership", "description": "Description", "fingerprint": "SSH fingerprint", "accounts": "Associated Atlas accounts", "account_hint": "Select active accounts supplied by the Core directory.", "save": "Save", "registry": "Registry outbox (local state)", "edit": "Edit", "archive": "Archive", "active": "Active", "inactive": "Inactive", "archived_status": "Archived", "physical": "Physical", "virtual": "Virtual", "vps": "VPS", "external": "External", "production": "Production", "staging": "Staging", "development": "Development", "internal": "Internal", "client": "Client", "third_party": "Third party"}
            }[lang]
            labels = {"name": t["name"], "type": t["type"], "environment": t["environment"], "status": t["status"], "hostname": t["hostname"], "ip": t["ip"], "port": t["port"], "protocol": t["protocol"], "os": t["os"], "ownership": t["ownership"], "description": t["description"], "fingerprint": t["fingerprint"], "accounts": t["accounts"], "account_hint": t["account_hint"], "save": t["save"], "registry": t["registry"], "edit": t["edit"], "archive": t["archive"]}
            common = dict(mode=mode, lang=lang, title=t["title"], subtitle=t["subtitle"], add_label=t["add"], empty=t["empty"], back=t["back"], labels=labels, types=[("unclassified", "Não classificado" if lang == "pt" else "Unclassified"), ("physical", t["physical"]), ("virtual", t["virtual"]), ("vps", t["vps"]), ("external", t["external"])], environments=[("production", t["production"]), ("staging", t["staging"]), ("development", t["development"])], statuses=[("active", t["active"]), ("inactive", t["inactive"]), ("archived", t["archived_status"])], ownerships=[("internal", t["internal"]), ("client", t["client"]), ("third_party", t["third_party"])], headers=[t["name"], "ID local" if lang == "pt" else "Local ID", t["environment"], t["status"], t["hostname"], t["accounts"], t["registry"]], summary=[], filters={"q":"", "status":"", "environment":"", "account_id":"", "type":""}, filter_types=[], accounts=[], port_presets=[])
            common.update(values)
            return _render_shell(_PAGE, **common)

        def account_options():
            if self._account_directory is None:
                raise RegistrySyncError("account_directory_unavailable")
            directory = (self._account_directory.for_plugin("servers-manager")
                         if callable(getattr(self._account_directory, "for_plugin", None))
                         else self._account_directory)
            return list(directory.list_active())

        def submitted_server_form():
            data = request.form.to_dict()
            preset_id = data.pop("port_preset", "")
            if preset_id:
                preset = self._store.get_server_port_preset(preset_id)
                if preset is None:
                    raise InventoryValidationError("port_preset_missing")
                data["management_port"] = str(preset["port"])
            return data

        def format_accounts(account_ids):
            """Render current Core directory labels without caching an account copy."""
            labels = {str(account["id"]): str(account["name"]) for account in account_options()}
            return ", ".join(f"{labels.get(str(account_id), str(account_id))} ({account_id})"
                             for account_id in account_ids)

        def account_links(account_ids):
            """Link only accounts returned by the live, authorized Core directory."""
            labels = {str(account["id"]): str(account["name"]) for account in account_options()}
            return [{"id": str(account_id), "name": labels[str(account_id)],
                     "url": "/dashboard/admin/core/accounts/%s/infrastructure" % quote(str(account_id), safe="")}
                    for account_id in account_ids if str(account_id) in labels]

        def synthetic_reconcile_candidate(name, environment):
            return (environment == "development" and isinstance(name, str)
                    and re.search(r"(?:^|[\s_-])(?:synthetic|test)(?:$|[\s_-])", name, re.IGNORECASE) is not None)

        def registry_status_panel(kind, ident, account_ids, lang, *, label=None,
                                  reconcile_candidate=False):
            """Inspect only plugin-owned Registry references in their associated account contexts."""
            pt = lang == "pt"
            panel_rows = []
            inspector = getattr(self._resources, "inspect_status", None)
            for account_id in account_ids:
                if kind == "server":
                    ref = self._store._ref(ident, account_id)
                    resource_type = "server"
                elif kind in {"virtual_machine", "container"}:
                    ref = self._store._instance_ref(ident, account_id)
                    resource_type = kind
                elif kind in {"hosting", "site"}:
                    ref = self._store._logical_ref(kind, ident, account_id)
                    resource_type = kind
                elif kind == "directory":
                    ref = self._store._directory_ref(ident, account_id)
                    resource_type = kind
                elif kind in {"database_service", "database"}:
                    ref = self._store._database_ref(kind, ident, account_id)
                    resource_type = kind
                else:
                    ref, resource_type = None, None

                resource_id = (ref or {}).get("resource_id") or (ref or {}).get("registry_resource_id")
                if not isinstance(resource_id, str) or not resource_id:
                    panel_rows.append({
                        "resource_label": label or ("Recurso local " if pt else "Local resource ") + ident,
                        "account_id": account_id,
                        "effective_label": "Estado efetivo" if pt else "Effective status",
                        "effective": "Sem referência Registry local" if pt else "No local Registry reference",
                        "reason": ("A outbox local pode estar pendente ou ainda não existir publicação." if pt else
                                   "The local outbox may be pending or no publication may exist yet."),
                    })
                    continue

                base = {
                    "resource_label": label or ("ID Registry " if pt else "Registry ID ") + resource_id,
                    "account_id": account_id,
                    "effective_label": "Disponibilidade efetiva" if pt else "Effective availability",
                    "persisted_label": "Estado persistido no Registry" if pt else "Registry persisted status",
                    "epoch_label": "Época do provider (referência → atual)" if pt else "Provider epoch (reference → current)",
                    "reason": None,
                }
                if not callable(inspector):
                    base.update(effective="Inspeção não suportada pelo host" if pt else
                                "Inspection is not supported by this host")
                    panel_rows.append(base)
                    continue
                try:
                    scoped_context = self._account_resolver(account_id) if callable(self._account_resolver) else None
                    if scoped_context is None:
                        base.update(effective="Contexto administrativo da conta indisponível" if pt else
                                    "Administrative account context unavailable")
                        panel_rows.append(base)
                        continue
                    status = inspector(resource_id, context=scoped_context)
                except Exception as exc:
                    error_class = type(exc).__name__
                    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", error_class):
                        error_class = "UnknownError"
                    current_app.logger.warning(
                        "servers_manager_registry_status_inspection_failed error_class=%s", error_class)
                    base.update(effective="Falha segura na consulta de estado" if pt else
                                "Registry status inspection failed safely")
                    panel_rows.append(base)
                    continue

                if status is None:
                    base.update(effective="Não encontrado nesta conta ou fora do âmbito autorizado" if pt else
                                "Not found in this account or outside the authorized scope")
                    panel_rows.append(base)
                    continue
                field = (lambda name: status.get(name)) if isinstance(status, dict) else (lambda name: getattr(status, name, None))
                if field("id") != resource_id or field("type") != resource_type or field("provider_id") != "servers-manager":
                    base.update(effective="Resposta fora do contrato esperado" if pt else
                                "Response did not match the expected contract")
                    panel_rows.append(base)
                    continue
                effective_status = field("effective_status")
                base["effective"] = (("Disponível" if pt else "Available") if effective_status == "available" else
                                     ("Indisponível" if pt else "Unavailable") if effective_status == "unavailable" else
                                     ("Desconhecido" if pt else "Unknown"))
                persisted = field("status")
                if persisted in {"active", "stale", "revoked", "unavailable"}:
                    base["persisted"] = persisted
                reason_code = field("reason_code")
                if reason_code is None:
                    base["reason"] = "Sem motivo de indisponibilidade." if pt else "No unavailability reason."
                elif reason_code in _REGISTRY_REASON_LABELS:
                    base["reason_code"] = reason_code
                    base["reason"] = _REGISTRY_REASON_LABELS[reason_code][0 if pt else 1]
                    if (reason_code == "provider_epoch_mismatch" and reconcile_candidate
                            and kind in {"server", "hosting"}):
                        base["reconcile_action"] = url_for(
                            "servers_manager.registry_reconcile", kind=kind, ident=ident,
                            account_id=account_id)
                        base["reconcile_label"] = ("Reconciliar apenas esta conta sintética" if pt else
                                                   "Reconcile this synthetic account only")
                else:
                    base["reason"] = "Motivo não reconhecido pelo contrato." if pt else "Reason not recognized by the contract."
                provider_epoch, current_epoch = field("provider_epoch"), field("current_provider_epoch")
                if type(provider_epoch) is int and (type(current_epoch) is int or current_epoch is None):
                    base["epochs"] = f"{provider_epoch} → {current_epoch if current_epoch is not None else '—'}"
                components = (field("provider_active"), field("plugin_active"), field("service_active"))
                if all(type(value) is bool for value in components):
                    base["activity"] = ("Provider / plugin / serviço ativos: " if pt else
                                         "Provider / plugin / service active: ") + " / ".join(
                                             ("sim" if value else "não") if pt else ("yes" if value else "no")
                                             for value in components)
                panel_rows.append(base)

            if not panel_rows:
                return None
            title = "Estado efetivo no Resource Registry" if pt else "Effective Resource Registry status"
            distinction = ("Este diagnóstico é uma leitura administrativa do Core. O estado da outbox é local e não prova disponibilidade."
                           if pt else "This is a Core administrative read. Outbox status is local and does not prove availability.")
            empty = "Não existem referências Registry locais para as contas associadas." if pt else "No local Registry references exist for the associated accounts."
            return Markup(render_template_string(_REGISTRY_STATUS_PANEL, title=title,
                distinction=distinction, rows=panel_rows, empty=empty))

        def validate_accounts(account_ids):
            return self._application.validate_accounts(account_ids)

        def filter_rows(rows, *, host=False):
            options = account_options()
            known = {str(row["id"]) for row in options}
            selected = request.args.get("account_id", "")
            if selected and selected not in known:
                abort(400)
            if selected:
                try:
                    rows = self._application.filter_account(rows, selected)
                except InventoryValidationError:
                    abort(400)
            type_values = sorted({str(row[key]) for row in rows for key in
                ("server_type", "kind", "hosting_type", "application_type", "directory_type", "engine", "database_engine")
                if row.get(key) not in (None, "")}, key=str.casefold)
            selected_type = request.args.get("type", "")
            if selected_type and selected_type not in type_values:
                abort(400)
            selected_status = request.args.get("status", "")
            if selected_status and selected_status not in {"active", "inactive", "archived"}:
                abort(400)
            return _filter_rows(rows, query=request.args.get("q", ""),
                status=selected_status, environment=request.args.get("environment", ""),
                account_id=selected, host=request.args.get("host", "") if host else "",
                resource_type=selected_type), selected, selected_type, type_values

        def instance_page(mode, **values):
            lang = localized()
            pt = lang == "pt"
            values.update(lang=lang, mode=mode,
                title="Instâncias de infraestrutura" if pt else "Infrastructure instances",
                back_servers="Servidores" if pt else "Servers",
                add_vm="Registar VM" if pt else "Register VM",
                add_container="Registar container" if pt else "Register container",
                hierarchy_label="Hierarquia de infraestrutura" if pt else "Infrastructure hierarchy",
                name_label="Nome" if pt else "Name", kind_label="Tipo" if pt else "Type",
                host_label="Host operacional direto" if pt else "Direct operational host",
                path_label="Hierarquia" if pt else "Hierarchy",
                accounts_label="Contas explicitamente associadas" if pt else "Explicitly associated accounts",
                status_label="Estado administrativo" if pt else "Administrative status",
                registry_label="Outbox Registry (estado local)" if pt else "Registry outbox (local state)",
                environment_label="Ambiente" if pt else "Environment",
                os_label="Sistema operativo" if pt else "Operating system",
                technology_label="Tecnologia de virtualização" if pt else "Virtualization technology",
                external_label="Identificador externo (opcional)" if pt else "External identifier (optional)",
                description_label="Notas / descrição" if pt else "Notes / description",
                save_label="Guardar" if pt else "Save", edit_label="Editar" if pt else "Edit",
                archive_label="Arquivar" if pt else "Archive",
                empty="Ainda não existem instâncias." if pt else "No instances yet.")
            values.setdefault("message", None)
            values.setdefault("filter_types", [])
            values.setdefault("filters", {"q":"", "status":"", "environment":"", "account_id":"", "host":"", "type":""})
            values.setdefault("accounts", account_options())
            return _render_shell(_INSTANCE_PAGE, **values)

        def parse_host_ref(raw):
            if not isinstance(raw, str) or ":" not in raw:
                raise InventoryValidationError("host_invalid")
            kind, ident = raw.split(":", 1)
            return kind, ident

        def instance_hosts(kind):
            allowed = {"server", "virtual_machine"} if kind == "virtual_machine" else {"server", "virtual_machine", "container"}
            return [row for row in self._store.list_hosts(kind) if row["kind"] in allowed]

        def retry_registry():
            stages = (
                ("site_revoke", lambda: self._store.retry_pending_sites(self._resources, self._account_resolver, "revoked")),
                ("directory_revoke", lambda: self._store.retry_pending_directories(self._resources, self._account_resolver, "revoked")),
                ("database_revoke", lambda: self._store.retry_pending_databases(self._resources, self._account_resolver, "revoked")),
                ("database_service_revoke", lambda: self._store.retry_pending_database_services(self._resources, self._account_resolver, "revoked")),
                ("hosting_revoke", lambda: self._store.retry_pending_hostings(self._resources, self._account_resolver, "revoked")),
                ("instance_revoke", lambda: self._store.retry_pending_instances(self._resources, self._account_resolver, "revoked")),
                ("server_registry", lambda: self._store.retry_pending(self._resources, self._account_resolver)),
                ("instance_registry", lambda: self._store.retry_pending_instances(self._resources, self._account_resolver, "active")),
                ("database_service_registry", lambda: self._store.retry_pending_database_services(self._resources, self._account_resolver, "active")),
                ("hosting_registry", lambda: self._store.retry_pending_hostings(self._resources, self._account_resolver, "active")),
                ("site_registry", lambda: self._store.retry_pending_sites(self._resources, self._account_resolver, "active")),
                ("database_registry", lambda: self._store.retry_pending_databases(self._resources, self._account_resolver, "active")),
                ("directory_registry", lambda: self._store.retry_pending_directories(self._resources, self._account_resolver, "active")),
            )
            for label, retry in stages:
                try:
                    retry()
                except Exception as exc:
                    log_sync_pending("servers_manager_%s_retry_pending" % label, exc)

        def logical_page(kind, mode, **values):
            lang = localized()
            pt = lang == "pt"
            is_hosting = kind == "hosting"
            title = ("Alojamentos" if pt else "Hosting") if is_hosting else "Sites"
            values.update(
                lang=lang, mode=mode, kind=kind, title=title,
                back_servers="Servidores" if pt else "Servers",
                add_label=("Registar alojamento" if pt else "Register hosting") if is_hosting else ("Registar site" if pt else "Register site"),
                empty=("Ainda não existem alojamentos." if pt else "No hosting yet.") if is_hosting else ("Ainda não existem sites." if pt else "No sites yet."),
                name_label="Nome" if pt else "Name",
                type_label=("Tipo de alojamento" if pt else "Hosting type") if is_hosting else ("Tipo de aplicação (opcional)" if pt else "Application type (optional)"),
                status_label="Estado administrativo" if pt else "Administrative status",
                environment_label="Ambiente" if pt else "Environment",
                host_label="Anfitrião" if pt else "Host",
                parent_label="Alojamento principal" if pt else "Primary hosting",
                description_label="Descrição" if pt else "Description",
                accounts_label="Contas explicitamente associadas" if pt else "Explicitly associated accounts",
                account_hint=("Cada conta selecionada tem de estar associada ao anfitrião escolhido." if pt else
                              "Each selected account must already be associated with the chosen host.") if is_hosting else
                             ("Cada conta selecionada tem de estar associada ao alojamento escolhido." if pt else
                              "Each selected account must already be associated with the chosen hosting."),
                save_label="Guardar" if pt else "Save", edit_label="Editar" if pt else "Edit",
                archive_label="Arquivar" if pt else "Archive",
                children_label="Sites neste alojamento" if pt else "Sites in this hosting",
                headers=[("Nome" if pt else "Name"), ("ID local" if pt else "Local ID"), ("Tipo" if pt else "Type"),
                         ("Anfitrião" if is_hosting and pt else "Host" if is_hosting else "Alojamento" if pt else "Hosting"),
                         ("Contas" if pt else "Accounts"), ("Estado" if pt else "Status"),
                         ("Outbox Registry" if pt else "Registry outbox")],
            )
            values.setdefault("message", None)
            values.setdefault("children", [])
            values.setdefault("error", False)
            values.setdefault("filter_types", [])
            values.setdefault("filters", {"q":"", "status":"", "environment":"", "account_id":"", "host":"", "type":""})
            values.setdefault("accounts", account_options())
            values.setdefault("account_links", [])
            values.setdefault("host_options", [])
            return _render_shell(_LOGICAL_PAGE, **values)

        def logical_rows(kind):
            rows = self._store.list_hostings() if kind == "hosting" else self._store.list_sites()
            endpoint = "servers_manager.hosting_detail" if kind == "hosting" else "servers_manager.site_detail"
            id_parameter = "hosting_key" if kind == "hosting" else "site_id"
            for row in rows:
                row["category"] = row["hosting_type"] if kind == "hosting" else row["application_type"] or ("Personalizado" if localized()=="pt" else "Custom")
                row["parent_name"] = (f"{row['host_name']} ({row['host_kind']})" if kind == "hosting" else row["hosting_name"])
                row["accounts_display"] = format_accounts(row["accounts"])
                row["url"] = url_for(endpoint, **{id_parameter: row["id"]})
            return rows

        def logical_hosts():
            return self._store.list_hosts("hosting")

        def logical_hostings():
            return [row for row in self._store.list_hostings() if row["status"] == "active"]

        @bp.get("/servers-manager")
        def index():
            _identity(context, context.services.audit)
            flush_audit()
            retry_registry()
            rows = self._application.list_resources("server")
            all_rows = {"servers": rows,
                "instances": (self._application.list_resources("virtual_machine") +
                              self._application.list_resources("container")),
                "hostings": self._application.list_resources("hosting"),
                "sites": self._application.list_resources("site"),
                "directories": self._application.list_resources("directory"),
                "database_services": self._application.list_resources("database_service"),
                "databases": self._application.list_resources("database")}
            rows, selected, selected_type, type_values = filter_rows(rows)
            for row in rows:
                row["accounts_display"] = format_accounts(row["accounts"])
            lang = localized()
            if request.args.get("error") == "sync":
                message = "A publicação ficou pendente e será repetida." if lang == "pt" else "Registry publication is pending and will be retried."
            else:
                message = None
            labels = ({"servers":"Servidores", "instances":"Instâncias", "hostings":"Alojamentos", "sites":"Sites",
                       "directories":"Diretórios", "database_services":"Serviços BD", "databases":"Bases de dados"}
                      if lang == "pt" else {"servers":"Servers", "instances":"Instances", "hostings":"Hosting", "sites":"Sites",
                       "directories":"Directories", "database_services":"Database services", "databases":"Databases"})
            summary = [(labels[key], len(value)) for key, value in all_rows.items()]
            resources = [row for rows_for_kind in all_rows.values() for row in rows_for_kind]
            summary.extend([("Arquivados" if lang == "pt" else "Archived", sum(row["status"] == "archived" for row in resources)),
                ("Ativos" if lang == "pt" else "Active", sum(row["status"] == "active" for row in resources)),
                ("Sincronizações pendentes" if lang == "pt" else "Pending sync", _outbox_count(self._store))])
            return page("list", rows=rows, summary=summary, accounts=account_options(), filter_types=type_values,
                filters={"q":request.args.get("q", ""), "status":request.args.get("status", ""),
                         "environment":request.args.get("environment", ""), "account_id":selected, "type":selected_type},
                message=message, error=request.args.get("error") == "sync")

        @bp.get("/servers-manager/new")
        def new_server():
            _identity(context, context.services.audit)
            return page("form", server=None, available_accounts=account_options(), selected_accounts=[], port_presets=self._store.list_server_port_presets(), action=url_for("servers_manager.create"), message=None, error=False)

        @bp.post("/servers-manager/ports")
        def add_port_preset():
            _identity(context, context.services.audit)
            try:
                preset = self._store.add_server_port_preset(request.form.get("name"), request.form.get("port"))
            except InventoryValidationError:
                abort(400)
            flush_audit()
            return redirect(url_for("servers_manager.new_server"), code=303)

        @bp.post("/servers-manager")
        def create():
            identity = _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                result = self._application.create_server(identity=identity,
                    account_ids="\n".join(selected), form=submitted_server_form())
                server_id = result["resource"]["local_id"]
                pending = (result["effects"]["audit"] != "synced" or
                           result["effects"]["registry"] != "synced")
                return redirect(url_for("servers_manager.detail", server_id=server_id,
                    message="created", **({"error": "sync"} if pending else {})), code=303)
            except InventoryValidationError:
                abort(400)
            except Exception as exc:
                log_sync_pending("servers_manager_create_sync_pending", exc)
                return redirect(url_for("servers_manager.index", error="sync"), code=303)

        @bp.get("/servers-manager/<server_id>")
        def detail(server_id):
            _identity(context, context.services.audit)
            server = self._store.get(server_id)
            if server is None:
                abort(404)
            accounts = self._store.accounts(server_id)
            children = []
            for item in self._store.list_instances():
                if item["host_kind"] == "server" and item["host_id"] == server_id:
                    children.append({"name":item["name"], "url":url_for("servers_manager.instance_detail", instance_id=item["id"])})
            for item in self._store.list_hostings():
                if item["host_kind"] == "server" and item["host_id"] == server_id:
                    children.append({"name":item["name"], "url":url_for("servers_manager.hosting_detail", hosting_key=item["id"])})
            for item in self._store.list_database_services():
                if item["host_kind"] == "server" and item["host_id"] == server_id:
                    children.append({"name":item["name"], "url":url_for("servers_manager.database_service_detail", service_key=item["id"])})
            for item in self._store.list_directories():
                if item["host_kind"] == "server" and item["host_id"] == server_id:
                    children.append({"name":item["name"], "url":url_for("servers_manager.directory_detail", directory_key=item["id"])})
            lang = localized()
            names = {"name": "Nome" if lang == "pt" else "Name", "type": "Classificação legada" if lang == "pt" else "Legacy classification", "environment": "Ambiente" if lang == "pt" else "Environment", "status": "Estado" if lang == "pt" else "Status", "host": "Hostname/IP", "port": "Porta" if lang == "pt" else "Port", "protocol": "Protocolo" if lang == "pt" else "Protocol", "os": "Sistema operativo" if lang == "pt" else "Operating system", "fingerprint": "Fingerprint SSH legado" if lang == "pt" else "Legacy SSH fingerprint"}
            detail = {
                ("ID local (Servers Manager)" if lang == "pt" else "Local ID (Servers Manager)"): server["id"],
                names["name"]: server["name"], names["type"]: server["server_type"],
                names["environment"]: server["environment"], names["status"]: server["status"],
                names["host"]: server["host"], names["port"]: server["management_port"],
                names["protocol"]: server["management_protocol"], names["os"]: server["operating_system"],
                names["fingerprint"]: server["ssh_fingerprint"],
            }
            for account_id in accounts:
                registry_id = self._store.server_registry_identity(server_id, account_id)
                if registry_id:
                    detail[("ID Registry conhecido · " if lang == "pt" else "Known Registry ID · ") + account_id] = registry_id
            message = request.args.get("message")
            localized_message = {"created": "Servidor registado." if lang == "pt" else "Server registered.", "updated": "Servidor atualizado." if lang == "pt" else "Server updated.", "archived": "Servidor arquivado." if lang == "pt" else "Server archived.", "registry_reconciled": "Referência do Registry reconciliada nesta conta." if lang == "pt" else "Registry reference reconciled for this account.", "registry_reconcile_pending": "A publicação ficou pendente; a referência não foi declarada disponível." if lang == "pt" else "Publication is pending; the reference was not marked available."}.get(message)
            error = request.args.get("error") == "sync" or message == "registry_reconcile_pending"
            if error:
                localized_message = "A sincronização ficou pendente e será repetida." if lang == "pt" else "Synchronization is pending and will be retried."
            return page("detail", server=server, accounts=accounts, account_links=account_links(accounts),
                        detail=detail, children=children, message=localized_message, error=error,
                        registry_status_panel=registry_status_panel("server", server_id, accounts, lang,
                            label=server["name"], reconcile_candidate=synthetic_reconcile_candidate(
                                server["name"], server["environment"])))

        @bp.get("/servers-manager/<server_id>/edit")
        def edit(server_id):
            _identity(context, context.services.audit)
            server = self._store.get(server_id)
            if server is None:
                abort(404)
            return page("form", server=server, available_accounts=account_options(), selected_accounts=self._store.accounts(server_id), port_presets=self._store.list_server_port_presets(), action=url_for("servers_manager.update", server_id=server_id), message=None, error=False)

        @bp.post("/servers-manager/<server_id>")
        def update(server_id):
            _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                self._store.update(server_id, submitted_server_form(), "\n".join(selected))
                flush_audit()
                retry_registry()
                self._store.sync_server(server_id, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.detail", server_id=server_id, message="updated"), code=303)
            except InventoryValidationError:
                abort(400)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_update_sync_pending", exc)
                return redirect(url_for("servers_manager.detail", server_id=server_id, error="sync"), code=303)

        @bp.post("/servers-manager/<server_id>/archive")
        def archive(server_id):
            _identity(context, context.services.audit)
            try:
                self._store.archive(server_id)
                flush_audit()
                retry_registry()
                self._store.sync_server(server_id, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.detail", server_id=server_id, message="archived"), code=303)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_archive_sync_pending", exc)
                return redirect(url_for("servers_manager.detail", server_id=server_id, error="sync"), code=303)

        @bp.get("/servers-manager/instances")
        def instance_index():
            _identity(context, context.services.audit)
            retry_registry()
            rows = [dict(r, kind_label=("Máquina virtual" if localized()=="pt" else "Virtual machine") if r["kind"]=="virtual_machine" else "Container") for r in self._store.hierarchy()]
            rows, selected, selected_type, type_values = filter_rows(rows, host=True)
            return instance_page("list", rows=rows, accounts=account_options(),
                filter_types=type_values,
                filters={"q":request.args.get("q", ""), "status":request.args.get("status", ""),
                    "environment":request.args.get("environment", ""), "account_id":selected, "host":request.args.get("host", ""), "type":selected_type})

        @bp.get("/servers-manager/instances/new/<kind>")
        def instance_new(kind):
            _identity(context, context.services.audit)
            if kind not in {"virtual_machine", "container"}:
                abort(404)
            return instance_page("form", instance=None, hosts=instance_hosts(kind), available_accounts=account_options(), action=url_for("servers_manager.instance_create", kind=kind))

        @bp.post("/servers-manager/instances/new/<kind>")
        def instance_create(kind):
            _identity(context, context.services.audit)
            if kind not in {"virtual_machine", "container"}:
                abort(404)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                host_kind, host_id = parse_host_ref(request.form.get("host_ref"))
                item = self._store.create_instance(request.form, kind, host_kind, host_id, "\n".join(selected))
                flush_audit()
                self._store.sync_instance(item["id"], self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.instance_detail", instance_id=item["id"]), code=303)
            except InventoryValidationError:
                abort(400)
            except Exception as exc:
                log_sync_pending("servers_manager_instance_create_sync_pending", exc)
                return redirect(url_for("servers_manager.instance_index"), code=303)

        @bp.get("/servers-manager/instances/<instance_id>")
        def instance_detail(instance_id):
            _identity(context, context.services.audit)
            item = self._store.get_instance(instance_id)
            if item is None:
                abort(404)
            pt = localized() == "pt"
            host_record = next((h for h in self._store.list_hosts(item["kind"])
                if h["id"] == item["host_id"] and h["kind"] == item["host_kind"]), None)
            host_url = (url_for("servers_manager.detail", server_id=host_record["id"])
                if host_record and host_record["kind"] == "server" else
                url_for("servers_manager.instance_detail", instance_id=host_record["id"]) if host_record else None)
            children = [{"name":row["name"], "url":url_for("servers_manager.instance_detail", instance_id=row["id"])}
                for row in self._store.hierarchy() if row["host_id"] == item["id"] and row["host_kind"] == item["kind"]]
            children.extend({"name":row["name"], "url":url_for("servers_manager.hosting_detail", hosting_key=row["id"])}
                for row in self._store.list_hostings() if row["host_kind"] == item["kind"] and row["host_id"] == item["id"])
            details = [("Tipo" if pt else "Type", "Máquina virtual" if item["kind"] == "virtual_machine" and pt else "Virtual machine" if item["kind"] == "virtual_machine" else "Container"),
                       ("Estado" if pt else "Status", item["status"]), ("Ambiente" if pt else "Environment", item["environment"]),
                       ("Host" if pt else "Host", next((h["name"] for h in self._store.list_hosts(item["kind"]) if h["id"] == item["host_id"]), "—")),
                       ("Sistema operativo" if pt else "Operating system", item["operating_system"]),
                       ("Tecnologia" if pt else "Technology", item["virtualization_technology"]),
                       ("Identificador externo" if pt else "External identifier", item["external_id"]),
                       ("Contas" if pt else "Accounts", ", ".join(item["accounts"])),
                       ("Outbox Registry (estado local)" if pt else "Registry outbox (local state)", item["registry_sync"]),
                       ("Criado" if pt else "Created", item["created_at"]), ("Atualizado" if pt else "Updated", item["updated_at"])]
            return instance_page("detail", instance=item, details=details, host_url=host_url, children=children,
                registry_status_panel=registry_status_panel(item["kind"], instance_id, item["accounts"],
                    "pt" if pt else "en", label=item["name"]))

        @bp.get("/servers-manager/instances/<instance_id>/edit")
        def instance_edit(instance_id):
            _identity(context, context.services.audit)
            item = self._store.get_instance(instance_id)
            if item is None:
                abort(404)
            return instance_page("form", instance=item, hosts=instance_hosts(item["kind"]), available_accounts=account_options(), action=url_for("servers_manager.instance_update", instance_id=instance_id))

        @bp.post("/servers-manager/instances/<instance_id>")
        def instance_update(instance_id):
            _identity(context, context.services.audit)
            item = self._store.get_instance(instance_id)
            if item is None:
                abort(404)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                host_kind, host_id = parse_host_ref(request.form.get("host_ref"))
                self._store.update_instance(instance_id, request.form, host_kind, host_id, "\n".join(selected))
                flush_audit()
                self._store.sync_instance(instance_id, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.instance_detail", instance_id=instance_id), code=303)
            except InventoryValidationError:
                abort(400)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_instance_update_sync_pending", exc)
                return redirect(url_for("servers_manager.instance_detail", instance_id=instance_id), code=303)

        @bp.post("/servers-manager/instances/<instance_id>/archive")
        def instance_archive(instance_id):
            _identity(context, context.services.audit)
            try:
                self._store.archive_instance(instance_id)
                flush_audit()
                self._store.sync_instance(instance_id, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.instance_index"), code=303)
            except InventoryValidationError:
                abort(400)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_instance_archive_sync_pending", exc)
                return redirect(url_for("servers_manager.instance_detail", instance_id=instance_id), code=303)

        @bp.get("/servers-manager/hostings")
        def hosting_index():
            _identity(context, context.services.audit)
            retry_registry()
            host_options = logical_hosts()
            selected_host = request.args.get("host_ref", "")
            allowed_hosts = {f"{row['kind']}:{row['id']}" for row in host_options}
            if selected_host and selected_host not in allowed_hosts:
                abort(400)
            rows, selected, selected_type, type_values = filter_rows(logical_rows("hosting"))
            rows = _filter_rows(rows, host_ref=selected_host)
            return logical_page("hosting", "list", rows=rows, accounts=account_options(),
                host_options=host_options, filter_types=type_values, filters={"q":request.args.get("q", ""), "status":request.args.get("status", ""),
                    "environment":request.args.get("environment", ""), "account_id":selected, "host_ref":selected_host, "host":"", "type":selected_type},
                new_url=url_for("servers_manager.hosting_new"))

        @bp.get("/servers-manager/hostings/new")
        def hosting_new():
            _identity(context, context.services.audit)
            return logical_page("hosting", "form", item=None, hosts=logical_hosts(),
                                available_accounts=account_options(),
                                action=url_for("servers_manager.hosting_create"))

        @bp.post("/servers-manager/hostings")
        def hosting_create():
            _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                host_kind, host_id = parse_host_ref(request.form.get("host_ref"))
                item = self._store.create_hosting(request.form, host_kind, host_id, "\n".join(selected))
                flush_audit()
                self._store.sync_logical("hosting", item["id"], self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.hosting_detail", hosting_key=item["id"]), code=303)
            except InventoryValidationError:
                abort(400)
            except Exception as exc:
                log_sync_pending("servers_manager_hosting_create_sync_pending", exc)
                return redirect(url_for("servers_manager.hosting_index"), code=303)

        @bp.get("/servers-manager/hostings/<hosting_key>")
        def hosting_detail(hosting_key):
            _identity(context, context.services.audit)
            item = self._store.hosting_detail(hosting_key)
            if item is None:
                abort(404)
            pt = localized() == "pt"
            details = [("Tipo de alojamento" if pt else "Hosting type", item["hosting_type"]),
                       ("ID local (Servers Manager)" if pt else "Local ID (Servers Manager)", item["id"]),
                       ("Estado" if pt else "Status", item["status"]),
                       ("Ambiente" if pt else "Environment", item["environment"]),
                       ("Anfitrião" if pt else "Host", f"{item['host_name']} ({item['host_kind']})"),
                       ("Contas" if pt else "Accounts", format_accounts(item["accounts"])),
                       ("Outbox Registry (estado local)" if pt else "Registry outbox (local state)", item["registry_sync"]),
                       ("Criado" if pt else "Created", item["created_at"]),
                       ("Atualizado" if pt else "Updated", item["updated_at"]),
                       ("Descrição" if pt else "Description", item["description"])]
            for account_id in item["accounts"]:
                identity = self._store.hosting_registry_identity(hosting_key, account_id)
                if identity:
                    details.append((("ID Registry conhecido do alojamento · " if pt else "Known hosting Registry ID · ") + account_id,
                                    identity["hosting_resource_id"]))
                    details.append((("ID Registry conhecido do anfitrião · " if pt else "Known host Registry ID · ") + account_id,
                                    identity["host_resource_id"]))
            host_url = (url_for("servers_manager.detail", server_id=item["host_id"])
                if item["host_kind"] == "server" else
                url_for("servers_manager.instance_detail", instance_id=item["host_id"]))
            host_inventory = (self._store.get(item["host_id"]) if item["host_kind"] == "server"
                              else self._store.get_instance(item["host_id"]))
            host_candidate = bool(host_inventory and synthetic_reconcile_candidate(
                host_inventory["name"], host_inventory["environment"]))
            hosting_candidate = synthetic_reconcile_candidate(item["name"], item["environment"])
            hosting_status = registry_status_panel("hosting", hosting_key, item["accounts"],
                "pt" if pt else "en", label=item["name"], reconcile_candidate=hosting_candidate)
            host_status = registry_status_panel(item["host_kind"], item["host_id"], item["accounts"],
                "pt" if pt else "en", label=("Anfitrião: " if pt else "Host: ") + item["host_name"],
                reconcile_candidate=host_candidate)
            diagnostics = Markup(str(hosting_status or "") + str(host_status or ""))
            message_code = request.args.get("message")
            message = {"registry_reconciled": "Referência do Registry reconciliada nesta conta." if pt else "Registry reference reconciled for this account.",
                       "registry_reconcile_pending": "A publicação ficou pendente; a referência não foi declarada disponível." if pt else "Publication is pending; the reference was not marked available."}.get(message_code)
            storage_port = self._customer_storage
            storage_message = request.args.get("storage")
            storage_labels = {
                "measured": ("Medição completa publicada no Core." if pt else "Complete measurement recorded in Core."),
                "incomplete": ("Medição parcial ou indisponível; a última medição válida foi preservada." if pt else "Measurement partial or unavailable; the last valid reading was preserved."),
                "failed": ("Não foi possível concluir a medição. Consulte os registos de auditoria." if pt else "Measurement could not be completed. Check the audit logs."),
            }
            storage_message = storage_labels.get(storage_message)
            return logical_page("hosting", "detail", item=item, details=details,
                edit_url=url_for("servers_manager.hosting_edit", hosting_key=hosting_key),
                archive_url=url_for("servers_manager.hosting_archive", hosting_key=hosting_key),
                children=item["sites"], host_url=host_url, account_links=account_links(item["accounts"]),
                registry_status_panel=diagnostics, message=message,
                error=message_code == "registry_reconcile_pending",
                storage_port_available=callable(getattr(storage_port, "measure", None)) and
                    callable(getattr(storage_port, "record", None)),
                storage_action=url_for("servers_manager.hosting_measure", hosting_key=hosting_key),
                storage_message=storage_message)

        @bp.post("/servers-manager/hostings/<hosting_key>/measure")
        def hosting_measure(hosting_key):
            _identity(context, context.services.audit)
            item = self._store._logical_get("hosting", hosting_key)
            port = self._customer_storage
            if item is None:
                abort(404)
            if item["status"] != "active":
                abort(409)
            measure = getattr(port, "measure", None)
            record = getattr(port, "record", None)
            if not callable(measure) or not callable(record):
                abort(409)
            complete = 0
            incomplete = False
            failed = False
            # Each account has its own canonical Registry hosting reference. Core
            # revalidates ownership and service association for every call.
            for account_id in item["accounts"]:
                identity = self._store.hosting_registry_identity(hosting_key, account_id)
                if not identity:
                    incomplete = True
                    continue
                resource_id = identity["hosting_resource_id"]
                try:
                    result = measure(resource_id=resource_id)
                    if (not isinstance(result, dict)
                            or set(result) != {"resource_id", "usage_bytes", "measured_at",
                                               "completeness", "error_code"}
                            or result.get("resource_id") != resource_id
                            or result.get("completeness") != "complete"
                            or result.get("error_code") is not None
                            or type(result.get("usage_bytes")) is not int
                            or result["usage_bytes"] < 0
                            or not isinstance(result.get("measured_at"), str)):
                        incomplete = True
                        continue
                    try:
                        measured_at = datetime.fromisoformat(result["measured_at"].replace("Z", "+00:00"))
                    except ValueError:
                        incomplete = True
                        continue
                    if measured_at.tzinfo is None or measured_at.utcoffset() != timezone.utc.utcoffset(measured_at):
                        incomplete = True
                        continue
                    record(resource_id=resource_id, usage_bytes=result["usage_bytes"],
                           assigned_bytes=None, state="measured", measured_at=measured_at.isoformat())
                    complete += 1
                except Exception as exc:
                    failed = True
                    error_class = type(exc).__name__
                    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", error_class):
                        error_class = "UnknownError"
                    current_app.logger.warning("hosting_storage_measurement_failed error_class=%s",
                                               error_class)
            outcome = "measured" if complete and not incomplete and not failed else (
                "incomplete" if incomplete or complete else "failed")
            return redirect(url_for("servers_manager.hosting_detail", hosting_key=hosting_key,
                                    storage=outcome), code=303)

        @bp.get("/servers-manager/hostings/<hosting_key>/registry-server-id")
        def hosting_registry_server_id(hosting_key):
            _identity(context, context.services.audit)
            account_id = request.args.get("account_id", "").strip()
            if not account_id:
                abort(400)
            item = self._store._logical_get("hosting", hosting_key)
            if item is None or account_id not in item["accounts"]:
                abort(404)
            server_registry_id = self._store.hosting_server_registry_identity(hosting_key, account_id)
            if server_registry_id is None:
                abort(409)
            relation = self._store._logical_relation("hosting", hosting_key, account_id)
            hosting_ref = self._store._logical_ref("hosting", hosting_key, account_id)
            return jsonify({
                "account_id": account_id,
                "hosting_registry_id": hosting_ref["resource_id"],
                "server_registry_id": server_registry_id,
                "relation_type": relation["relation_type"],
            })

        @bp.post("/servers-manager/registry/reconcile/<kind>/<ident>/<account_id>")
        def registry_reconcile(kind, ident, account_id):
            identity = _identity(context, context.services.audit)
            if kind == "server":
                item = self._store.get(ident)
                accounts = self._store.accounts(ident) if item else []
                ref = self._store._ref(ident, account_id) if item else None
                resource_type = "server"
                detail_url = url_for("servers_manager.detail", server_id=ident)
            elif kind == "hosting":
                item = self._store._logical_get("hosting", ident)
                accounts = item["accounts"] if item else []
                ref = self._store._logical_ref("hosting", ident, account_id) if item else None
                resource_type = "hosting"
                detail_url = url_for("servers_manager.hosting_detail", hosting_key=ident)
            else:
                abort(404)
            if item is None or account_id not in accounts or ref is None:
                abort(404)
            if not synthetic_reconcile_candidate(item["name"], item["environment"]):
                emit_operation_refused(context.services.audit, operation="registry_reconcile",
                    reason_code="resource_unavailable", resource_type=resource_type)
                abort(404)
            if not callable(getattr(self._resources, "inspect_status", None)) or not callable(self._account_resolver):
                abort(409)
            scoped_context = self._account_resolver(account_id)
            if scoped_context is None:
                abort(404)
            try:
                before = self._resources.inspect_status(ref["resource_id"], context=scoped_context)
            except Exception:
                abort(409)
            before_field = ((lambda name: before.get(name)) if isinstance(before, dict)
                            else (lambda name: getattr(before, name, None))) if before is not None else (lambda _name: None)
            if (before is None or before_field("id") != ref["resource_id"]
                    or before_field("type") != resource_type
                    or before_field("provider_id") != "servers-manager"
                    or before_field("reason_code") != "provider_epoch_mismatch"):
                emit_operation_refused(context.services.audit, operation="registry_reconcile",
                    reason_code="resource_unavailable", resource_type=resource_type)
                abort(409)

            try:
                self._store.queue_registry_reconciliation(kind, ident, account_id)
                if kind == "server":
                    self._store.sync_server(ident, self._resources, self._account_resolver)
                    current_ref = self._store._ref(ident, account_id)
                else:
                    self._store.sync_logical("hosting", ident, self._resources, self._account_resolver)
                    current_ref = self._store._logical_ref("hosting", ident, account_id)
                if not current_ref:
                    raise RegistrySyncError("registry_reconciliation_reference_missing")
                after = self._resources.inspect_status(current_ref["resource_id"], context=scoped_context)
                after_field = ((lambda name: after.get(name)) if isinstance(after, dict)
                               else (lambda name: getattr(after, name, None))) if after is not None else (lambda _name: None)
                if (after is None or after_field("id") != current_ref["resource_id"]
                        or after_field("type") != resource_type
                        or after_field("provider_id") != "servers-manager"
                        or after_field("effective_status") != "available"):
                    raise RegistrySyncError("registry_reconciliation_not_available")
                try:
                    context.services.audit.emit("registry.reconciliation_completed", {
                        "category": "registry", "result": "updated", "severity": "info",
                        "reason_code": "allowed",
                        "metadata": {"resource_type": resource_type,
                                     "resource_hash": local_resource_hash(resource_type, ident),
                                     "operation": "reconcile", "state": "available"},
                    }, context=scoped_context)
                except Exception as exc:
                    error_class = type(exc).__name__
                    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", error_class):
                        error_class = "UnknownError"
                    current_app.logger.warning(
                        "servers_manager_registry_reconciliation_audit_pending error_class=%s", error_class)
                return redirect(detail_url + "?message=registry_reconciled", code=303)
            except InventoryValidationError:
                abort(409)
            except Exception as exc:
                log_sync_pending("servers_manager_registry_reconcile_pending", exc)
                return redirect(detail_url + "?message=registry_reconcile_pending", code=303)

        @bp.get("/servers-manager/hostings/<hosting_key>/edit")
        def hosting_edit(hosting_key):
            _identity(context, context.services.audit)
            item = self._store._logical_get("hosting", hosting_key)
            if item is None:
                abort(404)
            return logical_page("hosting", "form", item=item, hosts=logical_hosts(),
                available_accounts=account_options(),
                action=url_for("servers_manager.hosting_update", hosting_key=hosting_key))

        @bp.post("/servers-manager/hostings/<hosting_key>")
        def hosting_update(hosting_key):
            _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                host_kind, host_id = parse_host_ref(request.form.get("host_ref"))
                self._store.update_hosting(hosting_key, request.form, host_kind, host_id, "\n".join(selected))
                flush_audit()
                self._store.sync_logical("hosting", hosting_key, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.hosting_detail", hosting_key=hosting_key), code=303)
            except InventoryValidationError:
                abort(400)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_hosting_update_sync_pending", exc)
                return redirect(url_for("servers_manager.hosting_detail", hosting_key=hosting_key), code=303)

        @bp.post("/servers-manager/hostings/<hosting_key>/archive")
        def hosting_archive(hosting_key):
            _identity(context, context.services.audit)
            try:
                self._store.archive_hosting(hosting_key)
                flush_audit()
                self._store.sync_logical("hosting", hosting_key, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.hosting_index"), code=303)
            except InventoryValidationError:
                abort(400)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_hosting_archive_sync_pending", exc)
                return redirect(url_for("servers_manager.hosting_detail", hosting_key=hosting_key), code=303)

        @bp.get("/servers-manager/sites")
        def site_index():
            _identity(context, context.services.audit)
            retry_registry()
            rows, selected, selected_type, type_values = filter_rows(logical_rows("site"), host=True)
            return logical_page("site", "list", rows=rows, accounts=account_options(),
                filter_types=type_values, filters={"q":request.args.get("q", ""), "status":request.args.get("status", ""),
                    "environment":request.args.get("environment", ""), "account_id":selected, "host":request.args.get("host", ""), "type":selected_type},
                new_url=url_for("servers_manager.site_new"))

        @bp.get("/servers-manager/sites/new")
        def site_new():
            _identity(context, context.services.audit)
            return logical_page("site", "form", item=None, hostings=logical_hostings(),
                                available_accounts=account_options(),
                                action=url_for("servers_manager.site_create"))

        @bp.post("/servers-manager/sites")
        def site_create():
            _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                item = self._store.create_site(request.form, request.form.get("hosting_id", ""), "\n".join(selected))
                flush_audit()
                self._store.sync_logical("site", item["id"], self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.site_detail", site_id=item["id"]), code=303)
            except InventoryValidationError:
                abort(400)
            except Exception as exc:
                log_sync_pending("servers_manager_site_create_sync_pending", exc)
                return redirect(url_for("servers_manager.site_index"), code=303)

        @bp.get("/servers-manager/sites/<site_id>")
        def site_detail(site_id):
            _identity(context, context.services.audit)
            item = self._store._logical_get("site", site_id)
            if item is None:
                abort(404)
            hosting = self._store._logical_get("hosting", item["hosting_id"])
            pt = localized() == "pt"
            details = [("Tipo de aplicação" if pt else "Application type", item["application_type"]),
                       ("Estado" if pt else "Status", item["status"]),
                       ("Ambiente" if pt else "Environment", item["environment"]),
                       ("Alojamento" if pt else "Hosting", hosting["name"] if hosting else "—"),
                       ("Contas" if pt else "Accounts", format_accounts(item["accounts"])),
                       ("Outbox Registry (estado local)" if pt else "Registry outbox (local state)", item["registry_sync"]),
                       ("Criado" if pt else "Created", item["created_at"]),
                       ("Atualizado" if pt else "Updated", item["updated_at"]),
                       ("Descrição" if pt else "Description", item["description"])]
            children = [{"name":row["name"], "url":url_for("servers_manager.directory_detail", directory_key=row["id"]),
                         "extra":"document root" if any(site["id"] == site_id and site["is_document_root"] for site in row["sites"]) else ""}
                        for row in self._store.list_directories() if site_id in row["site_ids"]]
            children.extend({"name":row["name"], "url":url_for("servers_manager.database_detail", db_key=row["id"]), "extra":"database"}
                            for row in self._store.list_databases() if site_id in row["site_ids"])
            return logical_page("site", "detail", item=item, details=details, children=children,
                children_label="Diretórios e bases de dados" if pt else "Directories and databases",
                edit_url=url_for("servers_manager.site_edit", site_id=site_id),
                archive_url=url_for("servers_manager.site_archive", site_id=site_id),
                registry_status_panel=registry_status_panel("site", site_id, item["accounts"],
                    "pt" if pt else "en", label=item["name"]))

        @bp.get("/servers-manager/sites/<site_id>/edit")
        def site_edit(site_id):
            _identity(context, context.services.audit)
            item = self._store._logical_get("site", site_id)
            if item is None:
                abort(404)
            return logical_page("site", "form", item=item, hostings=logical_hostings(),
                available_accounts=account_options(),
                action=url_for("servers_manager.site_update", site_id=site_id))

        @bp.post("/servers-manager/sites/<site_id>")
        def site_update(site_id):
            _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                self._store.update_site(site_id, request.form, request.form.get("hosting_id", ""), "\n".join(selected))
                flush_audit()
                self._store.sync_logical("site", site_id, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.site_detail", site_id=site_id), code=303)
            except InventoryValidationError:
                abort(400)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_site_update_sync_pending", exc)
                return redirect(url_for("servers_manager.site_detail", site_id=site_id), code=303)

        @bp.post("/servers-manager/sites/<site_id>/archive")
        def site_archive(site_id):
            _identity(context, context.services.audit)
            try:
                self._store.archive_site(site_id)
                flush_audit()
                self._store.sync_logical("site", site_id, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.site_index"), code=303)
            except InventoryValidationError:
                abort(400)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_site_archive_sync_pending", exc)
                return redirect(url_for("servers_manager.site_detail", site_id=site_id), code=303)

        def directory_page(mode, **values):
            pt = localized() == "pt"
            values.update(lang=localized(), mode=mode,
                title="Diretórios e raízes documentais" if pt else "Directories and document roots",
                hosts=self._store.list_hosts("directory"),
                hostings=[row for row in self._store.list_hostings() if row["status"] == "active"],
                sites=[row for row in self._store.list_sites() if row["status"] == "active"],
                accounts=account_options())
            values.setdefault("filters", {"q":"", "status":"", "environment":"", "account_id":"", "host":"", "type":""})
            return _render_shell(_DIRECTORY_PAGE, **values)

        @bp.get("/servers-manager/directories")
        def directory_index():
            _identity(context, context.services.audit)
            retry_registry()
            rows, selected, selected_type, type_values = filter_rows(self._store.list_directories(), host=True)
            return directory_page("list", rows=rows, filters={"q":request.args.get("q", ""),
                "status":request.args.get("status", ""), "environment":request.args.get("environment", ""),
                "account_id":selected, "host":request.args.get("host", ""), "type":selected_type}, filter_types=type_values)

        @bp.get("/servers-manager/directories/new")
        def directory_new():
            _identity(context, context.services.audit)
            return directory_page("form", item=None, action=url_for("servers_manager.directory_create"))

        @bp.post("/servers-manager/directories")
        def directory_create():
            _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                host_kind, host_id = parse_host_ref(request.form.get("host_ref"))
                item = self._store.create_directory(request.form, host_kind, host_id,
                    request.form.get("hosting_id", ""), "\n".join(selected),
                    request.form.getlist("site_ids"), request.form.getlist("document_root_site_ids"))
                flush_audit()
                retry_registry()
                self._store.sync_directory(item["id"], self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.directory_detail", directory_key=item["id"]), code=303)
            except InventoryValidationError:
                abort(400)
            except Exception as exc:
                log_sync_pending("servers_manager_directory_create_sync_pending", exc)
                return redirect(url_for("servers_manager.directory_index"), code=303)

        @bp.get("/servers-manager/directories/<directory_key>")
        def directory_detail(directory_key):
            _identity(context, context.services.audit)
            item = self._store.directory_detail(directory_key)
            if item is None:
                abort(404)
            pt = localized() == "pt"
            details = [("Tipo" if pt else "Type", item["directory_type"]),
                       ("Caminho absoluto privado" if pt else "Private absolute path", item["path"]),
                       ("Estilo do caminho" if pt else "Path style", item["path_style"]),
                       ("Anfitrião direto" if pt else "Direct host", f"{item['host_name']} ({item['host_kind']})"),
                       ("Alojamento" if pt else "Hosting", item["hosting_name"]),
                       ("Estado" if pt else "Status", item["status"]),
                       ("Ambiente" if pt else "Environment", item["environment"]),
                       ("Contas" if pt else "Accounts", ", ".join(item["accounts"])),
                       ("Registry" if pt else "Registry", item["registry_sync"])]
            host = next((row for row in self._store.list_hosts("directory")
                if row["id"] == item["host_id"] and row["kind"] == item["host_kind"]), None)
            direct_host = None
            if host:
                direct_host = {"url":url_for("servers_manager.detail", server_id=host["id"])
                    if host["kind"] == "server" else url_for("servers_manager.instance_detail", instance_id=host["id"])}
            hosting = self._store._logical_get("hosting", item["hosting_id"]) if item["hosting_id"] else None
            if hosting:
                hosting["url"] = url_for("servers_manager.hosting_detail", hosting_key=hosting["id"])
            related = []
            if hosting:
                related.append({"name":hosting["name"], "url":hosting["url"], "extra":""})
            related.extend({"name":site["name"], "url":url_for("servers_manager.site_detail", site_id=site["id"]),
                            "extra":"document root" if site["is_document_root"] else ""} for site in item["sites"])
            return directory_page("detail", item=item, details=details, direct_host=direct_host,
                hosting=hosting, related=related,
                registry_status_panel=registry_status_panel("directory", directory_key,
                    item["accounts"], "pt" if pt else "en", label=item["name"]))

        @bp.get("/servers-manager/directories/<directory_key>/edit")
        def directory_edit(directory_key):
            _identity(context, context.services.audit)
            item = self._store.get_directory(directory_key)
            if item is None:
                abort(404)
            return directory_page("form", item=item,
                action=url_for("servers_manager.directory_update", directory_key=directory_key))

        @bp.post("/servers-manager/directories/<directory_key>")
        def directory_update(directory_key):
            _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                host_kind, host_id = parse_host_ref(request.form.get("host_ref"))
                self._store.update_directory(directory_key, request.form, host_kind, host_id,
                    request.form.get("hosting_id", ""), "\n".join(selected),
                    request.form.getlist("site_ids"), request.form.getlist("document_root_site_ids"))
                flush_audit()
                retry_registry()
                self._store.sync_directory(directory_key, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.directory_detail", directory_key=directory_key), code=303)
            except InventoryValidationError:
                abort(400)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_directory_update_sync_pending", exc)
                return redirect(url_for("servers_manager.directory_detail", directory_key=directory_key), code=303)

        @bp.post("/servers-manager/directories/<directory_key>/archive")
        def directory_archive(directory_key):
            _identity(context, context.services.audit)
            try:
                self._store.archive_directory(directory_key)
                flush_audit()
                self._store.sync_directory(directory_key, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.directory_index"), code=303)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_directory_archive_sync_pending", exc)
                return redirect(url_for("servers_manager.directory_detail", directory_key=directory_key), code=303)

        def database_page(kind, mode, **values):
            pt = localized() == "pt"
            service = kind == "service"
            values.update(lang=localized(), kind=kind, mode=mode,
                title=("Serviços de bases de dados" if pt else "Database services") if service else ("Bases de dados" if pt else "Databases"),
                add_label=("Registar serviço" if pt else "Register service") if service else ("Registar base" if pt else "Register database"),
                empty=("Ainda não existem serviços de bases de dados." if pt else "No database services yet.") if service else ("Ainda não existem bases de dados." if pt else "No databases yet."),
                accounts=account_options(), hosts=self._store.list_hosts("database_service"),
                account_hint=("Cada conta selecionada tem de estar associada ao anfitrião escolhido (quando definido)." if pt else
                              "Each selected account must already be associated with the chosen host, when set.") if service else
                             ("Cada conta selecionada tem de estar associada ao serviço principal e aos sites escolhidos." if pt else
                              "Each selected account must already be associated with the primary service and selected sites."),
                services=[row for row in self._store.list_database_services() if row["status"] == "active"],
                sites=[row for row in self._store.list_sites() if row["status"] == "active"])
            values.setdefault("children", [])
            values.setdefault("error", False)
            values.setdefault("filter_types", [])
            values.setdefault("filters", {"q":"", "status":"", "environment":"", "account_id":"", "host":"", "type":""})
            if mode == "list":
                if service:
                    rows = self._store.list_database_services()
                    values["new_url"] = url_for("servers_manager.database_service_new")
                    values["headers"] = (["Nome", "Motor", "Anfitrião", "Contas", "Bases", "Estado administrativo", "Registry"] if pt else
                                          ["Name", "Engine", "Host", "Accounts", "Databases", "Administrative status", "Registry"])
                    for row in rows:
                        row["url"] = url_for("servers_manager.database_service_detail", service_key=row["id"])
                        row["values"] = [row["engine"] + (" " + row["engine_version"] if row["engine_version"] else ""),
                            row["host_name"] if row["host_kind"] else ("Externo" if pt else "External"),
                            format_accounts(row["accounts"]), row["database_count"], row["status"], row["registry_sync"]]
                else:
                    rows = self._store.list_databases()
                    engine_by_service = {service["id"]:service["engine"] for service in self._store.list_database_services()}
                    values["new_url"] = url_for("servers_manager.database_new")
                    values["headers"] = (["Nome", "Nome real (privado)", "Serviço", "Sites", "Contas", "Estado administrativo", "Registry"] if pt else
                                          ["Name", "Real name (private)", "Service", "Sites", "Accounts", "Administrative status", "Registry"])
                    for row in rows:
                        row["url"] = url_for("servers_manager.database_detail", db_key=row["id"])
                        row["database_engine"] = engine_by_service.get(row["database_service_id"], "")
                        row["values"] = [row["database_name"], row["database_service_name"], ", ".join(row["sites"]),
                                         format_accounts(row["accounts"]), row["status"], row["registry_sync"]]
                rows, selected, selected_type, type_values = filter_rows(rows, host=True)
                values["rows"] = rows
                values["filter_types"] = type_values
                values["filters"] = {"q":request.args.get("q", ""), "status":request.args.get("status", ""),
                    "environment":request.args.get("environment", ""), "account_id":selected, "host":request.args.get("host", ""), "type":selected_type}
            return _render_shell(_DATABASE_PAGE, **values)

        @bp.get("/servers-manager/database-services")
        def database_service_index():
            _identity(context, context.services.audit)
            retry_registry()
            return database_page("service", "list")

        @bp.get("/servers-manager/database-services/new")
        def database_service_new():
            _identity(context, context.services.audit)
            return database_page("service", "form", item=None,
                                 action=url_for("servers_manager.database_service_create"))

        @bp.post("/servers-manager/database-services")
        def database_service_create():
            identity = _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                host_ref = request.form.get("host_ref", "")
                host_kind, host_id = parse_host_ref(host_ref) if host_ref else (None, None)
                retry_registry()
                result = self._application.create_database_service(
                    identity=identity, account_ids="\n".join(selected),
                    form=request.form, host_kind=host_kind, host_id=host_id)
                target = url_for("servers_manager.database_service_detail",
                                 service_key=result["resource"]["local_id"])
                if (result["effects"]["audit"] != "synced"
                        or result["effects"]["registry"] != "synced"):
                    target += "?error=sync"
                return redirect(target, code=303)
            except InventoryValidationError:
                abort(400)
            except Exception as exc:
                log_sync_pending("servers_manager_database_service_create_sync_pending", exc)
                return redirect(url_for("servers_manager.database_service_index"), code=303)

        @bp.get("/servers-manager/database-services/<service_key>")
        def database_service_detail(service_key):
            _identity(context, context.services.audit)
            item = self._store.get_database_service(service_key)
            if item is None:
                abort(404)
            pt = localized() == "pt"
            host_name = "Externo" if item["host_kind"] is None and pt else "External" if item["host_kind"] is None else next(
                (row["name"] for row in self._store.list_hosts("database_service") if row["kind"] == item["host_kind"] and row["id"] == item["host_id"]), "—")
            details = [("Nome" if pt else "Name", item["name"]), ("Motor" if pt else "Engine", item["engine"]), ("Versão" if pt else "Version", item["engine_version"]),
                       ("Anfitrião" if pt else "Host", host_name), ("Endpoint administrativo" if pt else "Administrative endpoint", item["endpoint"]),
                       ("Porta" if pt else "Port", item["port"]), ("Protocolo" if pt else "Protocol", item["protocol"]),
                       ("Propriedade" if pt else "Ownership", item["ownership"]),
                       ("Estado administrativo" if pt else "Administrative status", item["status"]),
                       ("Ambiente" if pt else "Environment", item["environment"]),
                       ("Contas" if pt else "Accounts", format_accounts(item["accounts"])),
                       ("Outbox Registry (estado local)" if pt else "Registry outbox (local state)", item["registry_sync"]),
                       ("Descrição" if pt else "Description", item["description"])]
            children = [{"name": d["name"], "url": url_for("servers_manager.database_detail", db_key=d["id"]),
                         "extra": d["database_name"]} for d in self._store.list_databases() if d["database_service_id"] == service_key]
            return database_page("service", "detail", item=item, details=details, children=children,
                children_label="Bases registadas" if pt else "Registered databases",
                edit_url=url_for("servers_manager.database_service_edit", service_key=service_key),
                archive_url=url_for("servers_manager.database_service_archive", service_key=service_key),
                registry_status_panel=registry_status_panel("database_service", service_key,
                    item["accounts"], "pt" if pt else "en", label=item["name"]),
                error=request.args.get("error") == "sync")

        @bp.get("/servers-manager/database-services/<service_key>/edit")
        def database_service_edit(service_key):
            _identity(context, context.services.audit)
            item = self._store.get_database_service(service_key)
            if item is None:
                abort(404)
            return database_page("service", "form", item=item,
                                 action=url_for("servers_manager.database_service_update", service_key=service_key))

        @bp.post("/servers-manager/database-services/<service_key>")
        def database_service_update(service_key):
            _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                host_ref = request.form.get("host_ref", "")
                host_kind, host_id = parse_host_ref(host_ref) if host_ref else (None, None)
                self._store.update_database_service(service_key, request.form, host_kind, host_id, "\n".join(selected))
                flush_audit()
                retry_registry()
                self._store.sync_database_resource("database_service", service_key, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.database_service_detail", service_key=service_key), code=303)
            except InventoryValidationError:
                abort(400)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_database_service_update_sync_pending", exc)
                return redirect(url_for("servers_manager.database_service_detail", service_key=service_key), code=303)

        @bp.post("/servers-manager/database-services/<service_key>/archive")
        def database_service_archive(service_key):
            _identity(context, context.services.audit)
            try:
                self._store.archive_database_service(service_key)
                flush_audit()
                self._store.sync_database_resource("database_service", service_key, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.database_service_index"), code=303)
            except InventoryValidationError:
                abort(400)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_database_service_archive_sync_pending", exc)
                return redirect(url_for("servers_manager.database_service_detail", service_key=service_key), code=303)

        @bp.get("/servers-manager/databases")
        def database_index():
            _identity(context, context.services.audit)
            retry_registry()
            return database_page("database", "list")

        @bp.get("/servers-manager/databases/new")
        def database_new():
            _identity(context, context.services.audit)
            return database_page("database", "form", item=None, action=url_for("servers_manager.database_create"))

        @bp.post("/servers-manager/databases")
        def database_create():
            _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                item = self._store.create_database(request.form, request.form.get("database_service_id", ""),
                    "\n".join(selected), request.form.getlist("site_ids"))
                flush_audit()
                retry_registry()
                self._store.sync_database_resource("database", item["id"], self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.database_detail", db_key=item["id"]), code=303)
            except InventoryValidationError:
                abort(400)
            except Exception as exc:
                log_sync_pending("servers_manager_database_create_sync_pending", exc)
                return redirect(url_for("servers_manager.database_index"), code=303)

        @bp.get("/servers-manager/databases/<db_key>")
        def database_detail(db_key):
            _identity(context, context.services.audit)
            item = self._store.get_database(db_key)
            if item is None:
                abort(404)
            pt = localized() == "pt"
            service = self._store.get_database_service(item["database_service_id"])
            sites = {row["id"]: row["name"] for row in self._store.list_sites()}
            details = [("Nome administrativo" if pt else "Administrative name", item["name"]),
                       ("Nome real (privado)" if pt else "Real name (private)", item["database_name"]),
                       ("Serviço principal" if pt else "Primary service", service["name"] if service else "—"),
                       ("Estado administrativo" if pt else "Administrative status", item["status"]),
                       ("Ambiente" if pt else "Environment", item["environment"]),
                       ("Contas" if pt else "Accounts", format_accounts(item["accounts"])),
                       ("Sites associados" if pt else "Associated sites", ", ".join(sites.get(site, "—") for site in item["site_ids"])),
                       ("Outbox Registry (estado local)" if pt else "Registry outbox (local state)", item["registry_sync"]),
                       ("Descrição" if pt else "Description", item["description"])]
            children = [{"name": sites.get(site, "—"), "url": url_for("servers_manager.site_detail", site_id=site), "extra": ""}
                        for site in item["site_ids"]]
            return database_page("database", "detail", item=item, details=details, children=children,
                children_label="Sites associados" if pt else "Associated sites",
                edit_url=url_for("servers_manager.database_edit", db_key=db_key),
                archive_url=url_for("servers_manager.database_archive", db_key=db_key),
                registry_status_panel=registry_status_panel("database", db_key,
                    item["accounts"], "pt" if pt else "en", label=item["name"]))

        @bp.get("/servers-manager/databases/<db_key>/edit")
        def database_edit(db_key):
            _identity(context, context.services.audit)
            item = self._store.get_database(db_key)
            if item is None:
                abort(404)
            return database_page("database", "form", item=item,
                                 action=url_for("servers_manager.database_update", db_key=db_key))

        @bp.post("/servers-manager/databases/<db_key>")
        def database_update(db_key):
            _identity(context, context.services.audit)
            try:
                selected = request.form.getlist("account_ids")
                validate_accounts("\n".join(selected))
                self._store.update_database(db_key, request.form, request.form.get("database_service_id", ""),
                    "\n".join(selected), request.form.getlist("site_ids"))
                flush_audit()
                retry_registry()
                self._store.sync_database_resource("database", db_key, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.database_detail", db_key=db_key), code=303)
            except InventoryValidationError:
                abort(400)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_database_update_sync_pending", exc)
                return redirect(url_for("servers_manager.database_detail", db_key=db_key), code=303)

        @bp.post("/servers-manager/databases/<db_key>/archive")
        def database_archive(db_key):
            _identity(context, context.services.audit)
            try:
                self._store.archive_database(db_key)
                flush_audit()
                self._store.sync_database_resource("database", db_key, self._resources, self._account_resolver)
                return redirect(url_for("servers_manager.database_index"), code=303)
            except KeyError:
                abort(404)
            except Exception as exc:
                log_sync_pending("servers_manager_database_archive_sync_pending", exc)
                return redirect(url_for("servers_manager.database_detail", db_key=db_key), code=303)

        context.add_blueprint(bp, policies={
            "language_bridge_asset": {"GET": "core:authenticated", "HEAD": "core:authenticated"},
            "index": {"GET": "core:authenticated"},
            "new_server": {"GET": "core:authenticated"},
            "add_port_preset": {"POST": "core:authenticated"},
            "create": {"POST": "core:authenticated"},
            "detail": {"GET": "core:authenticated"},
            "edit": {"GET": "core:authenticated"},
            "update": {"POST": "core:authenticated"},
            "archive": {"POST": "core:authenticated"},
            "instance_index": {"GET": "core:authenticated"},
            "instance_new": {"GET": "core:authenticated"},
            "instance_create": {"POST": "core:authenticated"},
            "instance_detail": {"GET": "core:authenticated"},
            "instance_edit": {"GET": "core:authenticated"},
            "instance_update": {"POST": "core:authenticated"},
            "instance_archive": {"POST": "core:authenticated"},
            "hosting_index": {"GET": "core:authenticated"},
            "hosting_new": {"GET": "core:authenticated"},
            "hosting_create": {"POST": "core:authenticated"},
            "hosting_detail": {"GET": "core:authenticated"},
            "hosting_registry_server_id": {"GET": "core:authenticated"},
            "registry_reconcile": {"POST": "core:authenticated"},
            "hosting_edit": {"GET": "core:authenticated"},
            "hosting_update": {"POST": "core:authenticated"},
            "hosting_archive": {"POST": "core:authenticated"},
            "hosting_measure": {"POST": "core:authenticated"},
            "site_index": {"GET": "core:authenticated"},
            "site_new": {"GET": "core:authenticated"},
            "site_create": {"POST": "core:authenticated"},
            "site_detail": {"GET": "core:authenticated"},
            "site_edit": {"GET": "core:authenticated"},
            "site_update": {"POST": "core:authenticated"},
            "site_archive": {"POST": "core:authenticated"},
            "directory_index": {"GET": "core:authenticated"},
            "directory_new": {"GET": "core:authenticated"},
            "directory_create": {"POST": "core:authenticated"},
            "directory_detail": {"GET": "core:authenticated"},
            "directory_edit": {"GET": "core:authenticated"},
            "directory_update": {"POST": "core:authenticated"},
            "directory_archive": {"POST": "core:authenticated"},
            "database_service_index": {"GET": "core:authenticated"},
            "database_service_new": {"GET": "core:authenticated"},
            "database_service_create": {"POST": "core:authenticated"},
            "database_service_detail": {"GET": "core:authenticated"},
            "database_service_edit": {"GET": "core:authenticated"},
            "database_service_update": {"POST": "core:authenticated"},
            "database_service_archive": {"POST": "core:authenticated"},
            "database_index": {"GET": "core:authenticated"},
            "database_new": {"GET": "core:authenticated"},
            "database_create": {"POST": "core:authenticated"},
            "database_detail": {"GET": "core:authenticated"},
            "database_edit": {"GET": "core:authenticated"},
            "database_update": {"POST": "core:authenticated"},
            "database_archive": {"POST": "core:authenticated"},
        })
        context.add_menu_item({"key": "servers-manager.home", "label": {"pt": "Servidores", "en": "Servers Manager"}, "endpoint": "servers_manager.index", "roles": ["superadmin"]})

    def initialize(self, _context):
        if self._store is None or self._resources is None:
            raise RuntimeError("servers_manager_not_registered")
        try:
            self._store.flush_audit(_context.services.audit, self._account_resolver)
        except Exception:
            pass

    def shutdown(self, _context):
        return None


def create_plugin():
    return ServersManagerPlugin()
