"""Core 2.0 Phase B administration and versioned API routes.

All handlers share the host AdministrationStore and require the current Core
Superadmin identity. These routes only record desired service associations;
they never provision remote resources.
"""
from __future__ import annotations

import json
import secrets
import re
import sqlite3
from decimal import Decimal
from collections.abc import Mapping
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from flask import abort, current_app, g, jsonify, redirect, render_template, request, url_for
from werkzeug.exceptions import HTTPException
from werkzeug.routing import BuildError

from .contracts import AuthorizationDecision, AuthorizationRequest
from .customer_storage import CustomerStorageError, quota_bytes


CORE_FEATURES = {
    "core.client_services": ("Área de serviços do cliente", "Client services area"),
    "core.account_selection": ("Seleção segura de conta", "Secure account selection"),
}
CORE_CAPABILITIES = {
    "servers:view": ("Consultar inventário de servidores", "View server inventory"),
}


def _customer_operation_failure_diagnostic(exc):
    """Return only an allowlisted failure category and safe schema identifier.

    Exception messages can contain SQL or submitted values, so they must never
    be copied into operational logs. SQLite object names are emitted only when
    they match a Core-owned identifier.
    """
    category = "unexpected_failure"
    schema_object = None
    if isinstance(exc, sqlite3.OperationalError):
        category = "sqlite_operational_error"
        message = str(exc).casefold()
        for pattern, safe_category in (
            (r"no such table: (core_[a-z0-9_]{1,80})", "sqlite_schema_missing_table"),
            (r"no such column: (core_[a-z0-9_]{1,80})", "sqlite_schema_missing_column"),
        ):
            match = re.fullmatch(pattern, message)
            if match:
                category = safe_category
                schema_object = match.group(1)
                break
        if "database is locked" in message or "database is busy" in message:
            category = "sqlite_busy"
        elif "database or disk is full" in message:
            category = "sqlite_storage_full"
    elif isinstance(exc, sqlite3.DatabaseError):
        category = "sqlite_database_error"
    elif isinstance(exc, AttributeError):
        category = "attribute_error"
    elif isinstance(exc, TypeError):
        category = "type_error"
    elif isinstance(exc, OSError):
        category = "os_error"
    return category, schema_object

# Labels and scopes below are backed by the active plugin route policies and
# service ownership. Unmapped capabilities stay verbatim in the advanced area.
_CAPABILITY_UI = {
    "email:view": ("Email", "Consultar", "Consulta os domínios e caixas associados à conta. Não permite alterações."),
    "email:manage": ("Email", "Gerir", "Permite gerir os recursos de email associados à conta, dentro das operações disponíveis."),
    "sql-manager:view": ("Bases de dados", "Consultar", "Consulta apenas as bases associadas à conta. Cada pedido volta a validar a autorização."),
    "sql-manager:manage": ("Bases de dados", "Gerir", "Permite operações de gestão suportadas nas bases associadas à conta."),
    "sql-manager:delete": ("Bases de dados", "Remover", "Permite remover recursos SQL associados à conta, quando a operação está disponível."),
    "sql-manager:sql-write": ("Bases de dados", "Alterar dados", "Permite executar operações de escrita nas bases autorizadas. Não concede acesso a outras contas."),
    "domain-watcher:view": ("Domínios", "Consultar", "Consulta os domínios incluídos no âmbito autorizado da conta."),
    "domain-watcher:add": ("Domínios", "Adicionar", "Permite adicionar domínios ao âmbito da conta, sujeito às validações do módulo."),
    "domain-watcher:manage": ("Domínios", "Gerir", "Permite gerir os domínios autorizados da conta."),
    "sftp-manager:view": ("SFTP", "Consultar", "Consulta o acesso SFTP associado à conta."),
    "sftp-manager:create": ("SFTP", "Criar", "Permite criar acessos SFTP no âmbito autorizado da conta."),
    "sftp-manager:replace-key": ("SFTP", "Substituir chave", "Permite substituir a chave de um acesso SFTP autorizado."),
    "sftp-manager:revoke": ("SFTP", "Revogar", "Permite revogar um acesso SFTP autorizado."),
    "ticker:view": ("Suporte", "Consultar pedidos", "Consulta pedidos de suporte da conta autorizada."),
    "ticker:create": ("Suporte", "Criar pedidos", "Permite abrir pedidos de suporte em nome da conta autorizada."),
    "ticker:reply": ("Suporte", "Responder", "Permite responder a pedidos pertencentes à conta autorizada."),
}

# These capabilities are administrative or are not fully described by active
# client routes. Keep them available without presenting them as routine access.
_ADVANCED_CAPABILITIES = {
    "settings:infrastructure-view": "maily",
    "settings:infrastructure-manage": "maily",
    "domain-watcher:admin": "domain-watcher",
    "domain-watcher:preferences": "domain-watcher",
    "sftp-manager:admin": "sftp-manager",
    "sftp-manager:agents": "sftp-manager",
    "sql-manager:admin": "sql-manager",
    "ticker:manage": "ticker",
    "ticker:admin": "ticker",
}

_FEATURE_OWNERS = {
    "reference.status": "core2-reference", "email-domain-catalogue": "maily",
    "mailbox-catalogue": "maily", "read-only-stalwart-diagnostics": "maily",
    "servers.inventory": "servers-manager", "servers.instances": "servers-manager",
    "servers.hostings": "servers-manager", "servers.sites": "servers-manager",
    "servers.directories": "servers-manager", "servers.databases": "servers-manager",
    "sftp.access.manage": "sftp-manager", "sql-manager.databases": "sql-manager",
    "sql-manager.users": "sql-manager", "sql-manager.quotas": "sql-manager",
    "sql-manager.phpmyadmin_signon": "sql-manager", "sql-manager.phpmyadmin_write": "sql-manager",
    "ticker.support": "ticker",
}

_CLIENT_SERVICE_PRESENTATION = {
    "maily": ("Email", "Email", "Gerir domínios e caixas de correio.",
              "Manage your domains and mailboxes."),
    "backup-manager": ("Backups", "Backups", "Consultar os backups disponíveis para a conta.",
                       "Review the backups available to this account."),
    "sftp-manager": ("SFTP", "SFTP", "Gerir os acessos de ficheiros autorizados.",
                     "Manage authorized file access."),
    "sql-manager": ("Bases de dados", "Databases", "Gerir as bases de dados autorizadas.",
                    "Manage authorized databases."),
    "domain-watcher": ("Domínios", "Domains", "Consultar os domínios associados à conta.",
                       "Review domains associated with this account."),
    "servers-manager": ("Alojamento", "Hosting", "Consultar os serviços de alojamento disponíveis.",
                        "Review available hosting services."),
    "ticker": ("Suporte", "Support", "Consultar e acompanhar os pedidos de suporte.",
               "Review and track support requests."),
}

# Official plugin service-to-navigation bindings where the stable service key
# and the plugin's user-facing navigation key intentionally differ.
_SERVICE_NAVIGATION_KEYS = {
    "backup-manager.archives": {"backup.client"},
    "sftp-manager.access": {"sftp-manager.home"},
    "sql-manager.sql": {"sql-manager.home"},
    "servers-manager.inventory": {"servers-manager.home"},
}


def _client_service_cards(manager, identity, rows, app):
    """Project contracted account services onto authorized, official plugin entry points."""
    menus_by_plugin = {}
    for item in getattr(manager, "menus", ()):
        plugin_id = item.get("plugin_id")
        roles = item.get("roles", ())
        if plugin_id and (not roles or "client" in roles):
            menus_by_plugin.setdefault(plugin_id, []).append(item)

    cards = []
    for row in rows:
        if row.get("catalog_status") != "active" or row.get("status") in {"ended", "inactive"}:
            continue
        plugin_id = row.get("plugin_id")
        if not isinstance(plugin_id, str) or not plugin_id:
            continue
        source = getattr(manager, "sources", {}).get(plugin_id)
        enabled = (getattr(manager, "states", {}).get(plugin_id) == "enabled"
                   and source is not None)
        presentation = _CLIENT_SERVICE_PRESENTATION.get(plugin_id)
        if presentation is None:
            # Unknown services may still be shown, but never expose technical catalog names.
            title_pt = title_en = "Serviço"
            description_pt = "Serviço associado à conta."
            description_en = "Service associated with this account."
        else:
            title_pt, title_en, description_pt, description_en = presentation

        entry_point = None
        setup_entry_point = None
        denied = False
        if enabled:
            declared = {entry.get("key"): entry for entry in
                        getattr(source.manifest, "navigation", ())}
            for menu in menus_by_plugin.get(plugin_id, ()):
                declaration = declared.get(menu.get("key"))
                if (declaration is None
                        or declaration.get("permission") != menu.get("permission")
                        or set(declaration.get("roles", ())) != set(menu.get("roles", ()))):
                    continue
                if menu.get("endpoint") not in app.view_functions:
                    continue
                try:
                    path = url_for(menu["endpoint"])
                except (BuildError, KeyError):
                    continue
                if not path.startswith("/") or path.startswith("//") or "\\" in path:
                    continue
                if path != declaration.get("path"):
                    continue
                try:
                    decision = manager.services.authorization.authorize(AuthorizationRequest(
                        identity=identity,
                        permission=menu.get("permission") or "core:authenticated"))
                except Exception:
                    denied = True
                    continue
                if isinstance(decision, AuthorizationDecision) and decision.allowed is True:
                    candidate = {"path": path, "label": menu["label"],
                                 "key": menu.get("key", "")}
                    if any(marker in candidate["key"].casefold()
                           for marker in (".setup", ".configure", ".configuration")):
                        setup_entry_point = candidate
                    elif entry_point is None:
                        entry_point = candidate
                else:
                    denied = True

        service_status = row.get("status")
        if service_status == "suspended":
            state = "suspended"
        elif service_status == "unprovisioned" and setup_entry_point:
            state, entry_point = "setup", setup_entry_point
        elif service_status in {"active", "unprovisioned"} and entry_point:
            state = "available"
        elif denied:
            state = "denied"
        elif not enabled:
            state = "unavailable"
        else:
            state = "unavailable"
        cards.append({
            "title_pt": title_pt, "title_en": title_en,
            "description_pt": description_pt, "description_en": description_en,
            "icon": {"maily": "✉", "backup-manager": "◷", "sftp-manager": "⇄",
                     "sql-manager": "▤", "domain-watcher": "◎",
                     "servers-manager": "⌂", "ticker": "◉"}.get(plugin_id, "◇"),
            "state": state,
            "path": entry_point["path"] if entry_point and state in {"available", "setup"} else None,
            "action_pt": "Configurar acesso" if state == "setup" else "Abrir serviço",
            "action_en": "Set up access" if state == "setup" else "Open service",
        })
    return cards


def _context():
    manager = current_app.extensions.get("47flare.plugin_manager")
    if manager is None:
        abort(503)
    identity = manager.services.identity.current_identity()
    if identity is None or identity.authenticated is not True:
        abort(401)
    if identity.role != "superadmin":
        abort(403)
    try:
        decision = manager.services.authorization.authorize(
            AuthorizationRequest(identity=identity, permission="admin:core"))
    except Exception:
        abort(403)
    if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
        abort(403)
    return identity, manager


def _catalog(manager):
    capabilities = dict(CORE_CAPABILITIES)
    features = dict(CORE_FEATURES)
    plugins = []
    for plugin_id, state in sorted(manager.states.items()):
        source = manager.sources.get(plugin_id)
        if state != "enabled" or source is None:
            continue
        manifest = source.manifest
        plugins.append({"id": plugin_id, "version": manifest.version,
                        "services": list(manifest.services)})
        for capability in manifest.permissions:
            capabilities[capability] = (capability, capability)
        for feature in manifest.features:
            features[feature] = (feature, feature)
    return capabilities, features, plugins


def _approved_service_key(manager, plugin_id, service_key, available_plugins):
    """Bind a declared service key to its active, host-approved owner."""
    if service_key is None:
        return None
    if not isinstance(service_key, str):
        raise ValueError("service_declaration_unavailable")
    service_key = service_key.strip()
    if not service_key:
        return None
    if not isinstance(plugin_id, str) or plugin_id not in available_plugins:
        raise ValueError("service_declaration_unavailable")
    source = manager.sources.get(plugin_id)
    if (source is None or manager.states.get(plugin_id) != "enabled"
            or service_key not in source.manifest.services):
        raise ValueError("service_declaration_unavailable")
    return service_key


def _catalog_service(store, service_id):
    return next((row for row in store.snapshot()["service_catalog"]
                 if row["id"] == service_id), None)


def _feedback(exc):
    code = str(exc)
    known = {
        "email_already_registered": "O email pertence a uma identidade que não pode ser reutilizada como cliente.",
        "user_recovery_required": "A identidade está desativada e exige recuperação explícita antes da associação.",
        "membership_already_exists": "Esta identidade já está associada à conta.",
        "package_name_already_exists": "Já existe um pacote com esse nome.",
        "package_selection_conflict": "Seleciona um pacote existente ou define o pacote personalizado.",
        "capability_unavailable": "Uma das permissões selecionadas deixou de estar disponível.",
        "feature_unavailable": "Uma das funcionalidades selecionadas deixou de estar disponível.",
        "service_not_available": "Um dos serviços selecionados já não está disponível.",
        "plugin_unavailable": "O plugin responsável não está instalado e ativo; o serviço não pode ser associado.",
        "service_already_associated": "Esse serviço já está associado à conta.",
        "last_account_manager": "A operação impediria a conta de ter um administrador ativo.",
        "operation_key_conflict": "A chave de operação já foi utilizada com outros dados.",
        "record_not_available": "O registo selecionado já não está disponível.",
        "record_not_found": "O registo selecionado não foi encontrado.",
        "service_catalog_conflict": "Não foi possível guardar o serviço. Verifica se já existe.",
        "package_assignment_state_invalid": "O estado escolhido para o pacote não é válido.",
        "service_state_invalid": "O estado escolhido para o serviço não é válido.",
    }
    return known.get(code, "Não foi possível concluir a operação. Confirma os dados e tenta novamente.")


def _send_invite(store, identity, user_id):
    mailer = current_app.extensions.get("47flare.core_transactional_mailer")
    if mailer is None or not mailer.configured:
        return "mail_not_configured"
    reservation = store.prepare_activation_email(user_id, identity.subject_id)
    state = reservation.get("state")
    if state != "queued":
        return state
    from .transactional_mail import MailSubmission
    try:
        result = mailer.send_activation_invite(
            recipient=reservation["recipient"],
            display_name=reservation["display_name"], token=reservation["token"],
            expires_at=reservation["expires_at"])
    except Exception:
        result = MailSubmission("uncertain", "smtp_result_uncertain")
    if result.state not in {"sent", "failed", "uncertain"}:
        result = MailSubmission("uncertain", "smtp_result_uncertain")
    store.finish_activation_email(reservation["delivery_id"], result.state,
                                  result.error_code, actor=identity.subject_id)
    return result.state


_RESOURCE_TYPE_PRESENTATION = {
    "server": ("sites", "Servidor", "Server"),
    "virtual_machine": ("sites", "Máquina virtual", "Virtual machine"),
    "vm": ("sites", "Máquina virtual", "Virtual machine"),
    "container": ("sites", "Container", "Container"),
    "hosting": ("sites", "Alojamento", "Hosting"),
    "site": ("sites", "Site", "Site"),
    "domain": ("domains", "Domínio", "Domain"),
    "directory": ("other", "Diretório", "Directory"),
    "database_service": ("databases", "Serviço de bases de dados", "Database service"),
    "database": ("databases", "Base de dados", "Database"),
    "maily.domain": ("email", "Domínio de email", "Email domain"),
    "maily.mailbox": ("email", "Caixa de email", "Email mailbox"),
    "mailbox": ("email", "Caixa de email", "Mailbox"),
    "email_box": ("email", "Caixa de email", "Mailbox"),
    "backup": ("backups", "Cópia de segurança", "Backup"),
    "backup_set": ("backups", "Conjunto de cópias", "Backup set"),
    "backup_archive": ("backups", "Arquivo de cópias", "Backup archive"),
}
_RESOURCE_TYPE_LABELS = {
    kind: (presentation[1], presentation[2])
    for kind, presentation in _RESOURCE_TYPE_PRESENTATION.items()
}
_RESOURCE_AREA_LABELS = {
    "sites": ("Sites e alojamento", "Sites and hosting"),
    "domains": ("Domínios", "Domains"),
    "email": ("Email", "Email"),
    "databases": ("Bases de dados", "Databases"),
    "backups": ("Cópias de segurança", "Backups"),
    "other": ("Outros recursos", "Other resources"),
}
_RESOURCE_AREAS_BY_TYPE = {
    kind: presentation[0] for kind, presentation in _RESOURCE_TYPE_PRESENTATION.items()
}
_STORAGE_RESOURCE_PRESENTATION = {
    kind: presentation for kind, presentation in _RESOURCE_TYPE_PRESENTATION.items()
    if kind in {"site", "hosting", "database", "mailbox", "email_box", "maily.mailbox",
                "backup", "backup_set", "backup_archive"}
}


def _storage_resource_presentation(resource_type):
    """Single visual classification source for storage Registry resource types."""
    return _STORAGE_RESOURCE_PRESENTATION.get(resource_type,
                                              ("other", "Outro recurso", "Other resource"))
_RESOURCE_AREA_PLUGIN_IDS = {
    "sites": ("servers-manager", "sftp-manager"),
    "domains": ("domain-watcher",),
    "email": ("maily",),
    "databases": ("sql-manager",),
    "backups": ("backup-manager",),
    "other": (),
}
_SERVICE_LIMIT_LABELS = {
    ("maily.email", "mailboxes"): ("Máximo de caixas de email", "Email mailbox limit"),
    ("maily.email", "storage"): ("Armazenamento contratado para email", "Email storage limit"),
    ("sql-manager.sql", "databases"): ("Número máximo de bases de dados", "Database limit"),
    ("sql-manager.sql", "sql_users"): ("Número máximo de utilizadores SQL", "SQL user limit"),
}
_RESOURCE_STATUS_LABELS = {
    "active": ("Ativo", "Active"),
    "stale": ("Desatualizado", "Stale"),
    "revoked": ("Revogado", "Revoked"),
    "unavailable": ("Indisponível", "Unavailable"),
}


def _module_label(plugin_id, language="pt"):
    labels = {
        "maily": ("Email", "Email"), "sql-manager": ("Bases de dados", "Databases"),
        "domain-watcher": ("Domínios", "Domains"), "sftp-manager": ("SFTP", "SFTP"),
        "servers-manager": ("Sites e alojamento", "Sites and hosting"),
        "ticker": ("Suporte", "Support"), "core2-reference": ("Core", "Core"),
    }
    return labels.get(plugin_id, (plugin_id, plugin_id))[1 if language == "en" else 0]


def _service_owner(manager, service_key, declared_plugins):
    if not isinstance(service_key, str) or not service_key:
        return None
    for declared in declared_plugins:
        plugin_id = (declared.get("id") if isinstance(declared, dict)
                     else declared)
        if not isinstance(plugin_id, str) or not plugin_id:
            continue
        source = manager.sources.get(plugin_id)
        if (source is not None and manager.states.get(plugin_id) == "enabled"
                and service_key in source.manifest.services):
            return plugin_id
    return None


def _human_permission_label(value):
    known = _CAPABILITY_UI.get(value)
    return known[1] if known else value


def capability_presentation(value, language="pt"):
    """Return the existing human-facing label for a permission capability."""
    known = _CAPABILITY_UI.get(value)
    owner = _ADVANCED_CAPABILITIES.get(value)
    core_label = CORE_CAPABILITIES.get(value)
    return {
        "id": value,
        "group": ("Servers" if language == "en" and value == "servers:view" else
                  "Servidores" if core_label else known[0] if known else
                  _module_label(owner, language) if owner else
                  ("Other access" if language == "en" else "Outros acessos")),
        "label": (core_label[1] if language == "en" and core_label else
                  core_label[0] if core_label else known[1] if known else
                  _human_permission_label(value)),
        "description": (("View server inventory." if language == "en" else
                         "Permite consultar o inventário autorizado de servidores.") if core_label else
                        known[2] if known else
                        ("Permission declared by an enabled module; its effective scope is checked by that service."
                         if language == "en" else
                         "Permissão declarada por um módulo ativo; o serviço valida o âmbito efetivo.")),
    }


def _service_is_laboratory(service):
    """Classify only explicit provenance in existing service metadata."""
    text = " ".join((service.get("description") or "").casefold().split())
    explicit = (
        "serviço sintético temporário para validar o fluxo administrativo; sem provisionamento.",
        "dw-08 demo; account-scoped domain monitoring only; no infrastructure provisioning.",
        "synthetic dev inventory service for servers manager validation",
        "discardable synthetic service for ct 47003 sql manager validation over private tls; no production database.",
        "synthetic ticker service association for dev checks; no email or external resources.",
    )
    return text in explicit


def _safe_service_label(service):
    if service is None:
        return "Serviço indisponível"
    value = service.get("name")
    if (not isinstance(value, str) or not value.strip() or len(value) > 120
            or "://" in value or "/" in value or "\\" in value
            or re.search(r"(?i)(password|passwd|secret|token|credential|private.?key)", value)):
        return "Serviço associado"
    return value.strip()


def register_phase_b_routes(app, store, *, customer_storage=None, domain_ownership=None):
    def csrf_required():
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or csrf.validate_current_request() is not True:
            abort(400)

    def snapshot_context():
        identity, manager = _context()
        snapshot = store.snapshot()
        capabilities, features, plugins = _catalog(manager)
        return identity, manager, snapshot, capabilities, features, plugins

    def render_page(template, section):
        identity, manager, snapshot, capabilities, features, plugins = snapshot_context()
        language = request.args.get("lang") if request.args.get("lang") in {"pt", "en"} else (
            request.accept_languages.best_match(["pt", "en"]) or "pt")
        feature_rows = [{"id": key, "owner": _FEATURE_OWNERS.get(key),
                         "owner_label": _module_label(_FEATURE_OWNERS.get(key) or "", language),
                         "fundamental": key in CORE_FEATURES}
                        for key in features]
        permission_rows = [{"id": key,
                            "group": _CAPABILITY_UI.get(key, (None, None, None))[0],
                            "label": _CAPABILITY_UI.get(key, (None, key, None))[1],
                            "help": _CAPABILITY_UI.get(key, (None, None, None))[2],
                            "owner": _ADVANCED_CAPABILITIES.get(key)}
                           for key in capabilities]
        permission_owners = {
            "Email": "maily", "Bases de dados": "sql-manager",
            "Domínios": "domain-watcher", "SFTP": "sftp-manager", "Suporte": "ticker",
        }
        for row in permission_rows:
            row["owner"] = _ADVANCED_CAPABILITIES.get(row["id"]) or permission_owners.get(row["group"])
            row["owner_label"] = _module_label(row["owner"] or "", language)
            row["advanced"] = row["id"] in _ADVANCED_CAPABILITIES or not row["group"]
            if row["id"] == "servers:view":
                row.update(group="Sites e alojamento", label="Consultar inventário", help=
                           "Consulta o inventário visível no âmbito autorizado; não altera recursos.",
                           owner="servers-manager", owner_label=_module_label("servers-manager", language),
                           advanced=False)
            parts = row["id"].split(":")
            row["customer_default_allowed"] = not (
                row["id"].startswith(("admin:", "settings:"))
                or any(part in {"admin", "superadmin"} for part in parts)
                or row["id"] in {"sftp-manager:agents", "ticker:manage",
                                 "domain-watcher:preferences"})
            row["sensitive_default"] = any(part in {
                "delete", "restore", "purge", "destroy", "sql-write", "replace-key", "revoke"
            } for part in parts)
        # Core features are platform navigation/authentication primitives, not
        # commercial selections. Other features remain metadata-only until their
        # owner supplies a description suitable for customers.
        feature_rows = [row for row in feature_rows if not row["fundamental"]]
        service_catalog = [dict(row, owner_id=_service_owner(manager, row.get("service_key"), plugins),
                                owner_label=_module_label(
                                    _service_owner(manager, row.get("service_key"), plugins) or "",
                                    language))
                           for row in snapshot["service_catalog"]]
        declared_service_keys = {key for plugin in plugins for key in plugin["services"]}
        default_service_catalog = [row for row in service_catalog
                                   if row.get("status") == "active"
                                   and row.get("service_key") in declared_service_keys
                                   and (not row.get("plugin_id")
                                        or row.get("plugin_id") in {p["id"] for p in plugins})]
        response = current_app.make_response(render_template(
            template, data=snapshot, csrf=current_app.extensions["47flare.csrf"].token(),
            capabilities=capabilities, features=features, plugins=plugins,
            permission_rows=permission_rows, feature_rows=feature_rows,
            customer_default_permission_rows=[row for row in permission_rows
                                              if row["customer_default_allowed"]],
            service_is_laboratory=_service_is_laboratory,
            service_catalog=service_catalog,
            default_service_catalog=default_service_catalog,
            available_service_keys=sorted(declared_service_keys),
            section=section, language=language,
            error=request.args.get("error"),
            success=request.args.get("success"),
            mail_available=bool(current_app.extensions.get("47flare.core_transactional_mailer")
                                and current_app.extensions["47flare.core_transactional_mailer"].configured),
            operation_key=secrets.token_urlsafe(32)))
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/dashboard/admin/core/accounts/<account_id>/infrastructure")
    def core_account_infrastructure_page(account_id):
        identity, manager = _context()
        snapshot = store.snapshot()
        accounts = snapshot.get("accounts", ())
        account = next((row for row in accounts if row.get("id") == account_id), None)
        if account is None:
            abort(404)

        registry = current_app.extensions.get("47flare.resource_registry")
        registry_available = registry is not None
        try:
            projection = (registry.admin_account_snapshot(account_id) if registry
                         else {"resources": (), "relations": ()})
            service_rows = store.resource_services_for_account(account_id)
            storage_summary, storage_rows = (
                customer_storage.account_resource_rows(account_id)
                if customer_storage is not None else (None, ()))
        except Exception:
            current_app.logger.error("Core account infrastructure read failed")
            return "A infraestrutura da conta não está disponível.", 503

        def size_label(value):
            if value is None:
                return "Desconhecido / Unknown"
            return f"{value:,} bytes".replace(",", " ")

        storage_view = None
        if storage_summary is not None:
            unit = storage_summary["quota_unit"] or "GB"
            factor = 1_000_000_000 if unit == "GB" else 1_073_741_824

            def scaled_bytes(value):
                if value is None:
                    return "Desconhecido / Unknown"
                return f"{(Decimal(value) / factor):.3f} {unit}"

            storage_view = {
                "quota": size_label(storage_summary["quota_bytes"]),
                "unit": unit,
                "usage": size_label(storage_summary["usage"]["total_bytes"]),
                "known_usage": size_label(storage_summary["usage"]["known_bytes"]),
                "assigned": size_label(storage_summary["assigned_quota_bytes"]),
                "available": size_label(storage_summary["available_bytes"]),
                "backup": size_label(storage_summary["backup_usage"]["total_bytes"]),
                "backup_known_display": scaled_bytes(storage_summary["backup_usage"]["known_bytes"]),
                "estimated": size_label(storage_summary["estimated_usage"]["known_bytes"]),
                "estimated_display": (
                    scaled_bytes(storage_summary["estimated_usage"]["known_bytes"])
                    if storage_summary["estimated_usage"]["resource_count"]
                    else "Sem estimativa / No estimate"),
                "estimated_resources": storage_summary["estimated_usage"]["resource_count"],
                "estimated_unknown": storage_summary["estimated_usage"]["unknown_resources"],
                "email_count": storage_summary["email"]["mailbox_count"],
                "email_assigned": size_label(storage_summary["email"]["assigned_bytes"]),
                "email_assigned_display": scaled_bytes(storage_summary["email"]["assigned_bytes"]),
                "email_measured": size_label(storage_summary["email"]["measured_usage"]["total_bytes"]),
                "email_measured_display": (
                    scaled_bytes(storage_summary["email"]["measured_usage"]["total_bytes"])
                    if storage_summary["email"]["measured_usage"]["total_bytes"] is not None
                    else "Incompleto / Incomplete"),
                "email_unknown": storage_summary["email"]["measured_usage"]["unknown_resources"],
                "email_available": size_label(storage_summary["email"]["available_bytes"]),
                "email_available_display": scaled_bytes(storage_summary["email"]["available_bytes"]),
                "unknown": storage_summary["usage"]["unknown_resources"],
                "resources": storage_summary["usage"]["resource_count"],
                "complete": storage_summary["usage"]["complete"],
                "backup_unknown": storage_summary["backup_usage"]["unknown_resources"],
                "backup_resources": storage_summary["backup_usage"]["resource_count"],
                "enforcement": storage_summary["quota_enforcement"],
                "updated_at": storage_summary["quota_updated_at"],
                "quota_display": scaled_bytes(storage_summary["quota_bytes"])
                                 if storage_summary["quota_bytes"] is not None else "Não definida / Not set",
                "usage_display": (scaled_bytes(storage_summary["usage"]["total_bytes"])
                                  if storage_summary["usage"]["total_bytes"] is not None else "Incompleto / Incomplete"),
                "known_usage_display": scaled_bytes(storage_summary["usage"]["known_bytes"]),
                "assigned_display": scaled_bytes(storage_summary["assigned_quota_bytes"]),
                "available_display": scaled_bytes(storage_summary["available_bytes"]),
                "backup_display": (scaled_bytes(storage_summary["backup_usage"]["total_bytes"])
                                   if storage_summary["backup_usage"]["total_bytes"] is not None else "Incompleto / Incomplete"),
            }
            storage_rows = tuple({
                "type": row["type"],
                "area": _storage_resource_presentation(row["type"])[0],
                "type_label_pt": _storage_resource_presentation(row["type"])[1],
                "type_label_en": _storage_resource_presentation(row["type"])[2],
                "usage": size_label(row["usage_bytes"]),
                "usage_display": scaled_bytes(row["usage_bytes"]),
                "assigned": size_label(row["assigned_bytes"]),
                "assigned_display": scaled_bytes(row["assigned_bytes"]),
                "state": row["state"],
                "state_pt": {"measured": "Medido", "estimated": "Estimado",
                             "unavailable": "Indisponível", "stale": "Desatualizado"}.get(
                                 row["state"], "Desconhecido"),
                "state_en": {"measured": "Measured", "estimated": "Estimated",
                             "unavailable": "Unavailable", "stale": "Stale"}.get(
                                 row["state"], "Unknown"),
                "measured_at": row["measured_at"] or "Nunca / Never",
            } for row in storage_rows)

        services = {row["id"]: row for row in service_rows}
        requested_language = request.args.get("lang")
        language = requested_language if requested_language in {"pt", "en"} else (
            request.accept_languages.best_match(["pt", "en"]) or "pt")
        resources = []
        by_id = {}
        for row in projection["resources"]:
            plugin_id = row["provider_id"]
            plugin_active = (plugin_id == "core" or manager.states.get(plugin_id) == "enabled")
            service = services.get(row["service_id"])
            service_active = (plugin_id == "core" and row["service_id"] == "core.server_inventory") or (
                service is not None and service.get("status") == "active"
                and service.get("catalog_status") == "active")
            provider_active = (row["provider_active"] and row["provider_epoch_current"]
                               and plugin_active)
            item = {
                "id": row["id"], "type": row["type"],
                "type_pt": _RESOURCE_TYPE_LABELS.get(row["type"], ("Outro recurso", "Other resource"))[0],
                "type_en": _RESOURCE_TYPE_LABELS.get(row["type"], ("Outro recurso", "Other resource"))[1],
                "label": row["label"], "provider": plugin_id,
                "provider_available": provider_active,
                "plugin_state": "enabled" if plugin_active else manager.states.get(plugin_id, "missing"),
                "service": _safe_service_label(service),
                "service_available": service_active,
                "status": row["status"],
                "effective_status": (row["status"] if row["status"] != "active"
                                     else "active" if provider_active and service_active
                                     else "unavailable"),
            }
            item["status_label"] = _RESOURCE_STATUS_LABELS[item["effective_status"]][
                1 if language == "en" else 0]
            item["status_pt"], item["status_en"] = _RESOURCE_STATUS_LABELS[item["effective_status"]]
            resources.append(item)
            by_id[item["id"]] = item

        relations = []
        for row in projection["relations"]:
            source = by_id.get(row["source_id"])
            target = by_id.get(row["target_id"])
            if source is None or target is None:
                # Never render an endpoint outside the selected account view.
                continue
            provider_active = (row["provider_active"] and row["provider_epoch_current"]
                               and (row["provider_id"] == "core"
                                    or manager.states.get(row["provider_id"]) == "enabled"))
            effective = row["status"]
            if effective == "active" and not (
                    provider_active and source["effective_status"] == "active"
                    and target["effective_status"] == "active"):
                effective = "unavailable"
            relations.append({"type": row["type"], "provider": row["provider_id"],
                              "source": source["label"], "target": target["label"],
                              "status": effective,
                              "status_pt": _RESOURCE_STATUS_LABELS[effective][0],
                              "status_en": _RESOURCE_STATUS_LABELS[effective][1],
                              "status_label": _RESOURCE_STATUS_LABELS[effective][
                                  1 if language == "en" else 0]})

        plugin_links = {}
        for plugin_id, state in manager.states.items():
            source = manager.sources.get(plugin_id)
            if state != "enabled" or source is None:
                continue
            associated_keys = set()
            for service in service_rows:
                if service.get("plugin_id") != plugin_id:
                    continue
                service_key = service.get("service_key")
                if isinstance(service_key, str):
                    associated_keys.add(service_key)
                    associated_keys.update(_SERVICE_NAVIGATION_KEYS.get(service_key, ()))
            links = []
            for entry in source.manifest.navigation:
                # Account pages may link only to navigation declared for an
                # actually associated service. Platform settings (for example
                # maily.settings.mail) stay in the global Settings area.
                if entry.get("key") not in associated_keys:
                    continue
                if entry.get("roles") and identity.role not in entry["roles"]:
                    continue
                path = entry.get("path", "")
                if not path.startswith("/") or path.startswith("//"):
                    continue
                try:
                    current_app.url_map.bind("localhost").match(
                        urlsplit(path).path, method="GET")
                except HTTPException:
                    continue
                try:
                    decision = manager.services.authorization.authorize(AuthorizationRequest(
                        identity=identity, permission=entry.get("permission") or "core:authenticated"))
                except Exception:
                    continue
                if isinstance(decision, AuthorizationDecision) and decision.allowed is True:
                    parts = urlsplit(path)
                    query = parse_qsl(parts.query, keep_blank_values=True)
                    query = [(key, value) for key, value in query if key != "account_id"]
                    query.append(("account_id", account_id))
                    contextual_path = urlunsplit(("", "", parts.path,
                                                  urlencode(query), parts.fragment))
                    links.append({"path": contextual_path,
                                  "label": entry["label"].get(language, entry["label"]["pt"])})
            if links:
                plugin_links[plugin_id] = links

        grouped_by_area = {}
        for row in resources:
            area = _RESOURCE_AREAS_BY_TYPE.get(row["type"], "other")
            grouped_by_area.setdefault(area, []).append(row)
        area_order = ("sites", "domains", "email", "databases", "backups", "other")
        grouped = [{"key": area,
                    "label_pt": _RESOURCE_AREA_LABELS[area][0],
                    "label_en": _RESOURCE_AREA_LABELS[area][1],
                    "label": _RESOURCE_AREA_LABELS[area][1 if language == "en" else 0],
                    "resources": grouped_by_area.get(area, [])}
                   for area in area_order]
        # Links into existing plugin navigation; no Registry associations are created here.
        area_links = {
            area: [link for plugin_id in plugin_ids
                   for link in plugin_links.get(plugin_id, ())]
            for area, plugin_ids in _RESOURCE_AREA_PLUGIN_IDS.items()
        }
        memberships = [row for row in snapshot["memberships"]
                       if row["account_id"] == account_id]
        account_access_contacts = store.account_access_contacts(account_id)
        auth_history = {row["id"]: store.authentication_history(row["id"], account_id)
                        for row in account_access_contacts}
        sessions_by_user = {}
        permission_details_by_user = {}
        for contact in account_access_contacts:
            try:
                sessions_by_user[contact["id"]] = store.list_client_sessions(account_id, contact["id"])
            except Exception:
                current_app.logger.error("Core customer sessions read failed")
                sessions_by_user[contact["id"]] = []
        grants_by_user = {}
        for grant in snapshot.get("grants", ()):
            if grant.get("account_id") == account_id:
                grants_by_user.setdefault(grant["user_id"], []).append(grant)
        account_services = [row for row in snapshot["account_services"]
                            if row["account_id"] == account_id]
        capability_labels = []
        for capability in _catalog(manager)[0]:
            description = _CAPABILITY_UI.get(capability)
            owner = _ADVANCED_CAPABILITIES.get(capability)
            capability_labels.append({
                "id": capability,
                "label": description[1] if description else _human_permission_label(capability),
                "group": description[0] if description else (
                    _module_label(owner, language) if owner else "Outros acessos"),
                "description": description[2] if description else
                    "Permissão disponível na composição atual; confirma o âmbito com o serviço responsável.",
            })
        for contact in account_access_contacts:
            try:
                permission_details_by_user[contact["id"]] = store.permission_details_for_user(
                    account_id, contact["id"], [row["id"] for row in capability_labels])
            except ValueError:
                permission_details_by_user[contact["id"]] = []
        account_packages = [row for row in snapshot["account_packages"]
                            if row["account_id"] == account_id]
        contract_limits = {"email": [], "databases": []}
        limits_read_error = False
        seen_limit_services = set()
        for service in service_rows:
            service_key = service.get("service_key")
            if not service_key or service_key in seen_limit_services:
                continue
            seen_limit_services.add(service_key)
            try:
                limits = store.service_limits_for_account(account_id, service_key)
            except Exception:
                current_app.logger.error("Core account service limits read failed")
                limits_read_error = True
                continue
            for limit_key, item in limits.items():
                label = _SERVICE_LIMIT_LABELS.get((service_key, limit_key))
                if not label or not isinstance(item, dict):
                    continue
                value, unit = item.get("value"), item.get("unit")
                if type(value) is not int or value < 0:
                    continue
                if unit == "bytes" and (service_key, limit_key) == ("maily.email", "storage"):
                    amount_pt = amount_en = f"{value / (1024 ** 3):.2f} GiB"
                    area = "email"
                elif unit == "count" and service_key == "maily.email" and limit_key == "mailboxes":
                    amount_pt, amount_en = f"{value} caixas", f"{value} mailboxes"
                    area = "email"
                elif unit == "count" and service_key == "sql-manager.sql" and limit_key in {"databases", "sql_users"}:
                    amount_pt = amount_en = f"{value}"
                    area = "databases"
                else:
                    continue
                contract_limits[area].append({
                    "label_pt": label[0], "label_en": label[1],
                    "amount_pt": amount_pt, "amount_en": amount_en,
                    "service": _safe_service_label(service),
                })
        response = current_app.make_response(render_template(
            "core_account_infrastructure.html", account=account, language=language,
            resource_groups=grouped, relations=relations, registry_available=registry_available,
            plugin_links=plugin_links, area_links=area_links,
            contract_limits=contract_limits, limits_read_error=limits_read_error,
            csrf=current_app.extensions["47flare.csrf"].token(),
            memberships=memberships,
            access_contacts=account_access_contacts,
            auth_history=auth_history, grants_by_user=grants_by_user,
            sessions_by_user=sessions_by_user,
            permission_details_by_user=permission_details_by_user,
            activation_delivery_by_user=snapshot.get("activation_delivery_by_user", {}),
            recovery_available=bool(current_app.extensions.get(
                "47flare.password_recovery.enabled")),
            mail_available=bool(current_app.extensions.get("47flare.core_transactional_mailer")
                                and current_app.extensions["47flare.core_transactional_mailer"].configured),
            account_services=account_services,
            account_packages=account_packages,
            storage_summary=storage_summary,
            domain_ownership_available=domain_ownership is not None,
            storage_view=storage_view,
            storage_rows=storage_rows,
            summary={"resource_count": len(resources),
                     "active_services": sum(row.get("status") == "active"
                                            for row in account_services),
                     "active_packages": sum(row.get("status") == "active"
                                            for row in account_packages),
                     "contact_count": len(memberships)},
            packages=[row for row in snapshot["packages"] if row["status"] == "active"],
            service_catalog=[row for row in snapshot["service_catalog"] if row["status"] == "active"
                             and (not row.get("plugin_id") or manager.states.get(row["plugin_id"]) == "enabled")],
            permission_overrides=[row for row in snapshot["permission_overrides"] if row["account_id"] == account_id],
            grants=[row for row in snapshot["grants"] if row["account_id"] == account_id],
            capabilities=capability_labels))
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.post("/dashboard/admin/core/accounts/<account_id>/storage/quota")
    def core_customer_storage_quota_update(account_id):
        identity, _manager = _context()
        csrf_required()
        if customer_storage is None:
            abort(503)
        try:
            unit = request.form.get("unit", "")
            value = request.form.get("quota", "")
            limit_bytes = quota_bytes(value, unit)
            customer_storage.set_quota(account_id, bytes_limit=limit_bytes,
                                       unit=unit, actor_id=identity.subject_id)
        except CustomerStorageError as exc:
            known_errors = {"quota_unit_invalid", "quota_value_invalid",
                            "storage_account_unavailable", "quota_input_invalid"}
            account_path = quote(account_id, safe="")
            return redirect(
                f"/dashboard/admin/core/accounts/{account_path}/infrastructure?storage_error="
                f"{exc.code if exc.code in known_errors else 'unavailable'}#customer-storage",
                code=303)
        except (TypeError, ValueError):
            return redirect(
                f"/dashboard/admin/core/accounts/{quote(account_id, safe='')}/infrastructure?storage_error=quota_value_invalid#customer-storage",
                code=303)
        return redirect(
            f"/dashboard/admin/core/accounts/{quote(account_id, safe='')}/infrastructure?storage_success=quota_updated#customer-storage",
            code=303)

    @app.get("/dashboard/admin/core/accounts/<account_id>/infrastructure/sftp-parent/<hosting_resource_id>")
    def core_sftp_parent_registry_id(account_id, hosting_resource_id):
        """Return only the SFTP parent server Registry ID for this account.

        The active SFTP Manager ResourceRegistryView performs the actual read,
        including its manifest permission, host-approved scopes and per-resource
        authorization. The selected hosting and parent relation are both
        resolved within the freshly authorized Superadmin account context.
        """
        _identity, manager = _context()
        snapshot = store.snapshot()
        if not any(row.get("id") == account_id and row.get("status") == "active"
                   for row in snapshot.get("accounts", ())):
            abort(404)
        resource_view = manager.resource_view_for("sftp-manager")
        ports = getattr(manager.services, "plugin_ports", {})
        account_context_resolver = (ports.get("core.account_context")
                                    if isinstance(ports, Mapping) else None)
        if resource_view is None or not callable(account_context_resolver):
            return jsonify({"error": "sftp_registry_lookup_unavailable"}), 503
        account_context = account_context_resolver(account_id)
        if (account_context is None
                or getattr(account_context, "access_account_id", None) != account_id):
            abort(403)

        permission = "sftp-manager:view"
        relation_type = "servers-manager.server.hosts_hosting"
        try:
            hosting = resource_view.get(
                hosting_resource_id, permission=permission, context=account_context)
            if (hosting is None or getattr(hosting, "type", None) != "hosting"
                    or getattr(hosting, "account_id", None) != account_id):
                abort(404)
            parents = []
            for server in resource_view.discover(
                    "server", permission=permission, context=account_context):
                if (getattr(server, "type", None) != "server"
                        or getattr(server, "account_id", None) != account_id):
                    continue
                related = resource_view.related(
                    server.id, relation_type, permission=permission,
                    context=account_context)
                if any(getattr(item, "id", None) == hosting_resource_id
                       and getattr(item, "type", None) == "hosting"
                       and getattr(item, "account_id", None) == account_id
                       for item in related):
                    parents.append(server)
        except Exception as exc:
            # Registry authorization failures are intentionally indistinguishable
            # from an unavailable/foreign resource; never return internal details.
            from .resource_registry import ResourceRegistryDenied
            if isinstance(exc, HTTPException):
                raise
            if isinstance(exc, ResourceRegistryDenied):
                abort(403)
            current_app.logger.warning("sftp_registry_parent_lookup_failed")
            return jsonify({"error": "sftp_registry_lookup_unavailable"}), 503

        if not parents:
            abort(404)
        if len(parents) != 1:
            return jsonify({"error": "sftp_parent_relation_ambiguous"}), 409
        response = jsonify({"parent_server_registry_id": parents[0].id})
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/dashboard/admin/core/customers")
    def core_customer_create_page():
        return render_page("core_customers.html", "customers")

    @app.post("/dashboard/admin/core/customers")
    def core_customer_create_submit():
        identity, manager = _context()
        csrf_required()
        capabilities, features, plugins = _catalog(manager)
        service_ids = request.form.getlist("service_ids")
        active_plugins = {item["id"] for item in plugins}
        catalog_by_id = {row["id"]: row for row in store.snapshot()["service_catalog"]}
        if any((service := catalog_by_id.get(service_id)) and service["plugin_id"]
               and service["plugin_id"] not in active_plugins for service_id in service_ids):
            return redirect("/dashboard/admin/core/customers?error=plugin_unavailable", code=303)
        new_service = None
        if request.form.get("new_service_name", "").strip():
            new_service = {
                "name": request.form.get("new_service_name", ""),
                "service_type": request.form.get("new_service_type", "other"),
                "plugin_id": request.form.get("new_service_plugin", "") or None,
                "reference": request.form.get("new_service_reference", ""),
            }
            if new_service["plugin_id"] and new_service["plugin_id"] not in active_plugins:
                return redirect("/dashboard/admin/core/customers?error=plugin_unavailable", code=303)
        values = {
            "account_name": request.form.get("account_name", ""),
            "display_name": request.form.get("display_name", ""),
            "email": request.form.get("email", ""),
            "package_id": "" if request.form.get("package_id") == "__custom__" else request.form.get("package_id", ""),
            "custom_package_name": request.form.get("custom_package_name", ""),
            "capabilities": request.form.getlist("capabilities"),
            "features": request.form.getlist("features"),
            "new_service": new_service,
        }
        # When JavaScript is unavailable, let the immutable package version
        # supply its service defaults. A user can still explicitly clear every
        # service checkbox; the form marks that deliberate choice separately.
        if (service_ids or request.form.get("service_selection_explicit") == "1"
                or request.form.get("package_id") == "__custom__"):
            values["service_ids"] = service_ids
        try:
            if request.form.get("default_permissions_explicit") == "1":
                defaults = json.loads(request.form.get("default_permissions_json", "[]"))
                if not isinstance(defaults, list):
                    raise ValueError("package_definition_invalid")
                values["default_permissions"] = defaults
            if request.form.get("contract_terms_explicit") == "1":
                terms = json.loads(request.form.get("contract_terms_json", "{}"))
                if not isinstance(terms, dict):
                    raise ValueError("package_definition_invalid")
                values["contract_terms"] = terms
        except (TypeError, json.JSONDecodeError, ValueError) as exc:
            code = str(exc) if str(exc) in {"package_definition_invalid"} else "package_definition_invalid"
            return redirect("/dashboard/admin/core/customers?error=" + code, code=303)
        available_service_keys = {key: plugin["id"] for plugin in plugins
                                  for key in plugin["services"]}
        try:
            result = store.create_customer_operation(
                identity.subject_id, request.form.get("operation_key", ""), values,
                available_capabilities=tuple(capabilities),
                available_features=tuple(features),
                available_service_keys=available_service_keys)
        except ValueError as exc:
            return redirect("/dashboard/admin/core/customers?error=" + str(exc), code=303)
        except Exception as exc:
            category, schema_object = _customer_operation_failure_diagnostic(exc)
            correlation = getattr(g, "core_correlation_id", None)
            if not isinstance(correlation, str) or not re.fullmatch(r"[a-f0-9]{32}", correlation):
                correlation = "unavailable"
            current_app.logger.error(
                "core_customer_operation_failed correlation_id=%s category=%s schema_object=%s",
                correlation, category, schema_object or "none")
            return "A operação de cliente não está disponível.", 503
        quota = result.get("contract_terms", {}).get("storage_quota")
        if (isinstance(quota, dict) and quota.get("mode") == "monitoring_only"
                and quota.get("bytes") is not None):
            if customer_storage is None:
                current_app.logger.error("Core customer contract quota port is unavailable")
                return "A conta foi criada, mas a quota contratual ficou pendente. Reenvia a mesma operação para concluir a aplicação.", 503
            try:
                customer_storage.set_quota(
                    result["account_id"], bytes_limit=quota["bytes"],
                    unit=quota["display_unit"], actor_id=identity.subject_id)
            except (CustomerStorageError, ValueError, RuntimeError):
                current_app.logger.error("Core customer contract quota could not be applied")
                return "A conta foi criada, mas a quota contratual ficou pendente. Reenvia a mesma operação para concluir a aplicação.", 503
        invite_state = "not_requested"
        if request.form.get("send_invite") == "1" and result["user_status"] == "pending":
            try:
                invite_state = _send_invite(store, identity, result["user_id"])
            except ValueError as exc:
                invite_state = str(exc)
            except Exception:
                current_app.logger.error("Core customer invitation failed")
                invite_state = "uncertain"
        success = "customer_created" if not result["replayed"] else "customer_existing"
        if invite_state == "sent":
            success = "customer_created_invite_sent"
        elif invite_state not in {"not_requested", "already_sent"}:
            success = "customer_created_invite_pending"
        response = redirect(f"/dashboard/admin/core/accounts/{result['account_id']}/infrastructure?success={success}", code=303)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/dashboard/admin/core/packages")
    def core_packages_page():
        return render_page("core_packages.html", "packages")

    @app.get("/dashboard/admin/core/services")
    def core_services_page():
        return render_page("core_services.html", "services")

    @app.post("/dashboard/admin/core/packages")
    def core_packages_mutate():
        identity, manager = _context(); csrf_required()
        capabilities, features, plugins = _catalog(manager)
        available_service_keys = {key: plugin["id"] for plugin in plugins
                                  for key in plugin["services"]}
        action=request.form.get("action","")
        try:
            contract_terms = (json.loads(request.form["contract_terms"])
                              if "contract_terms" in request.form else None)
            if contract_terms is not None and not isinstance(contract_terms, dict):
                raise ValueError("package_definition_invalid")
        except (TypeError, json.JSONDecodeError):
            return redirect("/dashboard/admin/core/packages?error=package_definition_invalid",code=303)
        try:
            if action=="create":
                result=store.create_package(identity.subject_id,request.form.get("name",""),
                    request.form.get("description",""),request.form.getlist("capabilities"),
                    features=request.form.getlist("features"),
                    service_limits=(json.loads(request.form["service_limits"])
                                    if "service_limits" in request.form else None),
                    default_permissions=request.form.getlist("default_permissions"),
                    default_service_keys=request.form.getlist("default_service_keys"),
                    permission_defaults={
                        "manager": request.form.getlist("manager_defaults"),
                        "member": request.form.getlist("member_defaults")},
                    contract_terms=contract_terms,
                    available_service_keys=available_service_keys,
                    available_capabilities=tuple(capabilities),available_features=tuple(features))
            elif action=="update":
                result=store.update_package(identity.subject_id,request.form.get("package_id",""),
                    request.form.get("name",""),request.form.get("description",""),
                    request.form.getlist("capabilities"),features=request.form.getlist("features"),
                    service_limits=(json.loads(request.form["service_limits"])
                                    if "service_limits" in request.form else None),
                    default_permissions=request.form.getlist("default_permissions"),
                    default_service_keys=request.form.getlist("default_service_keys"),
                    permission_defaults={
                        "manager": request.form.getlist("manager_defaults"),
                        "member": request.form.getlist("member_defaults")},
                    contract_terms=contract_terms,
                    available_service_keys=available_service_keys,
                    available_capabilities=tuple(capabilities),available_features=tuple(features))
            elif action=="duplicate":
                result=store.duplicate_package(identity.subject_id,request.form.get("package_id",""),request.form.get("name",""))
            elif action=="deactivate":
                store.deactivate_package(identity.subject_id,request.form.get("package_id","")); result=None
            elif action=="assign":
                result=store.assign_package(identity.subject_id,request.form.get("account_id",""),request.form.get("package_id",""))
            elif action=="assignment_status":
                store.update_package_assignment_status(identity.subject_id,request.form.get("assignment_id",""),request.form.get("status")); result=None
            else:
                raise ValueError("action_invalid")
        except ValueError as exc:
            account_id = request.form.get("account_id", "")
            target = (f"/dashboard/admin/core/accounts/{account_id}/infrastructure" if account_id
                      else "/dashboard/admin/core/packages")
            return redirect(target+"?error="+str(exc),code=303)
        account_id = request.form.get("account_id", "")
        target = (f"/dashboard/admin/core/accounts/{account_id}/infrastructure" if account_id
                  else "/dashboard/admin/core/packages")
        return redirect(target+"?success="+action,code=303)

    @app.post("/dashboard/admin/core/services")
    def core_services_mutate():
        identity, manager = _context(); csrf_required()
        _capabilities, _features, plugins = _catalog(manager)
        available_plugins={item["id"] for item in plugins}
        action=request.form.get("action","")
        try:
            if action=="create_catalog":
                plugin_id=request.form.get("plugin_id","") or None
                if plugin_id and (not isinstance(plugin_id, str)
                                  or plugin_id not in available_plugins):
                    raise ValueError("plugin_unavailable")
                service_key=_approved_service_key(
                    manager, plugin_id, request.form.get("service_key"), available_plugins)
                result=store.create_service_catalog_entry(identity.subject_id,
                    request.form.get("name",""),request.form.get("service_type","other"),
                    plugin_id=plugin_id,description=request.form.get("description",""),
                    service_key=service_key)
            elif action=="update_catalog":
                plugin_id=request.form.get("plugin_id","") or None
                if plugin_id and (not isinstance(plugin_id, str)
                                  or plugin_id not in available_plugins):
                    raise ValueError("plugin_unavailable")
                existing = _catalog_service(store, request.form.get("service_id", ""))
                if existing and existing.get("service_key"):
                    _approved_service_key(
                        manager, plugin_id, existing["service_key"], available_plugins)
                result=store.update_service_catalog_entry(identity.subject_id,
                    request.form.get("service_id",""),{
                        "name":request.form.get("name",""),"service_type":request.form.get("service_type","other"),
                        "plugin_id":plugin_id,"description":request.form.get("description","")})
            elif action=="catalog_status":
                store.set_service_catalog_status(identity.subject_id,request.form.get("service_id",""),request.form.get("status")); result=None
            elif action=="associate":
                service_id=request.form.get("service_id", "")
                catalog = next((row for row in store.snapshot()["service_catalog"]
                                if row["id"] == service_id), None)
                if catalog and catalog["plugin_id"] and catalog["plugin_id"] not in available_plugins:
                    raise ValueError("plugin_unavailable")
                result=store.associate_catalog_service(identity.subject_id,
                    request.form.get("account_id",""),service_id,
                    reference=request.form.get("reference",""))
            elif action=="update_association":
                result=store.update_account_service(identity.subject_id,
                    request.form.get("association_id",""),{
                        "status":request.form.get("status"),"reference":request.form.get("reference","")})
            elif action=="remove_association":
                store.remove_account_service(identity.subject_id,request.form.get("association_id","")); result=None
            else:
                raise ValueError("action_invalid")
        except ValueError as exc:
            account_id = request.form.get("account_id", "")
            target = (f"/dashboard/admin/core/accounts/{account_id}/infrastructure" if account_id
                      else "/dashboard/admin/core/services")
            return redirect(target+"?error="+str(exc),code=303)
        account_id = request.form.get("account_id", "")
        if not account_id and action in {"update_association", "remove_association"}:
            association_id = request.form.get("association_id", "")
            account_id = next((row["account_id"] for row in store.snapshot()["account_services"]
                               if row["id"] == association_id), "")
        target = (f"/dashboard/admin/core/accounts/{account_id}/infrastructure" if account_id
                  else "/dashboard/admin/core/services")
        return redirect(target+"?success="+action,code=303)

    @app.get("/dashboard/client/services")
    def client_services_page():
        manager = current_app.extensions.get("47flare.plugin_manager")
        identity = manager.services.identity.current_identity() if manager else None
        if identity is None or identity.authenticated is not True or identity.role != "client":
            abort(401)
        client_access = current_app.extensions.get("47flare.client_access")
        context = client_access.current_context() if client_access else None
        if not context or context.get("account_id") != identity.account_id:
            abort(403)
        rows = store.client_services(identity.subject_id, identity.account_id)
        if rows is None:
            abort(403)
        cards = _client_service_cards(manager, identity, rows, current_app)
        contexts = client_access.contexts()
        language = request.args.get("lang") if request.args.get("lang") in {"pt", "en"} else (
            request.accept_languages.best_match(["pt", "en"]) or "pt")
        response = current_app.make_response(render_template(
            "dashboard_client_services.html", account=context["name"], cards=cards,
            language=language, context_count=len(contexts)))
        response.headers["Cache-Control"] = "no-store"
        return response

    # Versioned API. Mutations require the same Superadmin session and CSRF
    # token as the HTML forms; no endpoint provides an authorization bypass.
    @app.get("/api/v1/core/accounts")
    def api_core_accounts():
        _context()
        data = store.snapshot()
        return jsonify({"accounts": data["accounts"], "memberships": data["memberships"],
                        "account_packages": data["account_packages"],
                        "account_services": data["account_services"]})

    @app.get("/api/v1/core/packages")
    def api_core_packages():
        _context()
        return jsonify({"packages": store.snapshot()["packages"],
                        "account_packages": store.snapshot()["account_packages"]})

    @app.post("/api/v1/core/packages")
    def api_core_package_create():
        identity, manager = _context(); csrf_required()
        payload = request.get_json(silent=True) or {}
        capabilities, features, _plugins = _catalog(manager)
        try:
            package_id = store.create_package(identity.subject_id, payload.get("name", ""),
                payload.get("description", ""), payload.get("capabilities", []),
                features=payload.get("features", []),
                service_limits=payload.get("service_limits"),
                default_permissions=payload.get("default_permissions", []),
                default_service_keys=payload.get("default_service_keys", []),
                permission_defaults=payload.get("permission_defaults"),
                contract_terms=payload.get("contract_terms"),
                available_service_keys={key: plugin["id"] for plugin in _plugins
                                        for key in plugin["services"]},
                available_capabilities=tuple(capabilities),
                available_features=tuple(features))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"id": package_id}), 201

    @app.patch("/api/v1/core/packages/<package_id>")
    def api_core_package_update(package_id):
        identity, manager = _context(); csrf_required()
        payload = request.get_json(silent=True) or {}
        capabilities, features, _plugins = _catalog(manager)
        try:
            version = store.update_package(identity.subject_id, package_id,
                payload.get("name", ""), payload.get("description", ""),
                payload.get("capabilities", []), features=payload.get("features", []),
                service_limits=payload.get("service_limits"),
                default_permissions=payload.get("default_permissions"),
                default_service_keys=payload.get("default_service_keys"),
                permission_defaults=payload.get("permission_defaults"),
                contract_terms=payload.get("contract_terms"),
                available_service_keys={key: plugin["id"] for plugin in _plugins
                                        for key in plugin["services"]},
                available_capabilities=tuple(capabilities), available_features=tuple(features))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"id": package_id, "version": version})

    @app.post("/api/v1/core/packages/<package_id>/duplicate")
    def api_core_package_duplicate(package_id):
        identity, _manager = _context(); csrf_required()
        payload = request.get_json(silent=True) or {}
        try:
            duplicate = store.duplicate_package(identity.subject_id,package_id,payload.get("name", ""))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"id": duplicate}), 201

    @app.post("/api/v1/core/packages/<package_id>/deactivate")
    def api_core_package_deactivate(package_id):
        identity, _manager = _context(); csrf_required()
        try:
            store.deactivate_package(identity.subject_id,package_id)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"status": "inactive"})

    @app.post("/api/v1/core/accounts/<account_id>/packages")
    def api_core_package_assign(account_id):
        identity, _manager = _context(); csrf_required()
        payload = request.get_json(silent=True) or {}
        try:
            assignment = store.assign_package(identity.subject_id,account_id,payload.get("package_id", ""))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"assignment_id": assignment}), 201

    @app.patch("/api/v1/core/account-packages/<assignment_id>")
    def api_core_package_assignment_update(assignment_id):
        identity, _manager = _context(); csrf_required()
        payload = request.get_json(silent=True) or {}
        try:
            store.update_package_assignment_status(identity.subject_id,assignment_id,payload.get("status"))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"status": payload.get("status")})

    @app.get("/api/v1/core/services")
    def api_core_services():
        _context()
        return jsonify({"catalog": store.snapshot()["service_catalog"],
                        "associations": store.snapshot()["account_services"]})

    @app.post("/api/v1/core/services")
    def api_core_service_create():
        identity, manager = _context(); csrf_required()
        payload = request.get_json(silent=True) or {}
        _capabilities, _features, plugins = _catalog(manager)
        available_plugins = {item["id"] for item in plugins}
        plugin_id = payload.get("plugin_id") or None
        if plugin_id and (not isinstance(plugin_id, str)
                          or plugin_id not in available_plugins):
            return jsonify({"error": "plugin_unavailable"}), 400
        try:
            service_key = _approved_service_key(
                manager, plugin_id, payload.get("service_key"), available_plugins)
            service_id = store.create_service_catalog_entry(identity.subject_id,
                payload.get("name", ""),payload.get("service_type", "other"),
                plugin_id=plugin_id,description=payload.get("description", ""),
                service_key=service_key)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"id": service_id}), 201

    @app.patch("/api/v1/core/services/<service_id>")
    def api_core_service_update(service_id):
        identity, manager = _context(); csrf_required()
        payload = request.get_json(silent=True) or {}
        _capabilities, _features, plugins = _catalog(manager)
        plugin_id = payload.get("plugin_id") or None
        available_plugins = {item["id"] for item in plugins}
        if plugin_id and (not isinstance(plugin_id, str)
                          or plugin_id not in available_plugins):
            return jsonify({"error": "plugin_unavailable"}), 400
        try:
            existing = _catalog_service(store, service_id)
            if existing:
                merged = {key: existing.get(key) for key in
                          ("name", "service_type", "plugin_id", "description", "status")}
                merged.update({key: value for key, value in payload.items()
                               if key in merged})
                owner_plugin_id = merged.get("plugin_id")
            else:
                merged = payload
                owner_plugin_id = plugin_id
            if existing and existing.get("service_key"):
                _approved_service_key(
                    manager, owner_plugin_id, existing["service_key"], available_plugins)
            if "service_key" in payload:
                requested_key = _approved_service_key(
                    manager, owner_plugin_id, payload.get("service_key"), available_plugins)
                if existing and requested_key != existing.get("service_key"):
                    raise ValueError("service_key_immutable")
            store.update_service_catalog_entry(identity.subject_id,service_id,merged)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"id": service_id})

    @app.post("/api/v1/core/accounts/<account_id>/services")
    def api_core_service_associate(account_id):
        identity, manager = _context(); csrf_required()
        _capabilities, _features, plugins = _catalog(manager)
        available_plugins={item["id"] for item in plugins}
        payload = request.get_json(silent=True) or {}
        service_id=payload.get("service_id", "")
        catalog = next((row for row in store.snapshot()["service_catalog"]
                        if row["id"] == service_id), None)
        if catalog and catalog["plugin_id"] and catalog["plugin_id"] not in available_plugins:
            return jsonify({"error":"plugin_unavailable"}),400
        try:
            association_id = store.associate_catalog_service(identity.subject_id,account_id,
                service_id,reference=payload.get("reference", ""))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"id": association_id,"status":"unprovisioned"}), 201

    @app.patch("/api/v1/core/account-services/<association_id>")
    def api_core_service_association_update(association_id):
        identity, _manager = _context(); csrf_required()
        try:
            store.update_account_service(identity.subject_id,association_id,
                                         request.get_json(silent=True) or {})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"id": association_id})

    @app.delete("/api/v1/core/account-services/<association_id>")
    def api_core_service_disassociate(association_id):
        identity, _manager = _context(); csrf_required()
        try:
            store.remove_account_service(identity.subject_id,association_id)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return "", 204

    @app.get("/api/v1/core/accounts/<account_id>/memberships")
    def api_core_memberships(account_id):
        _context(); data = store.snapshot()
        account = next((item for item in data["accounts"] if item["id"] == account_id),None)
        if account is None:
            return jsonify({"error":"record_not_found"}),404
        return jsonify({"memberships":[item for item in data["memberships"] if item["account_id"]==account_id]})

    @app.post("/api/v1/core/accounts/<account_id>/memberships")
    def api_core_membership_add(account_id):
        identity, _manager = _context(); csrf_required(); payload=request.get_json(silent=True) or {}
        try:
            result=store.mutate(identity.subject_id,"membership_add",{
                "account_id":account_id,"user_id":payload.get("user_id"),"role":payload.get("role","member")})
        except ValueError as exc:
            return jsonify({"error":str(exc)}),400
        return jsonify({"user_id":result}),201

    @app.patch("/api/v1/core/accounts/<account_id>/memberships/<user_id>")
    def api_core_membership_role(account_id,user_id):
        identity, _manager = _context(); csrf_required(); payload=request.get_json(silent=True) or {}
        try:
            store.mutate(identity.subject_id,"membership_role_update",{
                "account_id":account_id,"user_id":user_id,"role":payload.get("role")})
        except ValueError as exc:
            return jsonify({"error":str(exc)}),400
        return jsonify({"role":payload.get("role")})

    @app.delete("/api/v1/core/accounts/<account_id>/memberships/<user_id>")
    def api_core_membership_remove(account_id,user_id):
        identity, _manager = _context(); csrf_required()
        try:
            store.mutate(identity.subject_id,"membership_remove",{"account_id":account_id,"user_id":user_id})
        except ValueError as exc:
            return jsonify({"error":str(exc)}),400
        return "",204

    @app.get("/api/v1/core/accounts/<account_id>/permissions")
    def api_core_permissions(account_id):
        _context(); data=store.snapshot()
        if not any(item["id"]==account_id for item in data["accounts"]):
            return jsonify({"error":"record_not_found"}),404
        return jsonify({"grants":[item for item in data["grants"] if item["account_id"]==account_id],
                        "overrides":[item for item in data["permission_overrides"] if item["account_id"]==account_id]})

    @app.post("/api/v1/core/accounts/<account_id>/permissions")
    def api_core_permissions_mutate(account_id):
        identity, manager = _context(); csrf_required(); payload=request.get_json(silent=True) or {}
        capabilities, _features, _plugins = _catalog(manager)
        capability=payload.get("capability", "")
        if capability not in capabilities:
            return jsonify({"error":"capability_unavailable"}),400
        action=payload.get("action")
        try:
            if action in {"grant","revoke"}:
                user_id=payload.get("user_id", "")
                store.mutate(identity.subject_id,"permission_grant" if action=="grant" else "permission_revoke",
                    {"user_id":user_id,"account_id":account_id,"capability":capability})
            elif action=="override":
                store.set_account_permission_override(identity.subject_id,account_id,capability,
                    payload.get("resource_type","*"),payload.get("effect"),payload.get("reason",""))
            else:
                return jsonify({"error":"action_invalid"}),400
        except ValueError as exc:
            return jsonify({"error":str(exc)}),400
        return jsonify({"status":"ok"}),201

    @app.post("/api/v1/core/customers")
    def api_core_customer_create():
        identity, manager = _context(); csrf_required(); payload=request.get_json(silent=True) or {}
        capabilities,features,plugins=_catalog(manager)
        new_service = payload.get("new_service")
        active_plugins = {item["id"] for item in plugins}
        service_ids = payload.get("service_ids", [])
        catalog_by_id = {row["id"]: row for row in store.snapshot()["service_catalog"]}
        if isinstance(service_ids, (list, tuple)) and any(
                (service := catalog_by_id.get(service_id)) and service["plugin_id"]
                and service["plugin_id"] not in active_plugins for service_id in service_ids):
            return jsonify({"error":"plugin_unavailable"}),400
        if (isinstance(new_service, dict) and new_service.get("plugin_id")
                and new_service["plugin_id"] not in active_plugins):
            return jsonify({"error":"plugin_unavailable"}),400
        operation_key=request.headers.get("Idempotency-Key","")
        try:
            result=store.create_customer_operation(identity.subject_id,operation_key,payload,
                available_capabilities=tuple(capabilities),available_features=tuple(features),
                available_service_keys={key: plugin["id"] for plugin in plugins
                                        for key in plugin["services"]})
        except ValueError as exc:
            return jsonify({"error":str(exc)}),400
        return jsonify(result),200 if result["replayed"] else 201
