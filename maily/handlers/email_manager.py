"""Laboratory email catalogue and a deliberately non-networked Stalwart adapter."""
import re
import sqlite3
import secrets
import uuid
import hashlib
from collections.abc import Mapping
from datetime import datetime, timezone
from importlib.resources import files


from flask import (Blueprint, abort, current_app, flash, get_flashed_messages,
                   has_app_context, redirect, render_template, request, url_for)
from werkzeug.exceptions import HTTPException

from maily.core_adapter import core
from maily.handlers.template_filters import install_template_filters, resolve_language

_TEMPLATE_FOLDER = "../templates"
_BLUEPRINT_ROOT = str(files(__package__))
bp = Blueprint('email_manager', __name__, template_folder=_TEMPLATE_FOLDER,
               root_path=_BLUEPRINT_ROOT)
install_template_filters(bp)


def create_plugin_blueprints(preferences_provider=None):
    """Build independent Core policy groups from the public route functions.

    Core v1 authorizes at blueprint granularity, so read and manage routes
    must never share a blueprint. This explicit table uses only Flask's public
    Blueprint.add_url_rule API; it does not clone another blueprint's internals.
    """
    read = Blueprint('maily_email_read', __name__, template_folder=_TEMPLATE_FOLDER,
                     root_path=_BLUEPRINT_ROOT)
    manage = Blueprint('maily_email_manage', __name__, template_folder=_TEMPLATE_FOLDER,
                       root_path=_BLUEPRINT_ROOT)
    install_template_filters(read, preferences_provider)
    install_template_filters(manage, preferences_provider)
    read_routes = (
        ('/dashboard/email', 'admin_list', ['GET']),
        ('/dashboard/email/<domain>', 'admin_domain', ['GET']),
        ('/dashboard/email/lab-domain-preflight', 'lab_domain_preflight', ['GET']),
        ('/dashboard/email/lab', 'admin_lab', ['GET']),
        ('/dashboard/client/email/lab', 'client_lab', ['GET']),
        ('/dashboard/client/email', 'client_list', ['GET']),
    )
    manage_routes = (
        ('/dashboard/email/storage/measure', 'measure_customer_storage', ['POST']),
        ('/dashboard/email/associations', 'associate_remote_domain', ['POST']),
        ('/dashboard/email/associations/revoke', 'revoke_remote_domain', ['POST']),
        ('/dashboard/email/associations/mailbox', 'associate_remote_mailbox', ['POST']),
        ('/dashboard/email/associations/mailbox/revoke', 'revoke_remote_mailbox', ['POST']),
        ('/dashboard/email/create-account', 'create_account_request', ['POST']),
        ('/dashboard/email/domains', 'create_domain', ['POST']),
        ('/dashboard/email/<domain>/operations', 'domain_operation', ['POST']),
        ('/dashboard/email/<domain>/accounts', 'create_account', ['POST']),
        ('/dashboard/email/<domain>/accounts/operations', 'remote_account_operation', ['POST']),
        ('/dashboard/email/<domain>/mailing-lists', 'mailing_list_operation', ['POST']),
        ('/dashboard/email/accounts/<ident>', 'account_operation', ['POST']),
        ('/dashboard/email/accounts/<ident>/aliases', 'add_alias', ['POST']),
        ('/dashboard/email/lab/operations', 'lab_operation', ['POST']),
        ('/dashboard/client/email/lab/operations', 'lab_operation', ['POST']),
        ('/dashboard/client/email/<domain>/accounts', 'client_create_account', ['POST']),
        ('/dashboard/client/email/accounts/<path:address>/aliases', 'client_alias_operation', ['POST']),
    )
    for blueprint, routes in ((read, read_routes), (manage, manage_routes)):
        for rule, endpoint, methods in routes:
            blueprint.add_url_rule(rule, endpoint, globals()[endpoint], methods=methods)
    return read, manage

def _log_create_form_rejection(stage):
    correlation=request.environ.setdefault('flarebo.correlation_id',secrets.token_hex(12))
    current_app.logger.warning('request_rejected correlation_id=%s method=%s route=%s status=403 stage=%s',
        correlation,request.method,request.endpoint or 'unmatched',stage)
from maily.domain import DOMAIN, LOCAL, EMAIL, MAX_QUOTA, source_state, normalize_domain, validate_quota_value
from maily.errors import EmailProviderError, safe_provider_error_code
from maily.adapters.stalwart import (
    OPERATIONS, StalwartAdapter, SimulatedStalwartAdapter, create_read_adapter,
)
from maily.adapters.catalogue import SimulatedCatalogueAdapter
from maily.core_limits import (MAILBOX_PERMISSION, LIMIT_PERMISSION,
                               MailyServiceUnavailable, enforce_account_quota,
                               service_snapshot)

C7_ALLOWED_DOMAIN = 'maily-test.47flare.com'
C7_ALLOWED_ADDRESS = 'c7-smoke@maily-test.47flare.com'
C7_ALLOWED_QUOTA = 268435456
REGISTRY_DIAGNOSTIC_CODES = frozenset({
    "admin_resource_registration_not_authorized",
    "admin_resource_invalidation_not_authorized",
    "client_context_required",
    "permission_not_declared",
    "plugin_unavailable",
    "resource_owner_account_required",
    "resource_type_not_declared",
    "service_not_owned_or_active",
})

def stamp(): return datetime.now(timezone.utc).isoformat()


def _register_admin_resource(account_id, service_id, resource_type, external_ref,
                             metadata, context):
    register = getattr(core.resource_context, "register_admin", None)
    if not callable(register):
        raise MailyServiceUnavailable("resource_admin_registration_unavailable")
    return register(account_id, service_id, resource_type, external_ref, metadata,
                    permission=LIMIT_PERMISSION, context=context)


def _invalidate_admin_resource(resource_id, revision, account_id):
    if not resource_id:
        return
    invalidate = getattr(core.resource_context, "invalidate_admin", None)
    if not callable(invalidate):
        raise MailyServiceUnavailable("resource_admin_invalidation_unavailable")
    context = core.account_context(account_id)
    if context is None or context.access_account_id != account_id:
        raise MailyServiceUnavailable("account_context_denied")
    invalidate(resource_id, expected_revision=revision,
               permission=LIMIT_PERMISSION, context=context)


def _safe_registry_failure_code(exc):
    code = getattr(exc, "safe_code", None)
    return code if isinstance(code, str) and code in REGISTRY_DIAGNOSTIC_CODES else None


def adapter():
    if _lab_ui_enabled():
        return SimulatedCatalogueAdapter()
    # An installed plugin remains useful before Stalwart credentials are
    # configured. Fail closed before constructing a network adapter so every
    # read route stays offline in that state.
    if not core.configuration.get_secret('STALWART_API_KEY'):
        raise EmailProviderError('Não configurado')
    return create_read_adapter()


def inventory(adapter_instance=None):
    provider = adapter_instance or adapter()
    try:
        read_inventory = getattr(provider, 'read_only_inventory', None)
        if callable(read_inventory):
            snapshot = read_inventory()
            domains = snapshot.get('domains') if isinstance(snapshot, dict) else None
            principals = snapshot.get('accounts') if isinstance(snapshot, dict) else None
            if not isinstance(domains, list) or not isinstance(principals, list):
                raise EmailProviderError('Inventário Stalwart inválido')
        else:
            domains = provider.list_principals('domain')
            principals = provider.list_principals('individual')
    except EmailProviderError as exc:
        technical = getattr(getattr(core, "audit", None), "technical", None)
        if callable(technical):
            code = safe_provider_error_code(exc)
            reason = "integration_not_configured" if code in {
                "not_configured", "provider_not_configured", "endpoint_invalid",
                "endpoint_not_allowlisted",
            } else "upstream_unavailable"
            technical("stalwart.communication_failed", reason_code=reason,
                      status_code=getattr(exc, "http_status", None))
        raise
    observed = {}
    accounts = []
    for principal in principals:
        principal_domains = sorted({address.rsplit('@', 1)[1].lower() for address in principal.get('emails', []) if '@' in address})
        address = principal.get('name')
        if not isinstance(address,str) or '@' not in address:
            continue
        domain = address.rsplit('@', 1)[1].lower()
        projected = {
            'principal_id': principal.get('id'), 'address': address,
            'quota': principal.get('quota'), 'used': principal.get('usedQuota'),
            'state': principal.get('suspension_state',
                'suspended' if principal.get('suspended') else 'active'
                if 'suspended' in principal else 'not_determined'),
            'alias_candidate': len(principal.get('emails', [])) > 1,
            'principal_domains': principal_domains, 'principal_emails': list(principal.get('emails', [])),
        }
        observed.setdefault(domain, []).append(projected)
        accounts.append({
            'id': principal.get('id'), 'name': address, 'domain': domain,
            'address': address, 'principal_id': principal.get('id'),
            'quota': projected['quota'], 'usedQuota': projected['used'],
            'used': projected['used'], 'alias_candidate': projected['alias_candidate'],
            'suspension_state': projected['state'],
            'emails': projected['principal_emails'],
        })
    return {'domains': domains, 'accounts': accounts,
            'accounts_by_domain': observed, 'synced_at': stamp(),
            'source': getattr(provider,'source','stalwart')}

def safe_dns_snapshot(provider, domain):
    """Return only allowlisted public DNS fields; errors stay generic in the UI."""
    if getattr(provider,'source',None)=='local_catalog':
        return [],'not queried in laboratory'
    try:
        return provider.list_dns_records(domain), 'available'
    except (EmailProviderError, ValueError):
        return [], 'unavailable'

def safe_dkim_snapshot(provider, domain_id):
    """Read only safe DKIM metadata; provider projection excludes private keys."""
    if getattr(provider, 'source', None) == 'local_catalog':
        return [], 'not queried in laboratory'
    if not isinstance(domain_id, str) or not domain_id:
        return [], 'domain unavailable'
    method = getattr(provider, 'list_dkim_signatures', None)
    if not callable(method):
        return [], 'unsupported'
    try:
        return method(domain_id), 'available'
    except (EmailProviderError, ValueError):
        return [], 'unavailable'

def safe_dns_diagnostics(domain, zone_records, dkim_signatures=()):
    """Compare expected records locally; published DNS needs an approved host resolver."""
    if not DOMAIN.fullmatch(str(domain).casefold()):
        return [], 'invalid domain'
    zone_text = next((item.get('content') for item in zone_records
                      if isinstance(item, dict) and item.get('type') == 'ZONE'
                      and isinstance(item.get('content'), str)), None)
    try:
        from maily.dns_diagnostics import diagnose_domain_dns
        plugin_context = getattr(core, 'plugin_context', None)
        host_services = getattr(plugin_context, 'services', None)
        ports = getattr(host_services, 'plugin_ports', {})
        resolver = ports.get('core.dns_resolver') if hasattr(ports, 'get') else None
        checks = diagnose_domain_dns(domain, zone_text,
            dkim_signatures=dkim_signatures, resolver=resolver)
        status = 'not verified' if resolver is None else 'available'
        return checks, status
    except (ImportError, ValueError):
        return [], 'unavailable'

def writes_disabled():
    return render_template('maily/email_error.html', message='Operação de email desativada ou fora do âmbito autorizado.', csrf=core.identity.csrf_token()), 503


def _atlas_core_mode():
    return getattr(core, "resource_context", None) is not None


def _maily_transaction():
    storage = getattr(core, "plugin_storage", None)
    if storage is not None:
        return storage.transaction()
    repository = getattr(core, "repository", None)
    if repository is not None:
        return repository.transaction()
    raise RuntimeError("maily_private_storage_unavailable")


def _lab_ui_enabled():
    """The interactive lab exists only in the isolated local test application."""
    if not has_app_context(): return False
    return (core.configuration.get('FLAREBO_LAB') == '1' and current_app.testing
            and core.configuration.get('MAIL_LAB_UI') is True)


def _lab_provider(client_id):
    """Build a request-local simulator from this client's synthetic catalogue only."""
    from maily.services import mail_lab_engine as engine
    provider=engine.SimulatedProvider()
    with _maily_transaction() as db:
        provider.accounts={r['address']:r['quota_bytes'] for r in db.execute(
            'SELECT address,quota_bytes FROM email_accounts WHERE client_id=?',(client_id,))}
        provider.aliases={r['source']:r['destination'] for r in db.execute(
            'SELECT source,destination FROM email_aliases WHERE account_id IN (SELECT id FROM email_accounts WHERE client_id=?)',
            (client_id,))}
        provider.aliases.update({r['source']:r['destination'] for r in db.execute(
            'SELECT source,destination FROM lab_mail_aliases WHERE client_id=?',(client_id,))})
        provider.domains={r['domain'] for r in db.execute('SELECT domain FROM email_domains WHERE client_id=?',(client_id,))}
        provider.domains.update(r['domain'] for r in db.execute(
            "SELECT domain FROM lab_mail_operations WHERE client_id=? AND action='domain_create' AND state='confirmed'",
            (client_id,)))
    return provider


LAB_ERROR_MESSAGES={
    'already_exists':'O recurso já existe ou está reservado.',
    'below_usage':'A quota pretendida é inferior à utilização conhecida.',
    'confirmation_required':'A operação destrutiva exige confirmação.',
    'forbidden':'A associação ou permissão atual não autoriza esta operação.',
    'idempotency_conflict':'A chave já foi usada com parâmetros diferentes.',
    'idempotency_key_used':'A operação já usou esta chave; para password é necessária uma nova ação explícita.',
    'identity_unconfirmed':'Não foi possível confirmar a identidade do recurso sintético.',
    'limit_exceeded':'A operação ultrapassa os limites configurados.',
    'limit_below_allocated':'Os limites não podem ficar abaixo dos recursos ou reservas atuais.',
    'no_limits':'Ainda não existem limites configurados para este cliente.',
    'operation_pending':'Existe uma operação pendente para este recurso.',
    'provider_unavailable':'O fornecedor simulado está indisponível.',
    'resource_has_aliases':'A caixa ainda tem aliases dependentes.',
    'resource_not_empty':'A caixa tem utilização conhecida e não pode ser eliminada no laboratório.',
    'usage_unknown_or_stale':'É necessário obter utilização atual antes de reduzir a quota.',
}


def _email_owner_index():
    """Resolve current email-domain owners through Core's typed host ports."""
    owners={}
    for client in core.clients.active_clients():
        client=dict(client)
        client_id=client.get('id')
        if not isinstance(client_id,str):
            continue
        for domain in core.hosting.explicit_email_domains(client_id):
            owners.setdefault(domain,[]).append(client)
    return owners


def _resolved_mail_service(*, permission, account_id=None, client_context=None):
    """Bind account identity only through the Core-issued authorization port."""
    from maily.core_adapter import get_core
    if client_context is not None:
        context = client_context
    elif account_id is not None:
        resolver = getattr(get_core(), "account_context", None)
        if not callable(resolver):
            raise MailyServiceUnavailable("account_context_unavailable")
        context = resolver(account_id)
        if context is None:
            raise MailyServiceUnavailable("account_context_denied")
    else:
        context = None
    return service_snapshot(get_core(), permission=permission, context=context), context


def _mail_service_live_usage(provider, *, context):
    """Project only resources on the resolved association; never infer a client."""
    service = service_snapshot(core, permission=MAILBOX_PERMISSION, context=context)
    observed = inventory(provider)
    allowed_domains = set()
    registry = getattr(core, "resource_context", None)
    if context is None or registry is None:
        raise MailyServiceUnavailable("mail_resource_scope_unavailable")
    services = registry.own_services(permission=MAILBOX_PERMISSION, context=context)
    if not any(item.get("id") == service.service_id for item in services):
        raise MailyServiceUnavailable("email_service_association_changed")
    with core.plugin_storage.transaction() as db:
        rows = db.execute(
            "SELECT domain FROM maily_domain_service_links "
            "WHERE account_id=? AND service_id=? AND state='active'",
            (context.access_account_id, service.service_id)).fetchall()
    allowed_domains = {str(row["domain"]).casefold() for row in rows}
    domains = [item for item in observed["domains"]
               if item.get("name", "").casefold() in allowed_domains]
    domain_names = {item["name"].casefold() for item in domains}
    with core.plugin_storage.transaction() as db:
        mailbox_rows = db.execute(
            "SELECT association_id,domain,remote_id,address FROM "
            "maily_mailbox_service_links WHERE account_id=? AND service_id=? "
            "AND state='active'",
            (context.access_account_id, service.service_id)).fetchall()
    mailbox_links = {(str(row["domain"]).casefold(), str(row["remote_id"]),
                      str(row["address"]).casefold()) for row in mailbox_rows}
    accounts = [item for item in observed["accounts"]
                if (item.get("domain", "").casefold() in domain_names
                    and (item.get("domain", "").casefold(), item.get("id"),
                         item.get("name", "").casefold()) in mailbox_links)]
    return service, {"domains": domains, "accounts": accounts,
                     "linked_domains": allowed_domains,
                     "linked_mailboxes": mailbox_links,
                     "counts": {"domains": len(domains), "accounts": len(accounts)}}


def _client_mailbox_aliases(account, linked_domains):
    """Return secondary addresses of an already linked mailbox, within scope.

    Registry authorizes the mailbox principal, not arbitrary address strings.
    Therefore only addresses projected from that principal by the Stalwart
    adapter and whose domain is also actively linked to this account are shown.
    """
    emails = account.get("emails")
    primary = account.get("name")
    if not isinstance(emails, (list, tuple)):
        return (), False
    allowed = {str(value).casefold() for value in linked_domains
               if isinstance(value, str)}
    primary_key = primary.casefold() if isinstance(primary, str) else None
    aliases = set()
    for value in emails:
        if not isinstance(value, str) or not EMAIL.fullmatch(value):
            continue
        normalized = value.casefold()
        local, domain = normalized.rsplit("@", 1)
        if (normalized != primary_key and domain in allowed
                and len(local) <= 64):
            aliases.add(normalized)
    ordered = tuple(sorted(aliases))
    limit = 100
    return ordered[:limit], len(ordered) > limit


def _assert_core_mail_scope(context, service_id, expected_domains,
                            expected_mailboxes=None):
    """Revalidate service ownership after additional remote read calls."""
    current = service_snapshot(core, permission=MAILBOX_PERMISSION, context=context)
    if current.service_id != service_id:
        raise MailyServiceUnavailable("email_service_association_changed")
    registry = core.resource_context
    if not any(item.get("id") == service_id for item in registry.own_services(
            permission=MAILBOX_PERMISSION, context=context)):
        raise MailyServiceUnavailable("email_service_association_changed")
    with core.plugin_storage.transaction() as db:
        rows = db.execute(
            "SELECT domain FROM maily_domain_service_links WHERE account_id=? "
            "AND service_id=? AND state='active'",
            (context.access_account_id, service_id)).fetchall()
    current_domains = {str(row["domain"]).casefold() for row in rows}
    if current_domains != set(expected_domains):
        raise MailyServiceUnavailable("email_service_association_changed")
    if expected_mailboxes is not None:
        with core.plugin_storage.transaction() as db:
            rows = db.execute(
                "SELECT association_id,domain,remote_id,address "
                "FROM maily_mailbox_service_links WHERE account_id=? "
                "AND service_id=? AND state='active'",
                (context.access_account_id, service_id)).fetchall()
        current_mailboxes = {(str(row["domain"]).casefold(), str(row["remote_id"]),
                              str(row["address"]).casefold()) for row in rows}
        if current_mailboxes != set(expected_mailboxes):
            raise MailyServiceUnavailable("email_service_association_changed")


def _authorized_mail_context():
    from maily.core_adapter import get_core
    identity = get_core().identity.current_identity()
    if identity is None or identity.authenticated is not True or identity.role == "superadmin":
        raise MailyServiceUnavailable("account_context_unavailable")
    resolver = getattr(get_core(), "client_context", None)
    context = resolver() if callable(resolver) else None
    if context is None:
        raise MailyServiceUnavailable("account_context_unavailable")
    return context


def _unique_email_owner(domain, owners=None):
    matches=(owners if owners is not None else _email_owner_index()).get(domain,[])
    return matches[0] if len(matches)==1 else None


def _lab_context(client_id, admin, manage, message=None):
    assigned_domains=set(core.hosting.explicit_email_domains(client_id)) if client_id else set()
    with _maily_transaction() as db:
        customer_rows=[dict(row) for row in core.clients.active_clients()] if admin else []
        domains=[dict(r) for r in db.execute('''SELECT domain,quota_bytes,used_bytes,state,observed_at
            FROM email_domains ORDER BY domain''') if r['domain'] in assigned_domains]
        account_candidates=[dict(r) for r in db.execute('''SELECT id,address,domain,client_id,state,quota_bytes,used_bytes
            FROM email_accounts WHERE client_id=? ORDER BY address''',(client_id,))
            if r['domain'] in assigned_domains]
        accounts=[row for row in account_candidates if account_service_is_current(db,row)]
        limit=db.execute('SELECT * FROM lab_mail_limits WHERE client_id=?',(client_id,)).fetchone() if client_id else None
        operations=[dict(r) for r in db.execute('''SELECT id,address,domain,quota,state,created_at,action,
            resource_state,credential_state,imap_state,smtp_state FROM lab_mail_operations
            WHERE client_id=? ORDER BY created_at DESC LIMIT 50''',(client_id,))] if client_id else []
        account_ids={row['id'] for row in accounts}
        alias_rows=[{'source':row['source'],'destination':row['destination'],'kind':row['kind']}
            for row in db.execute('''SELECT source,destination,kind,account_id FROM email_aliases
                ORDER BY source''') if row['account_id'] in account_ids]
        if client_id:
            alias_rows.extend(dict(row) for row in db.execute('''SELECT source,destination,'alias' AS kind
                FROM lab_mail_aliases WHERE client_id=? ORDER BY source''',(client_id,)))
    quota=limit['total_bytes'] if limit else 0
    allocated=sum(row['quota_bytes'] for row in accounts)
    reserved=0
    if client_id:
        with _maily_transaction() as db:
            reserved=db.execute("SELECT COALESCE(SUM(quota),0) FROM lab_mail_operations WHERE client_id=? AND action IN ('quota','create_account') AND state IN ('pending','uncertain')",(client_id,)).fetchone()[0]
    return render_template('maily/email_lab.html',admin=admin,manage=manage,client_id=client_id,
        customers=customer_rows,domains=domains,accounts=accounts,aliases=alias_rows,
        operations=operations,limits=dict(limit) if limit else None,allocated=allocated,
        reserved=reserved,available=max(0,quota-allocated-reserved),message=message,lang=resolve_language(),
        csrf=core.identity.csrf_token(),new_idempotency_key=secrets.token_hex)


def _email_lab_message(code):
    return LAB_ERROR_MESSAGES.get(code,'A operação simulada não foi concluída; consulte o estado no diário.')

def _create_mailbox_request(client_id, domain):
    """Create or status-check one real mailbox without journalling credentials."""
    from maily.adapters import stalwart_write
    from maily.services import remote_mail_operations
    correlation_id = secrets.token_hex(12)
    phase = "form_validation"
    domain=validate_domain(domain)
    address=request.form.get('address','').strip().lower()
    password=request.form.get('password','')
    password_confirmation=request.form.get('password_confirmation','')
    raw_quota=request.form.get('quota_bytes','')
    key=request.form.get('idempotency_key','')
    if not re.fullmatch(r'[0-9a-f]{32}',key): abort(400)
    try:
        from maily.services.quota_units import parse_quota_form
        quota=parse_quota_form(request.form)
    except ValueError:
        code = "quota_invalid"
        _log_mailbox_create_failure(correlation_id, code, "form_validation", address)
        return render_template('maily/email_error.html',message='A quota indicada não é válida. Utilize MiB ou GiB e respeite os limites apresentados.',csrf=core.identity.csrf_token(),correlation_id=correlation_id,error_code=code,error_phase="form_validation",show_diagnostics=core.identity.is_superadmin()),400
    if quota<=0 or not EMAIL.fullmatch(address) or address.rsplit('@',1)[1] != domain:
        abort(400)
    reconcile=request.form.get('reconcile')=='yes'
    if not reconcile and (not isinstance(password,str) or not 12<=len(password)<=1024
            or password!=password_confirmation
            or password.casefold() in (address.casefold(),address.split('@',1)[0].casefold())
            or password in key):
        abort(400)
    if (not _atlas_core_mode() and not reconcile
            and not stalwart_write.jmap_operation_enabled('create')):
        return writes_disabled()
    core_scope = None
    pre_write = None
    if _atlas_core_mode():
        from maily.services.core_write_authorization import (
            WriteAuthorizationDenied, authorize_domain_operation)
        try:
            phase = "core_authorization"
            core_scope = authorize_domain_operation(domain, 'mailbox.create')
        except WriteAuthorizationDenied as exc:
            if exc.code == 'email_write_scope_disabled':
                return writes_disabled()
            abort(403)
        if client_id != core_scope.account_id:
            abort(403)
        def pre_write(operation_id=None):
            from maily.services.core_write_authorization import (
                authorize_domain_operation, enforce_live_limits)
            fresh_scope = authorize_domain_operation(domain, 'mailbox.create')
            if (fresh_scope.account_id != core_scope.account_id
                    or fresh_scope.service_id != core_scope.service_id
                    or fresh_scope.domain_association_id != core_scope.domain_association_id):
                abort(403)
            enforce_live_limits(fresh_scope, provider, requested_bytes=quota,
                                creating=True, operation_id=operation_id)
    try:
        phase = "operation_journal_and_pre_jmap_authorization"
        provider=_write_adapter()
        actor=core.identity.admin_subject() if core.identity.is_superadmin() else 'client:'+client_id
        if reconcile:
            if _atlas_core_mode():
                from maily.services.core_write_authorization import authorize_domain_operation
                authorize_domain_operation(domain, 'mailbox.create')
            operation=remote_mail_operations.reconcile_account_create(
                provider,actor,key,client_id,domain,address,quota)
        else:
            operation=remote_mail_operations.execute_account_create(
                provider,actor,key,client_id,domain,address,quota,password,
                pre_write=pre_write if _atlas_core_mode() else None)
    except remote_mail_operations.OperationUncertain as exc:
        correlation_id = _log_mailbox_create_failure(
            correlation_id, "remote_outcome_uncertain",
            "jmap_or_reconciliation", address,
            operation_id=getattr(exc, "operation_id", None))
        return render_template('maily/email_error.html',message='A criação da caixa aguarda reconciliação. Consulte o estado pela mesma chave; a password não foi guardada e a criação não será reenviada.',csrf=core.identity.csrf_token(),reconcile_account={
            'domain':domain,'address':address,'quota_bytes':quota,'idempotency_key':key,
            'client_route':not core.identity.is_superadmin()}, correlation_id=correlation_id,
            error_phase="jmap_or_reconciliation",
            show_diagnostics=core.identity.is_superadmin()),202
    except remote_mail_operations.OperationConflict as exc:
        code = getattr(exc, "code", "operation_conflict")
        error_phase = ("pre_jmap_authorization" if code == "account_create_authorization_changed"
                       else "pre_journal_authorization" if code == "account_create_unauthorized"
                       else "idempotency_or_journal" if code in {
                           "idempotency_conflict", "account_create_pending", "account_create_failed"}
                       else "scope_validation" if code == "account_create_scope_changed"
                       else phase)
        correlation_id = _log_mailbox_create_failure(
            correlation_id, code, error_phase, address,
            operation_id=getattr(exc, "operation_id", None))
        message = _account_create_failure_message(code)
        return render_template('maily/email_error.html',message=message,csrf=core.identity.csrf_token(),
            correlation_id=correlation_id,error_code=code,error_phase=error_phase,
            show_diagnostics=core.identity.is_superadmin()),409
    except HTTPException as exc:
        code = "authorization_denied" if exc.code == 403 else "request_rejected"
        error_phase = "pre_jmap_authorization"
        correlation_id = _log_mailbox_create_failure(
            correlation_id, code, error_phase, address,
            operation_id=getattr(exc, "operation_id", None))
        message = ("A autorização mudou durante a validação; a chamada remota foi bloqueada."
                   if exc.code == 403 else "O pedido foi rejeitado antes da chamada remota.")
        return render_template('maily/email_error.html',message=message,csrf=core.identity.csrf_token(),
            correlation_id=correlation_id,error_code=code,error_phase=error_phase,
            show_diagnostics=core.identity.is_superadmin()), (exc.code or 400)
    except MailyServiceUnavailable as exc:
        code = getattr(exc, "code", None) or safe_provider_error_code(exc) or "service_validation_failed"
        error_phase = ("contract_limit" if any(part in code for part in ("limit", "quota", "entitlement"))
                       else "service_association" if "association" in code or "service_not_associated" in code
                       else "service_validation")
        correlation_id = _log_mailbox_create_failure(
            correlation_id, code, error_phase, address,
            operation_id=getattr(exc, "operation_id", None))
        return render_template('maily/email_error.html',message='Não foi possível validar a associação ou os limites do serviço de email.',csrf=core.identity.csrf_token(),correlation_id=correlation_id,error_code=code,error_phase=error_phase,show_diagnostics=core.identity.is_superadmin()),409
    except EmailProviderError as exc:
        code = safe_provider_error_code(exc) or "remote_service_failed"
        error_phase = "remote_provider"
        correlation_id = _log_mailbox_create_failure(
            correlation_id, code, error_phase, address,
            operation_id=getattr(exc, "operation_id", None))
        return render_template('maily/email_error.html',message='O serviço de email recusou ou não conseguiu concluir o pedido.',csrf=core.identity.csrf_token(),correlation_id=correlation_id,error_code=code,error_phase=error_phase,show_diagnostics=core.identity.is_superadmin()),503
    except Exception as exc:
        # Deliberately log only a class name from a strict allowlist. Exception
        # messages and traceback locals can contain form data or credentials.
        code = "unexpected_failure"
        error_phase = phase
        error_type = type(exc).__name__ if re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,63}", type(exc).__name__) else "Exception"
        correlation_id = _log_mailbox_create_failure(
            correlation_id, code, error_phase, address,
            exception_type=error_type, operation_id=getattr(exc, "operation_id", None))
        return render_template('maily/email_error.html',message='Ocorreu uma falha inesperada. Consulte o identificador de diagnóstico.',csrf=core.identity.csrf_token(),correlation_id=correlation_id,error_code=code,error_phase=error_phase,show_diagnostics=core.identity.is_superadmin()),500
    if isinstance(operation, dict) and operation.get("state") == "confirmed":
        _log_mailbox_create_success(operation.get("id"))
    destination='/dashboard/email/'+domain+'?operation=account_created' if core.identity.is_superadmin() else '/dashboard/client/email?operation=account_created'
    return redirect(destination,code=303)


def _account_create_failure_message(code):
    messages = {
        "account_create_unauthorized": "A associação do domínio não autoriza esta criação.",
        "account_create_authorization_changed": "A autorização ou associação mudou durante a validação; o pedido foi bloqueado antes do contacto remoto.",
        "account_create_scope_changed": "O âmbito autorizado mudou; o pedido foi bloqueado.",
        "account_already_catalogued": "A caixa já consta do catálogo do Maily.",
        "account_create_pending": "Existe uma criação por reconciliar para este endereço.",
        "idempotency_conflict": "A chave de idempotência já foi usada com parâmetros diferentes.",
        "account_create_failed": "Esta chave corresponde a uma tentativa recusada; não foi repetida.",
    }
    return messages.get(code, "A criação foi recusada antes de ser confirmada pelo fornecedor.")


def _log_mailbox_create_failure(correlation_id, code, phase, _address, *,
                                exception_type=None, operation_id=None):
    allowed_code = code if isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) else "operation_failed"
    allowed_phase = phase if isinstance(phase, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", phase) else "unknown"
    safe_type = exception_type if isinstance(exception_type, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,63}", exception_type) else None
    safe_operation_id = (operation_id if isinstance(operation_id, str)
                         and re.fullmatch(r"[0-9a-f]{32}", operation_id) else None)
    effective_correlation = safe_operation_id or correlation_id
    current_app.logger.warning(
        "maily_account_create_failed correlation_id=%s operation_id=%s phase=%s code=%s exception_type=%s",
        effective_correlation, safe_operation_id or "none", allowed_phase,
        allowed_code, safe_type or "none")
    try:
        core.audit.record(
            "superadmin", "account_create.failed", effective_correlation,
            f"correlation_id={effective_correlation}; operation_id={safe_operation_id or 'none'}; phase={allowed_phase}; code={allowed_code}")
    except Exception:
        current_app.logger.warning(
            "maily_account_create_audit_unavailable correlation_id=%s", correlation_id)
    return effective_correlation


def _log_mailbox_create_success(operation_id):
    """Use the durable operation ID as the correlation ID for confirmed creates."""
    if not isinstance(operation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", operation_id):
        current_app.logger.warning(
            "maily_account_create_correlation_unavailable phase=confirmed")
        return
    current_app.logger.info(
        "maily_account_create_confirmed correlation_id=%s operation_id=%s phase=confirmed",
        operation_id, operation_id)
    audit = getattr(core, "audit", None)
    record = getattr(audit, "record", None)
    if callable(record):
        try:
            record("superadmin", "account_create.confirmed", operation_id,
                   f"correlation_id={operation_id}; operation_id={operation_id}; state=confirmed")
        except Exception:
            current_app.logger.warning(
                "maily_account_create_audit_unavailable correlation_id=%s phase=confirmed",
                operation_id)


def _write_adapter():
    from maily.adapters.stalwart_write import JmapWriteAdapter
    factory=current_app.extensions.get('maily.stalwart.write_factory')
    return factory() if callable(factory) else (core.configuration.get('STALWART_WRITE_ADAPTER') or JmapWriteAdapter())


def _mailbox_operation_diagnostic(correlation_id, action, phase, code, *,
                                  exception_type=None, operation_id=None):
    """Log and emit only validated diagnostic metadata for a mailbox action."""
    safe_id = lambda value: value if isinstance(value, str) and re.fullmatch(r'[0-9a-f]{24}', value) else None
    safe_operation = lambda value: value if isinstance(value, str) and re.fullmatch(r'[0-9a-f]{32}', value) else None
    correlation_id = safe_id(request.environ.get('flarebo.correlation_id')) or safe_id(correlation_id) or secrets.token_hex(12)
    operation_id = safe_operation(operation_id)
    allowed_phases = {'authorization', 'core_validation', 'operation_journal',
                      'provider_operation', 'provider_configuration',
                      'reconciliation', 'unexpected'}
    phase = phase if phase in allowed_phases else 'unexpected'
    allowed_reasons = {'authorization_denied', 'association_unavailable',
                       'contract_limit_exceeded', 'operation_conflict',
                       'provider_rejected', 'provider_unavailable', 'communication_failed', 'remote_uncertain',
                       'unexpected_failure'}
    code = code if code in allowed_reasons else 'unexpected_failure'
    safe_type = (exception_type if isinstance(exception_type, str) and
                 re.fullmatch(r'[A-Za-z][A-Za-z0-9]{0,63}', exception_type) else 'unknown')
    current_app.logger.warning(
        'maily_mailbox_operation_failed correlation_id=%s operation_id=%s action=%s phase=%s reason_code=%s exception_type=%s',
        correlation_id, operation_id or 'none', action, phase, code, safe_type)
    detail = f'operation={action}; phase={phase}; reason_code={code}'
    try:
        technical = getattr(core.audit, 'technical', None)
        if phase == 'reconciliation':
            if callable(technical):
                technical('stalwart.operation_uncertain', reason_code=code)
        else:
            core.audit.record('superadmin', 'operation_refused', 'mailbox', detail)
            if phase in {'provider_operation', 'provider_configuration'} and callable(technical):
                technical('stalwart.operation_failed', reason_code=code)
    except Exception:
        current_app.logger.warning('maily_mailbox_operation_audit_unavailable correlation_id=%s', correlation_id)
    return correlation_id, operation_id


def remote_account_operation(domain):
    """Apply an explicit superadmin action to the exact JMAP account identity."""
    core.authorization.require_superadmin();core.authorization.require_csrf()
    from maily.adapters import stalwart_write
    from maily.adapters.stalwart_write import WriteUncertain
    from maily.services import remote_mail_operations
    domain=validate_domain(domain)
    remote_id=request.form.get('remote_id','')
    if not isinstance(remote_id,str) or not 1<=len(remote_id)<=256 or any(ord(char)<32 for char in remote_id): abort(400)
    if (not _atlas_core_mode()
            and not (stalwart_write.OPERATIONAL_WRITES_ENABLED
                     and stalwart_write.JMAP_WRITE_ENABLED)):
        return writes_disabled()
    address=request.form.get('address','').strip().lower()
    if not EMAIL.fullmatch(address) or address.rsplit('@',1)[1] != domain:
        abort(400)
    action=request.form.get('action','')
    if (not _atlas_core_mode()
            and not stalwart_write.jmap_operation_enabled(
                'delete' if action == 'delete' else 'update')):
        return writes_disabled()
    key=request.form.get('idempotency_key','')
    if not re.fullmatch(r'[0-9a-f]{32}',key): abort(400)
    correlation_id = (request.environ.get('flarebo.correlation_id')
                      if isinstance(request.environ.get('flarebo.correlation_id'), str)
                      and re.fullmatch(r'[0-9a-f]{24}', request.environ.get('flarebo.correlation_id'))
                      else secrets.token_hex(12))
    value=None
    if action=='quota':
        try:
            from maily.services.quota_units import parse_quota_form
            value=parse_quota_form(request.form)
        except ValueError:
            abort(400)
    elif action in ('alias_add','alias_remove'):
        value=request.form.get('alias','').strip().lower()
        if not EMAIL.fullmatch(value) or value.rsplit('@',1)[1] != domain: abort(400)
    elif action=='delete':
        if request.form.get('confirm_address','').strip().lower()!=address: abort(400)
        value=address
    elif action=='password_reset':
        value=request.form.get('password','')
        if (not 12<=len(value)<=1024 or value!=request.form.get('password_confirmation','')
                or value.casefold() in (address.split('@',1)[0].casefold(),domain.casefold())): abort(400)
    elif action not in ('suspend','reactivate'):
        abort(400)
    core_scope = None
    pre_write = None
    if _atlas_core_mode():
        from maily.services.core_write_authorization import (
            WriteAuthorizationDenied, authorize_mailbox_operation)
        operation_name = {
            'quota': 'mailbox.quota', 'password_reset': 'mailbox.password',
            'suspend': 'mailbox.suspend', 'reactivate': 'mailbox.reactivate',
            'alias_add': 'alias.create', 'alias_remove': 'alias.delete',
            'delete': 'mailbox.delete',
        }[action]
        try:
            core_scope = authorize_mailbox_operation(
                domain, remote_id, address, operation_name)
        except WriteAuthorizationDenied as exc:
            if exc.code == 'email_write_scope_disabled':
                return writes_disabled()
            correlation_id, _ = _mailbox_operation_diagnostic(
                correlation_id, action, 'authorization', 'authorization_denied',
                exception_type=type(exc).__name__)
            return render_template('maily/email_error.html',
                message='A autorização ou associação do serviço não permite esta operação.',
                csrf=core.identity.csrf_token(), correlation_id=correlation_id,
                error_code='authorization_denied', error_phase='authorization',
                show_diagnostics=core.identity.is_superadmin()), 403
        def pre_write(operation_id=None):
            from maily.services.core_write_authorization import (
                authorize_mailbox_operation, enforce_live_limits)
            fresh_scope = authorize_mailbox_operation(
                domain, remote_id, address, operation_name)
            if (fresh_scope.account_id != core_scope.account_id
                    or fresh_scope.service_id != core_scope.service_id
                    or fresh_scope.mailbox_association_id != core_scope.mailbox_association_id):
                abort(403)
            enforce_live_limits(fresh_scope, provider,
                                requested_bytes=value if action == 'quota' else None,
                                creating=False, remote_id=remote_id,
                                operation_id=operation_id)
    try:
        provider=_write_adapter()
        core.audit.record('superadmin','remote_email_operation_requested',address,action)
        if action=='password_reset':
            result=remote_mail_operations.execute_password_reset(provider,core.identity.admin_subject(),key,
                domain,address,remote_id,value,pre_write=pre_write if _atlas_core_mode() else None)
        else:
            result=remote_mail_operations.execute(provider,core.identity.admin_subject(),key,
                action,domain,address,remote_id,value,
                pre_write=pre_write if _atlas_core_mode() else None)
        core.audit.record('superadmin','remote_email_'+action,address,
                          'confirmed' if result.get('state')=='confirmed' else 'accepted_unverified')
    except HTTPException:
        raise
    except (WriteUncertain,remote_mail_operations.OperationUncertain) as exc:
        core.audit.record('superadmin','remote_email_'+action,address,'uncertain')
        operation_id = getattr(exc, 'operation_id', None)
        correlation_id, operation_id = _mailbox_operation_diagnostic(
            correlation_id, action, 'reconciliation', 'remote_uncertain',
            exception_type=type(exc).__name__, operation_id=operation_id)
        message=('Não foi possível confirmar o reset. A password não ficou guardada nem será reenviada; confirme com o utilizador antes de iniciar outro reset.'
                 if action=='password_reset' else
                 'O resultado ficou por reconciliar. Use o mesmo pedido para consultar o estado; não será reenviado automaticamente.')
        return render_template('maily/email_error.html',message=message,csrf=core.identity.csrf_token(),
            correlation_id=correlation_id,error_code='remote_uncertain',error_phase='reconciliation',
            operation_id=operation_id,
            show_diagnostics=core.identity.is_superadmin(),reconcile_operation={
            'domain':domain,'remote_id':remote_id,'address':address,'action':action,
            'idempotency_key':key,'quota_bytes':value if action=='quota' else None,
            'alias':value if action in ('alias_add','alias_remove') else None,
            'confirm_address':address if action=='delete' else None} if action!='password_reset' else None),202
    except remote_mail_operations.OperationConflict as exc:
        phase = 'provider_operation' if exc.code == 'operation_rejected' else 'operation_journal'
        reason = 'provider_rejected' if phase == 'provider_operation' else 'operation_conflict'
        correlation_id, operation_id = _mailbox_operation_diagnostic(
            correlation_id, action, phase, reason, exception_type=type(exc).__name__,
            operation_id=exc.operation_id)
        message = ('O serviço de email não confirmou a operação após a validação do recurso.' if phase == 'provider_operation'
                   else 'A operação não avançou devido a conflito de idempotência ou ação pendente.')
        return render_template('maily/email_error.html',message=message,csrf=core.identity.csrf_token(),
            correlation_id=correlation_id,error_code=reason,error_phase=phase,
            operation_id=operation_id,
            show_diagnostics=core.identity.is_superadmin()),409
    except MailyServiceUnavailable as exc:
        code = ('contract_limit_exceeded' if any(part in exc.code for part in ('limit', 'quota'))
                else 'association_unavailable' if 'association' in exc.code or 'service' in exc.code
                else 'unexpected_failure')
        correlation_id, operation_id = _mailbox_operation_diagnostic(
            correlation_id, action, 'core_validation', code, exception_type=type(exc).__name__,
            operation_id=getattr(exc, 'operation_id', None))
        return render_template('maily/email_error.html',message='A associação do serviço ou os limites contratuais não permitiram a operação.',csrf=core.identity.csrf_token(),
            correlation_id=correlation_id,error_code=code,error_phase='core_validation',
            operation_id=operation_id,
            show_diagnostics=core.identity.is_superadmin()),409
    except EmailProviderError as exc:
        code = safe_provider_error_code(exc)
        correlation_id, operation_id = _mailbox_operation_diagnostic(
            correlation_id, action, 'provider_configuration', 'provider_unavailable',
            exception_type=type(exc).__name__)
        return render_template('maily/email_error.html',message='A configuração ou comunicação com o serviço de email não permitiu iniciar a operação.',csrf=core.identity.csrf_token(),
            correlation_id=correlation_id,error_code=code,error_phase='provider_configuration',
            operation_id=operation_id,
            show_diagnostics=core.identity.is_superadmin()),503
    except Exception as exc:
        correlation_id, operation_id = _mailbox_operation_diagnostic(
            correlation_id, action, 'unexpected', 'unexpected_failure',
            exception_type=type(exc).__name__)
        return render_template('maily/email_error.html',message='Ocorreu uma falha inesperada. Consulte o identificador de diagnóstico.',csrf=core.identity.csrf_token(),
            correlation_id=correlation_id,error_code='unexpected_failure',error_phase='unexpected',
            operation_id=operation_id,
            show_diagnostics=core.identity.is_superadmin()),500
    destination='/dashboard/email/'+domain+('?operation=credential_reset_accepted' if action=='password_reset' else '')
    return redirect(destination,code=303)

def initialise():
    with _maily_transaction() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS email_domains (
          domain TEXT PRIMARY KEY, client_id TEXT, state TEXT NOT NULL CHECK(state IN ('active','suspended')), quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0), used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0), observed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS email_accounts (
          id TEXT PRIMARY KEY, address TEXT NOT NULL UNIQUE COLLATE NOCASE, domain TEXT NOT NULL REFERENCES email_domains(domain) ON DELETE RESTRICT, client_id TEXT, state TEXT NOT NULL CHECK(state IN ('active','suspended','pending_delete')), quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0), used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0), observed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS email_aliases (
          source TEXT PRIMARY KEY COLLATE NOCASE, account_id TEXT NOT NULL REFERENCES email_accounts(id) ON DELETE CASCADE, destination TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('alias','forward'))
        );
        CREATE TABLE IF NOT EXISTS maily_email_account_service_links (
          account_id TEXT PRIMARY KEY REFERENCES email_accounts(id) ON DELETE CASCADE,
          service_id TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS email_audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL, detail TEXT NOT NULL DEFAULT ''
        );
        ''')
    # The operation journal is shared by the synthetic engine and the locked
    # Stalwart integration. It is initialized only after its catalogue tables.
    from maily.services import mail_lab_engine
    mail_lab_engine.initialise_operations()
    from maily.services import remote_mail_operations
    remote_mail_operations.initialise()

def bind_account_service(db, account_id, client_id, domain, *, remote_id=None):
    """Bind a newly verified mailbox to the current immutable host association."""
    if _atlas_core_mode():
        from maily.services.mail_authorization import authorised
        from maily.core_limits import LIMIT_PERMISSION, service_snapshot
        link = db.execute(
            "SELECT account_id,service_id,association_id,resource_id,state "
            "FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE",
            (domain,),
        ).fetchone()
        if (link is None or link["state"] != "active" or link["account_id"] != client_id
                or not isinstance(remote_id, str) or not remote_id
                or not authorised(db, client_id, domain)):
            return False
        context = core.account_context(client_id)
        snapshot = service_snapshot(core, permission=LIMIT_PERMISSION, context=context)
        if snapshot.service_id != link["service_id"]:
            return False
        admin_write = core.identity.is_superadmin()
        if admin_write:
            resource = _register_admin_resource(
                context.access_account_id, snapshot.service_id, "maily.mailbox",
                remote_id, {"domain": domain}, context)
        else:
            resource = core.resource_context.register(
                context.access_account_id, snapshot.service_id, "maily.mailbox", remote_id,
                {"domain": domain})
        resource_id = getattr(resource, "id", None)
        if not isinstance(resource_id, str) or not resource_id:
            return False
        association_id = uuid.uuid4().hex
        revision = max(1, int(getattr(resource, "revision", 1)))
        try:
            db.execute("""INSERT INTO maily_mailbox_service_links
                (association_id,domain,remote_id,address,account_id,service_id,
                 resource_id,resource_revision,registry_state,state,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,'active',?)""",
                (association_id, domain, remote_id, db.execute(
                    "SELECT address FROM email_accounts WHERE id=?", (account_id,)).fetchone()["address"],
                 client_id, snapshot.service_id, resource_id, revision, "active", stamp()))
            db.execute("INSERT INTO maily_email_account_service_links(account_id,service_id) VALUES(?,?)",
                       (account_id, snapshot.service_id))
            db.execute("""INSERT INTO maily_association_audit
                (at,actor,action,resource_type,association_id,account_id,service_id,resource_ref)
                VALUES(?,?,?,?,?,?,?,?)""",
                (stamp(), str(core.identity.admin_subject()), "associate", "mailbox",
                 association_id, client_id, snapshot.service_id, remote_id))
        except Exception:
            try:
                if admin_write:
                    _invalidate_admin_resource(resource_id, revision,
                                               context.access_account_id)
                else:
                    core.resource_context.invalidate(
                        resource_id, expected_revision=revision)
            except Exception:
                current_app.logger.warning("maily_created_mailbox_resource_cleanup_failed")
            raise
        return True
    service_id=core.hosting.email_service_id(client_id,domain)
    if not service_id:
        return False
    db.execute('INSERT INTO maily_email_account_service_links(account_id,service_id) VALUES(?,?)',
        (account_id,service_id))
    return True

def account_service_is_current(db, account):
    service_id=core.hosting.email_service_id(account['client_id'],account['domain'])
    if not service_id:
        return False
    row=db.execute('SELECT service_id FROM maily_email_account_service_links WHERE account_id=?',
        (account['id'],)).fetchone()
    return bool(row and row['service_id']==service_id)

def audit(db, action, resource, detail=''):
    db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',(stamp(),'superadmin',action,resource,detail))

def validate_domain(value):
    try: return normalize_domain(value)
    except ValueError: abort(400)

def validate_quota(value):
    try: return validate_quota_value(value)
    except ValueError: abort(400)

def all_domains(q='', owner='', owner_index=None):
    owners=owner_index if owner_index is not None else _email_owner_index()
    with _maily_transaction() as db:
        rows=[dict(x) for x in db.execute('''SELECT domain,state,quota_bytes,used_bytes,observed_at
            FROM email_domains ORDER BY domain''')]
        counts={x['domain']:x['n'] for x in db.execute('SELECT domain,COUNT(*) AS n FROM email_accounts GROUP BY domain')}
    for row in rows:
        owner_row=_unique_email_owner(row['domain'],owners)
        row['client_id']=owner_row.get('id') if owner_row else None
        row['client_name']=owner_row.get('name') if owner_row else None
        row['client_active']=1 if owner_row else None
        row['accounts']=counts.get(row['domain'],0);row['status']=source_state(row['observed_at'])
    return [x for x in rows if (not q or q in x['domain']) and (not owner or (owner=='assigned')==bool(x['client_id']))]

@bp.get('/dashboard/email')
def admin_list():
    core.authorization.require_superadmin()
    q=request.args.get('q','').strip().lower();owner=request.args.get('owner','')
    account_id=request.args.get('account_id','').strip()
    service_id=request.args.get('service_id','').strip()
    view=request.args.get('view','clients').strip().lower()
    domain_filter=request.args.get('domain','').strip().lower()
    state_filter=request.args.get('state','all').strip().lower()
    server_filter=request.args.get('server','all').strip().lower()
    if (len(q)>100 or owner not in ('','assigned','unassigned')
            or len(account_id)>128 or len(service_id)>128
            or len(domain_filter)>253 or view not in ('clients','domains','mailboxes')
            or state_filter not in ('all','active','suspended','unassigned','associated',
                                    'association_unavailable','unavailable','not_determined','ambiguous')
            or server_filter not in ('all','stalwart')
            or (service_id and not account_id)):
        abort(400)
    if getattr(core, "resource_context", None) is not None:
        return _core_admin_list(q, owner, account_id, service_id, view,
                                domain_filter, state_filter, server_filter)
    if account_id or service_id:
        abort(400)
    customer_rows=[dict(row) for row in core.clients.active_clients()]
    owners=_email_owner_index()
    all_local_rows = {row['domain']: row for row in all_domains(q, '', owners)}
    local_rows = {domain: row for domain,row in all_local_rows.items() if not owner or (owner=='assigned')==bool(row['client_id'])}
    try:
        live = inventory()
        if live.get('source','stalwart')=='stalwart':
            for remote in live['domains']:
                domain = remote['name'].lower()
                if q and q not in domain: continue
                local = all_local_rows.get(domain)
                is_assigned = bool(local and local.get('client_id'))
                if owner == 'assigned' and not is_assigned: continue
                if owner == 'unassigned' and is_assigned: continue
                local_rows[domain] = {**(local or {}), 'domain': domain, 'client_name': (local or {}).get('client_name'),
                                      'accounts': len(live['accounts_by_domain'].get(domain, [])), 'remote': True,
                                      'observed': live['accounts_by_domain'].get(domain, []), 'synced_at': live['synced_at']}
            status = 'available'
        else:
            status='laboratory catalogue'
    except EmailProviderError as exc:
        live = None
        status = str(exc)
    # The pre-modular fallback has no Core Registry identities. Keep its
    # read-only domain and mailbox catalogue visible, but never invent Core
    # account/service associations or contractual limits for it.
    from maily.services.admin_inventory import filter_admin_lists
    legacy_domains = []
    legacy_mailboxes = []
    remote_domain_state = {
        str(item.get("name", "")).casefold(): item.get("enable")
        for item in (live.get("domains", []) if live else [])
        if isinstance(item, Mapping)
    }
    for item in local_rows.values():
        domain = str(item.get("domain", "")).casefold()
        observed = item.get("observed", [])
        observed = [row for row in observed if isinstance(row, Mapping)]
        quotas = [row.get("quota") for row in observed]
        usages = [row.get("used", row.get("usedQuota")) for row in observed]
        legacy_domains.append({
            "domain": domain, "account_id": "", "service_id": "",
            "client_name": item.get("client_name"), "service_name": None,
            "mailbox_count": len(observed),
            "associated_mailbox_count": len(observed) if item.get("client_id") else 0,
            "used_bytes": (sum(usages) if usages and all(type(value) is int and value >= 0
                          for value in usages) else None),
            "allocated_bytes": (sum(quotas) if quotas and all(type(value) is int and value >= 0
                               for value in quotas) else None),
            "state": "active" if item.get("client_id") else "unassigned",
            "remote_state": ("active" if remote_domain_state.get(domain) is True else
                             "suspended" if remote_domain_state.get(domain) is False else
                             "not_determined"),
            "server": "stalwart",
        })
        for mailbox in observed:
            address = mailbox.get("address") or mailbox.get("name")
            if not isinstance(address, str):
                continue
            legacy_mailboxes.append({
                "domain": domain, "address": address,
                "remote_id": str(mailbox.get("principal_id") or mailbox.get("id") or ""),
                "state": mailbox.get("state") or "not_determined",
                "used_bytes": mailbox.get("used", mailbox.get("usedQuota")),
                "quota_bytes": mailbox.get("quota"), "account_id": "",
                "service_id": "", "client_name": None,
                "association_state": "unassigned", "server": "stalwart",
            })
    legacy_view = request.args.get("view", "domains").strip().lower()
    legacy_view, legacy_admin_rows = filter_admin_lists(
        view=legacy_view, clients=[], domains=legacy_domains,
        mailboxes=legacy_mailboxes, query=q, domain=domain_filter,
        server=server_filter, state=state_filter)
    from maily.adapters import stalwart_write
    write_enabled=bool(status=='available' and stalwart_write.all_jmap_operations_enabled())
    return render_template(
        'maily/email.html', domains=list(local_rows.values()), customers=customer_rows,
        q=q, owner=owner, csrf=core.identity.csrf_token(), configured=status=='available',
        sync_status=status, synced_at=live['synced_at'] if live else None,
        creation_domains=[C7_ALLOWED_DOMAIN], lab_ui_enabled=_lab_ui_enabled(),
        write_enabled=write_enabled, new_domain_key=secrets.token_hex(16),
        admin_view=legacy_view, admin_rows=legacy_admin_rows,
        admin_domains=legacy_domains, admin_filters={"domain": domain_filter,
            "state": state_filter, "server": server_filter},
        service_choices=[], selected_account_id="", selected_service_id="",
        selected_domains=[], selected_mailboxes=[], customer_storage_ready=False,
    )


def measure_customer_storage():
    """Explicitly measure selected mailboxes and publish via Core's ledger port."""
    core.authorization.require_superadmin()
    core.authorization.require_csrf()
    account_id = request.form.get("account_id", "").strip()
    service_id = request.form.get("service_id", "").strip()
    if (not account_id or len(account_id) > 128 or not service_id
            or len(service_id) > 128):
        abort(400)
    context = core.account_context(account_id)
    if context is None or getattr(context, "access_account_id", None) != account_id:
        abort(403)
    from maily.core_limits import service_snapshot
    try:
        service = service_snapshot(core, permission=MAILBOX_PERMISSION, context=context)
    except (MailyServiceUnavailable, PermissionError, RuntimeError):
        abort(403)
    if service.service_id != service_id:
        abort(403)

    # This action is deliberately explicit so ordinary page refreshes do not
    # generate repeated Core measurement/audit events. It never uses a write
    # adapter and refuses synthetic catalogue data as a real measurement.
    try:
        provider = adapter()
        if getattr(provider, "source", "stalwart") != "stalwart":
            flash({"status": "provider_not_remote", "recorded": 0,
                 "unknown": 0, "rejected": 0, "registry_refreshed": 0},
                "maily_customer_storage")
            return redirect(url_for("maily_email_read.admin_list",
                                    account_id=account_id, service_id=service_id))
        snapshot = inventory(provider)
        from maily.services.customer_storage_provider import record_mailbox_measurements
        result = record_mailbox_measurements(
            services=core, context=context, service_id=service_id,
            inventory=snapshot)
    except EmailProviderError as exc:
        code = safe_provider_error_code(exc)
        result = {"status": "unavailable", "reason_code": code}
    except Exception as exc:
        code = getattr(exc, "code", None)
        if not isinstance(code, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code):
            code = "customer_storage_measurement_failed"
        result = {"status": "unavailable", "reason_code": code}

    status = result.get("status", "unavailable")
    if status not in {"measured", "unknown", "partial", "unavailable", "no_resources"}:
        status = "unavailable"
    flash({"status": status,
           "recorded": result.get("recorded", 0) if type(result.get("recorded", 0)) is int else 0,
           "unknown": result.get("unknown", 0) if type(result.get("unknown", 0)) is int else 0,
           "rejected": result.get("rejected", 0) if type(result.get("rejected", 0)) is int else 0,
           "registry_refreshed": (result.get("registry_refreshed", 0)
                                  if type(result.get("registry_refreshed", 0)) is int else 0)},
          "maily_customer_storage")
    if status in {"partial", "unavailable"}:
        reason = result.get("reason_code", "customer_storage_unavailable")
        if not isinstance(reason, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", reason):
            reason = "customer_storage_unavailable"
        current_app.logger.warning(
            "maily_customer_storage_measurement_unavailable status=%s reason_code=%s",
            status, reason)
    return redirect(url_for("maily_email_read.admin_list",
                            account_id=account_id, service_id=service_id))


def lab_domain_preflight():
    """Read-only, aggregate-only preflight for the explicitly approved M6.3 domain."""
    core.authorization.require_superadmin()
    domain = request.args.get('domain', '').strip().casefold()
    if domain != 'meireles.47flare.com':
        abort(400)
    try:
        provider = adapter()
        inspect = getattr(provider, 'preflight_domain_resources', None)
        if not callable(inspect):
            return render_template('maily/email_lab_preflight.html', domain=domain,
                                   status='unsupported', counts=None), 503
        counts = inspect(domain)
        with core.plugin_storage.transaction() as db:
            counts['core_domain_links'] = db.execute(
                "SELECT COUNT(*) FROM maily_domain_service_links "
                "WHERE domain=? COLLATE NOCASE", (domain,)).fetchone()[0]
            counts['core_mailbox_links'] = db.execute(
                "SELECT COUNT(*) FROM maily_mailbox_service_links "
                "WHERE domain=? COLLATE NOCASE", (domain,)).fetchone()[0]
        status = ('free' if counts.get('complete') is True
                  and all(counts.get(key) == 0 for key in (
                      'domain_principals', 'primary_mailboxes', 'mailbox_addresses',
                      'mailbox_aliases', 'mailing_list_references',
                      'domain_alias_references', 'core_domain_links',
                      'core_mailbox_links')) else
                  'occupied' if counts.get('complete') is True else 'inconclusive')
        return render_template('maily/email_lab_preflight.html', domain=domain,
                               status=status, counts=counts)
    except EmailProviderError as exc:
        current_app.logger.warning(
            'maily_lab_domain_preflight error_type=%s code=%s',
            type(exc).__name__, safe_provider_error_code(exc))
        return render_template('maily/email_lab_preflight.html', domain=domain,
                               status='unavailable', counts=None), 503
    except (MailyServiceUnavailable, PermissionError, RuntimeError, ValueError):
        return render_template('maily/email_lab_preflight.html', domain=domain,
                               status='unavailable', counts=None), 503


def _core_admin_list(query, owner_filter, account_filter="", service_filter="",
                     view="clients", domain_filter="", state_filter="all",
                     server_filter="all"):
    """Core-native inventory, optionally scoped to a Core account and service."""
    stage = "configuration"
    try:
        configured = bool(core.configuration.get_secret('STALWART_API_KEY'))
        stage = "stalwart_inventory"
        snapshot = (inventory(adapter()) if configured else
                    {"domains": [], "accounts": []})
        quota_values = [item.get("quota") for item in snapshot["accounts"]]
        usage_values = [item.get("usedQuota") for item in snapshot["accounts"]]
        observed_allocated = (sum(quota_values)
                              if all(type(value) is int and value >= 0
                                     for value in quota_values) else None)
        observed_used = (sum(usage_values)
                         if all(type(value) is int and value >= 0
                                for value in usage_values) else None)
        stage = "core_account_directory"
        accounts = core.account_directory.list_active()
        accounts_by_id = {str(item.get("id")): item for item in accounts
                          if isinstance(item, Mapping) and isinstance(item.get("id"), str)}
        if account_filter and account_filter not in accounts_by_id:
            abort(404)
        selected_account = accounts_by_id.get(account_filter)
        service_choices = []
        for account in accounts:
            stage = "core_account_context"
            account_context = core.account_context(account["id"])
            if account_context is None:
                continue
            stage = "core_owned_services"
            for service in core.resource_context.own_services(context=account_context):
                if service.get("service_key") == "maily.email":
                    limits = {}
                    try:
                        stage = "core_service_entitlements"
                        limits = core.entitlements.limits_for_service(
                            "maily.email", permission=MAILBOX_PERMISSION,
                            context=account_context)
                    except (PermissionError, RuntimeError):
                        # Missing package ceilings should block future writes,
                        # not prevent the Superadmin from seeing/associating a
                        # service that Core already considers active.
                        limits = {}
                    service_choices.append({
                        "account_id": account["id"], "account_name": account["name"],
                        "service_id": service["id"], "service_name": service["name"],
                        "mailbox_limit": limits.get("mailboxes", {}).get("value"),
                        "storage_limit": limits.get("storage", {}).get("value"),
                    })
        stage = "maily_private_storage"
        with core.plugin_storage.transaction() as db:
            domain_link_rows = [dict(row) for row in db.execute(
                "SELECT domain,account_id,service_id,resource_id,created_at,"
                "association_id,resource_revision,state,registry_state "
                "FROM maily_domain_service_links")]
            mailbox_link_rows = [dict(row) for row in db.execute(
                "SELECT domain,account_id,service_id,association_id,remote_id,address,"
                "resource_id,resource_revision,state,registry_state "
                "FROM maily_mailbox_service_links WHERE state='active'")]
        links = {row["domain"].casefold(): row for row in domain_link_rows}
        names = {account["id"]: account["name"] for account in accounts}
        services_by_domain = {choice["service_id"]: choice for choice in service_choices}
        account_services = [choice for choice in service_choices
                            if choice["account_id"] == account_filter] if account_filter else []
        selected_service = None
        if service_filter:
            selected_service = next((item for item in account_services
                                     if item["service_id"] == service_filter), None)
            if selected_service is None:
                abort(404)
        elif len(account_services) == 1:
            selected_service = account_services[0]
        elif len(account_services) > 1:
            stage = "core_service_selection_required"

        mailbox_links_by_domain = {}
        if selected_service is not None:
            stage = "maily_private_storage"
            with core.plugin_storage.transaction() as db:
                mailbox_links = [dict(row) for row in db.execute(
                    "SELECT domain,remote_id,address FROM maily_mailbox_service_links "
                    "WHERE account_id=? AND service_id=? AND state='active'",
                    (selected_service["account_id"], selected_service["service_id"]))]
            for mailbox_link in mailbox_links:
                mailbox_links_by_domain.setdefault(
                    mailbox_link["domain"].casefold(), set()).add((
                        str(mailbox_link["remote_id"]),
                        str(mailbox_link["address"]).casefold()))

        rows = []
        for remote in snapshot["domains"]:
            domain = remote["name"].casefold()
            if query and query not in domain:
                continue
            link = links.get(domain)
            choice = services_by_domain.get(link["service_id"]) if link else None
            active_link = bool(link and link["state"] == "active" and choice
                               and choice["account_id"] == link["account_id"])
            if account_filter and (
                    selected_service is None or not active_link
                    or link["account_id"] != selected_service["account_id"]
                    or link["service_id"] != selected_service["service_id"]):
                continue
            with core.plugin_storage.transaction() as db:
                mailbox_count = db.execute(
                    "SELECT COUNT(*) FROM maily_mailbox_service_links "
                    "WHERE domain=? AND state='active' AND account_id=? AND service_id=?",
                    (domain, link["account_id"], link["service_id"])
                ).fetchone()[0] if link else 0
            assigned = active_link
            if not account_filter:
                if owner_filter == "assigned" and not assigned:
                    continue
                if owner_filter == "unassigned" and assigned:
                    continue
            observed_for_domain = [item for item in snapshot["accounts"]
                                   if item.get("domain", "").casefold() == domain]
            if selected_service is not None:
                linked_keys = mailbox_links_by_domain.get(domain, set())
                observed_for_domain = [item for item in observed_for_domain
                    if (str(item.get("principal_id") or item.get("id")),
                        str(item.get("address") or item.get("name", "")).casefold())
                    in linked_keys]
            rows.append({
                "domain": domain, "client_name": names.get(link["account_id"]) if active_link else None,
                "accounts": (len(observed_for_domain) if selected_service is not None
                             else len([item for item in snapshot["accounts"]
                                       if item.get("domain", "").casefold() == domain])),
                "remote": True, "observed": observed_for_domain,
                "association_stale": bool(link and not active_link),
                "association_id": link.get("association_id") if link else None,
                "association_state": link.get("state") if link else None,
                "mailbox_associations": mailbox_count,
            })

        selected_summary = None
        if selected_account is not None and selected_service is not None:
            associated_domains = {domain for domain, link_row in links.items()
                                  if link_row["state"] == "active"
                                  and link_row["account_id"] == selected_service["account_id"]
                                  and link_row["service_id"] == selected_service["service_id"]}
            associated_keys = {(domain, remote_id, address)
                               for domain, links_for_domain in mailbox_links_by_domain.items()
                               for remote_id, address in links_for_domain
                               if domain in associated_domains}
            observed_by_key = {
                (str(item.get("domain", "")).casefold(),
                 str(item.get("principal_id") or item.get("id")),
                 str(item.get("address") or item.get("name", "")).casefold()): item
                for item in snapshot["accounts"]}
            linked_remote = [observed_by_key[key] for key in associated_keys
                             if key in observed_by_key]
            quota_complete = len(linked_remote) == len(associated_keys) and all(
                type(item.get("quota")) is int and item["quota"] >= 0
                for item in linked_remote)
            usage_complete = len(linked_remote) == len(associated_keys) and all(
                type(item.get("used")) is int and item["used"] >= 0
                for item in linked_remote)
            allocated = sum(item["quota"] for item in linked_remote) if quota_complete else None
            used = sum(item["used"] for item in linked_remote) if usage_complete else None
            storage_limit = selected_service["storage_limit"]
            selected_summary = {
                "domain_count": len(associated_domains),
                "mailbox_count": len(associated_keys),
                "observed_mailbox_count": len(linked_remote),
                "mailbox_limit": selected_service["mailbox_limit"],
                "allocated_bytes": allocated,
                "storage_limit": storage_limit,
                "used_bytes": used,
                "available_bytes": (max(0, storage_limit - allocated)
                                    if type(storage_limit) is int
                                    and type(allocated) is int else None),
                "limits_configured": (type(selected_service["mailbox_limit"]) is int
                                      and type(storage_limit) is int),
            }
        from maily.services.admin_inventory import build_admin_lists, filter_admin_lists
        all_client_rows, all_domain_rows, all_mailbox_rows = build_admin_lists(
            accounts=accounts, services=service_choices,
            domain_links=domain_link_rows, mailbox_links=mailbox_link_rows,
            remote_domains=snapshot["domains"], remote_mailboxes=snapshot["accounts"])
        scoped_service_filter = (service_filter or
                                 (selected_service["service_id"]
                                  if selected_service is not None else ""))
        selected_view, visible_rows = filter_admin_lists(
            view=view, clients=all_client_rows, domains=all_domain_rows,
            mailboxes=all_mailbox_rows, query=query, account_id=account_filter,
            service_id=scoped_service_filter, domain=domain_filter,
            server=server_filter, state=state_filter)
        _domain_view, scoped_admin_domains = filter_admin_lists(
            view="domains", clients=all_client_rows, domains=all_domain_rows,
            mailboxes=all_mailbox_rows, account_id=account_filter,
            service_id=scoped_service_filter)
        _mailbox_view, selected_mailboxes = filter_admin_lists(
            view="mailboxes", clients=all_client_rows, domains=all_domain_rows,
            mailboxes=all_mailbox_rows, account_id=account_filter,
            service_id=scoped_service_filter)
        domain_create_target = _core_domain_create_target(snapshot)
        return render_template(
            'maily/email.html', domains=rows, customers=[], service_choices=service_choices,
            account_choices=[{"id": item["id"], "name": item["name"]}
                             for item in accounts if isinstance(item, Mapping)
                             and isinstance(item.get("id"), str)
                             and isinstance(item.get("name"), str)],
            selected_account_id=account_filter,
            selected_account_name=(selected_account.get("name") if selected_account else None),
            selected_service_id=(selected_service["service_id"] if selected_service else ""),
            selected_service_name=(selected_service["service_name"] if selected_service else None),
            selected_service_choices=account_services,
            selected_summary=selected_summary,
            selected_domains=scoped_admin_domains,
            selected_mailboxes=selected_mailboxes,
            admin_view=selected_view, admin_rows=visible_rows,
            admin_filters={"domain": domain_filter, "state": state_filter,
                           "server": server_filter, "service_id": scoped_service_filter},
            admin_domains=scoped_admin_domains,
            core_storage_summary_available=False,
            customer_storage_ready=callable(getattr(core, "customer_storage", None)
                                            and getattr(core.customer_storage, "record", None)),
            selected_has_domains=bool(account_filter and selected_service and rows),
            service_selection_required=bool(account_filter and len(account_services) > 1
                                            and selected_service is None),
            selected_has_service=bool(selected_service),
            q=query, owner=owner_filter, csrf=core.identity.csrf_token(),
            observed_domain_count=len(snapshot["domains"]),
            observed_mailbox_count=len(snapshot["accounts"]),
            observed_allocated_bytes=observed_allocated,
            observed_used_bytes=observed_used,
            configured=configured,
            sync_status='available' if configured else 'Não configurado',
            association_missing=bool(configured and not service_choices),
            synced_at=stamp() if configured else None,
            storage_measurement_notice=next((message for category, message in
                get_flashed_messages(with_categories=True,
                    category_filter=["maily_customer_storage"])), None),
            creation_domains=[], lab_ui_enabled=False, write_enabled=False,
            domain_create_target=domain_create_target,
            domain_create_enabled=bool(domain_create_target),
            new_domain_key=secrets.token_hex(16),
        )
    except (MailyServiceUnavailable, EmailProviderError, PermissionError, RuntimeError) as exc:
        # Log only the bounded exception class and safe service-state code. Never
        # include request data, endpoint values, or provider response bodies.
        code = (safe_provider_error_code(exc) if isinstance(exc, EmailProviderError)
                else str(exc))
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,79}", code):
            code = "unspecified"
        current_app.logger.warning("maily_inventory_unavailable stage=%s error_type=%s code=%s",
                                  stage, type(exc).__name__, code)
        if isinstance(exc, MailyServiceUnavailable):
            message = _service_unavailable_message(exc)
        elif isinstance(exc, EmailProviderError):
            if code == "jmap_management_capability_missing":
                return render_template(
                    'maily/email.html', domains=[], customers=[], service_choices=[],
                    q=query, owner=owner_filter, csrf=core.identity.csrf_token(),
                    configured=True,
                    sync_status='API de gestão JMAP não anunciada', synced_at=None,
                    provider_notice=(
                        'O endpoint respondeu à descoberta JMAP, mas não anunciou '
                        'a capacidade de gestão necessária para consultar o inventário '
                        'com esta credencial. Verifique no Stalwart a autorização '
                        'desta credencial para a API de gestão. Nenhuma associação '
                        'foi criada e nenhuma escrita remota foi enviada.'),
                    association_missing=False, creation_domains=[],
                    lab_ui_enabled=False, write_enabled=False, new_domain_key='',
                )
            message = 'Não foi possível descobrir, autenticar ou consultar o inventário remoto de email.'
        elif isinstance(exc, PermissionError):
            message = 'O Core recusou o acesso ao contexto, serviço ou limites contratuais de email.'
        else:
            message = 'Não foi possível consultar serviços de email no Core.'
        return render_template('maily/email_error.html',
            message=message,
            csrf=core.identity.csrf_token()), 503


def _service_unavailable_message(exc):
    """Translate known Core/account states without exposing contract details."""
    messages = {
        "email_service_not_associated": (
            "Não existe um serviço de email ativo associado a esta conta no Core. "
            "Peça ao Superadmin para configurar o serviço e associar os domínios explicitamente."
        ),
        "email_limits_unavailable": "Os limites contratuais do serviço de email não estão disponíveis no Core.",
        "email_limits_invalid": "O Core devolveu limites contratuais de email inválidos.",
        "email_entitlement_unknown": "O serviço de email ainda não tem limites contratuais completos configurados.",
        "email_service_contract_unavailable": "O Core não disponibiliza os contratos necessários para consultar o serviço de email.",
        "account_context_unavailable": "Não foi possível obter um contexto de conta autorizado.",
        "account_context_denied": "A conta selecionada não está ativa ou não está autorizada.",
    }
    reason = str(exc)
    return messages.get(reason, "Não foi possível validar o serviço de email no Core.")


def _core_domain_create_target(snapshot):
    """Expose only the exact, live-authorized first-domain form in Atlas mode."""
    from maily.services.core_write_authorization import (
        WriteAuthorizationDenied, authorize_domain_creation, configured_write_scope)
    scope = configured_write_scope('domain.create')
    if scope is None:
        return ''
    domain = scope[2]
    if any(item.get('name', '').casefold() == domain
           for item in snapshot.get('domains', [])):
        return ''
    try:
        authorize_domain_creation(domain)
        return domain
    except (WriteAuthorizationDenied, PermissionError, RuntimeError,
            MailyServiceUnavailable, AttributeError, TypeError, ValueError):
        return ''


def associate_remote_domain():
    """Explicitly attach one observed Stalwart domain to an active Core service."""
    core.authorization.require_superadmin()
    core.authorization.require_csrf()
    domain = request.form.get("domain", "").strip().casefold()
    account_id = request.form.get("account_id", "")
    service_id = request.form.get("service_id", "")
    if not DOMAIN.fullmatch(domain) or not account_id or not service_id:
        abort(400)
    correlation_id = request.environ.get("flarebo.correlation_id")
    if not isinstance(correlation_id, str) or not re.fullmatch(r"[0-9a-f]{24}", correlation_id):
        correlation_id = secrets.token_hex(12)
    stage = "provider_inventory"
    registered_resource = None
    committed = False
    try:
        observed = inventory(adapter())
        if domain not in {item.get("name", "").casefold() for item in observed["domains"]}:
            abort(409)
        stage = "account_context"
        account_context = core.account_context(account_id)
        if (account_context is None
                or account_context.access_account_id != account_id):
            abort(403)
        stage = "service_association"
        services = core.resource_context.own_services(context=account_context)
        selected = next((item for item in services
                         if item.get("id") == service_id
                         and item.get("service_key") == "maily.email"), None)
        if selected is None:
            abort(403)
        association_id = uuid.uuid4().hex
        stage = "resource_registry"
        with core.plugin_storage.transaction() as db:
            current = db.execute(
                "SELECT account_id,service_id,state FROM maily_domain_service_links "
                "WHERE domain=? COLLATE NOCASE", (domain,)).fetchone()
            if current and current["state"] == "active":
                if (current["account_id"] == account_id
                        and current["service_id"] == service_id):
                    return redirect('/dashboard/email?operation=association_saved', code=303)
                else:
                    abort(409)
            resource = _register_admin_resource(
                account_context.access_account_id, service_id, "maily.domain",
                domain, {"domain": domain}, account_context)
            registered_resource = resource
            resource_id = getattr(resource, "id", None)
            if not isinstance(resource_id, str) or not resource_id:
                raise MailyServiceUnavailable("resource_registry_invalid_result")
            stage = "plugin_storage"
            db.execute("""INSERT INTO maily_domain_service_links
                (domain,account_id,service_id,resource_id,created_at,association_id,
                 resource_revision,state,revoked_at,registry_state)
                VALUES(?,?,?,?,?,?,?,?,NULL,'active')
                ON CONFLICT(domain) DO UPDATE SET account_id=excluded.account_id,
                service_id=excluded.service_id,resource_id=excluded.resource_id,
                created_at=excluded.created_at,association_id=excluded.association_id,
                resource_revision=excluded.resource_revision,state='active',revoked_at=NULL,
                registry_state='active'
                WHERE maily_domain_service_links.state!='active'""",
                (domain, account_context.access_account_id, service_id, resource_id, stamp(),
                 association_id, max(1, int(getattr(resource, "revision", 1))), "active"))
            db.execute("""INSERT INTO maily_association_audit
                (at,actor,action,resource_type,association_id,account_id,service_id,resource_ref)
                VALUES(?,?,?,?,?,?,?,?)""",
                (stamp(), str(core.identity.admin_subject()), "associate", "domain",
                 association_id, account_id, service_id, domain))
        committed = True
        stage = "audit"
        core.audit.record("superadmin", "domain.associated", domain, "service=maily.email")
        return redirect('/dashboard/email?operation=association_saved', code=303)
    except HTTPException:
        if registered_resource is not None and not committed:
            try:
                _invalidate_admin_resource(
                    registered_resource.id,
                    max(1, int(getattr(registered_resource, "revision", 1))),
                    account_context.access_account_id)
            except Exception:
                current_app.logger.warning(
                    "maily_domain_association_resource_cleanup_failed correlation_id=%s",
                    correlation_id)
        raise
    except (MailyServiceUnavailable, EmailProviderError, PermissionError, RuntimeError) as exc:
        if isinstance(exc, EmailProviderError):
            failure_code = safe_provider_error_code(exc)
        elif isinstance(exc, MailyServiceUnavailable):
            failure_code = exc.code
        else:
            failure_code = _safe_registry_failure_code(exc) or "operation_failed"
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", failure_code):
            failure_code = "operation_failed"
        current_app.logger.warning(
            "maily_domain_association_failed correlation_id=%s stage=%s "
            "exception_type=%s reason_code=%s",
            correlation_id, stage, type(exc).__name__, failure_code)
        if registered_resource is not None and not committed:
            try:
                _invalidate_admin_resource(
                    registered_resource.id,
                    max(1, int(getattr(registered_resource, "revision", 1))),
                    account_context.access_account_id)
            except Exception:
                current_app.logger.warning(
                    "maily_domain_association_resource_cleanup_failed correlation_id=%s",
                    correlation_id)
        abort(503)
    except Exception as exc:
        if registered_resource is not None and not committed:
            try:
                _invalidate_admin_resource(
                    registered_resource.id,
                    max(1, int(getattr(registered_resource, "revision", 1))),
                    account_context.access_account_id)
            except Exception:
                current_app.logger.warning(
                    "maily_domain_association_resource_cleanup_failed correlation_id=%s",
                    correlation_id)
        current_app.logger.warning(
            "maily_domain_association_failed correlation_id=%s stage=%s "
            "exception_type=%s reason_code=operation_failed",
            correlation_id, stage, type(exc).__name__)
        abort(503)




def _invalidate_resource(resource_id, revision):
    """Invalidate only Maily-owned resources through the public registry port."""
    if not resource_id:
        return
    core.resource_context.invalidate(resource_id, expected_revision=revision)


def _invalidate_account_resource(resource_id, revision, account_id):
    """Use the explicit, account-scoped admin write port for admin associations."""
    _invalidate_admin_resource(resource_id, revision, account_id)


def revoke_remote_domain():
    core.authorization.require_superadmin()
    core.authorization.require_csrf()
    domain = request.form.get("domain", "").strip().casefold()
    if not DOMAIN.fullmatch(domain):
        abort(400)
    with core.plugin_storage.transaction() as db:
        link = db.execute(
            "SELECT * FROM maily_domain_service_links WHERE domain=?", (domain,)
        ).fetchone()
        if link is None:
            abort(404)
        mailbox_links = [dict(row) for row in db.execute(
            "SELECT * FROM maily_mailbox_service_links WHERE domain=? AND service_id=? "
            "AND registry_state!='revoked'",
            (domain, link["service_id"]))]
        if link["state"] == "active":
            db.execute("""UPDATE maily_domain_service_links SET state='revoked',revoked_at=?
                WHERE domain=? AND state='active'""", (stamp(), domain))
            db.execute("""UPDATE maily_mailbox_service_links SET state='revoked',revoked_at=?
                WHERE domain=? AND service_id=? AND state='active'""",
                (stamp(), domain, link["service_id"]))
            db.execute("""INSERT INTO maily_association_audit
                (at,actor,action,resource_type,association_id,account_id,service_id,resource_ref)
                VALUES(?,?,?,?,?,?,?,?)""",
                (stamp(), str(core.identity.admin_subject()), "revoke", "domain",
                 link["association_id"], link["account_id"], link["service_id"], domain))
            for mailbox_link in mailbox_links:
                if mailbox_link["state"] == "active":
                    db.execute("""INSERT INTO maily_association_audit
                        (at,actor,action,resource_type,association_id,account_id,service_id,resource_ref)
                        VALUES(?,?,?,?,?,?,?,?)""",
                        (stamp(), str(core.identity.admin_subject()), "revoke", "mailbox",
                         mailbox_link["association_id"], mailbox_link["account_id"],
                         mailbox_link["service_id"], mailbox_link["address"]))
    try:
        _invalidate_account_resource(link["resource_id"], link["resource_revision"],
                                     link["account_id"])
        for mailbox_link in mailbox_links:
            _invalidate_account_resource(mailbox_link["resource_id"],
                                         mailbox_link["resource_revision"],
                                         mailbox_link["account_id"])
            with core.plugin_storage.transaction() as db:
                db.execute("UPDATE maily_mailbox_service_links SET registry_state='revoked' "
                           "WHERE association_id=?",
                           (mailbox_link["association_id"],))
        with core.plugin_storage.transaction() as db:
            db.execute("UPDATE maily_domain_service_links SET registry_state='revoked' "
                       "WHERE domain=? AND association_id=?",
                       (domain, link["association_id"]))
    except Exception:
        current_app.logger.warning("maily_domain_resource_invalidation_failed")
        return redirect('/dashboard/email?operation=association_revoked_registry_pending', code=303)
    core.audit.record("superadmin", "domain.removed", domain, "service=maily.email")
    return redirect('/dashboard/email?operation=association_revoked', code=303)


def associate_remote_mailbox():
    core.authorization.require_superadmin()
    core.authorization.require_csrf()
    domain = request.form.get("domain", "").strip().casefold()
    remote_id = request.form.get("remote_id", "")
    address = request.form.get("address", "").strip().casefold()
    if (not DOMAIN.fullmatch(domain) or not isinstance(remote_id, str)
            or not 1 <= len(remote_id) <= 256
            or any(ord(char) < 32 for char in remote_id)
            or not EMAIL.fullmatch(address) or address.rsplit("@", 1)[1] != domain):
        abort(400)
    registered_resource = None
    committed = False
    account_context = None
    try:
        observed = inventory(adapter())
        if not any(item.get("id") == remote_id
                   and item.get("name", "").casefold() == address
                   and item.get("domain", "").casefold() == domain
                   for item in observed["accounts"]):
            abort(409)
        with core.plugin_storage.transaction() as db:
            domain_link = db.execute(
                "SELECT * FROM maily_domain_service_links WHERE domain=? AND state='active'",
                (domain,)).fetchone()
        if domain_link is None:
            abort(409)
        account_context = core.account_context(domain_link["account_id"])
        if (account_context is None
                or account_context.access_account_id != domain_link["account_id"]):
            abort(403)
        service = service_snapshot(core, permission=MAILBOX_PERMISSION, context=account_context)
        if (service.service_id != domain_link["service_id"]
                or not any(item.get("id") == service.service_id
                           and item.get("service_key") == "maily.email"
                           for item in core.resource_context.own_services(
                               context=account_context))):
            abort(409)
        with core.plugin_storage.transaction() as db:
            existing = db.execute(
                "SELECT * FROM maily_mailbox_service_links WHERE domain=? AND remote_id=? "
                "AND state='active'", (domain, remote_id)).fetchone()
            if existing:
                if (existing["account_id"] == domain_link["account_id"]
                        and existing["service_id"] == domain_link["service_id"]
                        and existing["address"].casefold() == address):
                    return redirect('/dashboard/email/' + domain +
                                    '?operation=mailbox_association_saved', code=303)
                abort(409)
            active_links = [dict(row) for row in db.execute(
                "SELECT domain,remote_id,address FROM maily_mailbox_service_links "
                "WHERE account_id=? AND service_id=? AND state='active'",
                (domain_link["account_id"], service.service_id))]
            observed_by_key = {
                (item.get("domain", "").casefold(), item.get("id"),
                 item.get("name", "").casefold()): item
                for item in observed["accounts"]
            }
            linked_accounts = []
            for link in active_links:
                key = (link["domain"].casefold(), link["remote_id"],
                       link["address"].casefold())
                account = observed_by_key.get(key)
                if account is None:
                    raise MailyServiceUnavailable("email_usage_unknown")
                linked_accounts.append(account)
            target = observed_by_key[(domain, remote_id, address)]
            quota_values = [item.get("quota") for item in linked_accounts]
            usage_values = [item.get("usedQuota") for item in linked_accounts]
            quota = target.get("quota")
            used = target.get("usedQuota")
            if (type(quota) is not int or quota < 0
                    or type(used) is not int or used < 0
                    or any(type(value) is not int or value < 0
                           for value in quota_values + usage_values)):
                raise MailyServiceUnavailable("email_usage_unknown")
            service = service_snapshot(
                core, permission=MAILBOX_PERMISSION, context=account_context)
            if (service.service_id != domain_link["service_id"]
                    or not any(item.get("id") == service.service_id
                               and item.get("service_key") == "maily.email"
                               for item in core.resource_context.own_services(
                                   context=account_context))):
                raise MailyServiceUnavailable("email_service_association_changed")
            enforce_account_quota(
                service, mailbox_count=len(linked_accounts),
                allocated_bytes=sum(quota_values),
                used_bytes=sum(usage_values) + used,
                requested_bytes=quota, creating=True)
            association_id = uuid.uuid4().hex
            resource = _register_admin_resource(
                account_context.access_account_id, service.service_id, "maily.mailbox",
                remote_id, {"domain": domain}, account_context)
            registered_resource = resource
            resource_id = getattr(resource, "id", None)
            if not isinstance(resource_id, str) or not resource_id:
                raise MailyServiceUnavailable("resource_registry_invalid_result")
            db.execute("""INSERT INTO maily_mailbox_service_links
                (association_id,domain,remote_id,address,account_id,service_id,resource_id,
                 resource_revision,registry_state,state,created_at,revoked_at)
                VALUES(?,?,?,?,?,?,?,?, 'active','active',?,NULL)""",
                (association_id, domain, remote_id, address, domain_link["account_id"],
                 domain_link["service_id"], resource_id,
                 max(1, int(getattr(resource, "revision", 1))), stamp()))
            db.execute("""INSERT INTO maily_association_audit
                (at,actor,action,resource_type,association_id,account_id,service_id,resource_ref)
                VALUES(?,?,?,?,?,?,?,?)""",
                (stamp(), str(core.identity.admin_subject()), "associate", "mailbox",
                 association_id, domain_link["account_id"], domain_link["service_id"], address))
        committed = True
    except HTTPException:
        if registered_resource is not None and not committed and account_context is not None:
            try:
                _invalidate_admin_resource(
                    registered_resource.id,
                    max(1, int(getattr(registered_resource, "revision", 1))),
                    account_context.access_account_id)
            except Exception:
                current_app.logger.warning("maily_mailbox_resource_cleanup_failed")
        raise
    except (MailyServiceUnavailable, EmailProviderError, PermissionError, RuntimeError) as exc:
        if registered_resource is not None and not committed and account_context is not None:
            try:
                _invalidate_admin_resource(
                    registered_resource.id,
                    max(1, int(getattr(registered_resource, "revision", 1))),
                    account_context.access_account_id)
            except Exception:
                current_app.logger.warning("maily_mailbox_resource_cleanup_failed")
        if isinstance(exc, MailyServiceUnavailable):
            reason_code = exc.code
        else:
            reason_code = _safe_registry_failure_code(exc) or "operation_failed"
        current_app.logger.warning(
            "maily_mailbox_association_failed exception_type=%s reason_code=%s",
            type(exc).__name__, reason_code)
        abort(503)
    except Exception as exc:
        if registered_resource is not None and not committed and account_context is not None:
            try:
                _invalidate_admin_resource(
                    registered_resource.id,
                    max(1, int(getattr(registered_resource, "revision", 1))),
                    account_context.access_account_id)
            except Exception:
                current_app.logger.warning("maily_mailbox_resource_cleanup_failed")
        current_app.logger.warning(
            "maily_mailbox_association_failed exception_type=%s "
            "reason_code=operation_failed", type(exc).__name__)
        abort(503)
    core.audit.record("superadmin", "mailbox.associated", address, "service=maily.email")
    return redirect('/dashboard/email/' + domain + '?operation=mailbox_association_saved', code=303)


def revoke_remote_mailbox():
    core.authorization.require_superadmin()
    core.authorization.require_csrf()
    association_id = request.form.get("association_id", "")
    if not re.fullmatch(r"[0-9a-f]{32}", association_id):
        abort(400)
    with core.plugin_storage.transaction() as db:
        link = db.execute(
            "SELECT * FROM maily_mailbox_service_links WHERE association_id=?",
            (association_id,)).fetchone()
        if link is None:
            abort(404)
        if link["state"] == "active":
            db.execute("""UPDATE maily_mailbox_service_links SET state='revoked',revoked_at=?
                WHERE association_id=? AND state='active'""", (stamp(), association_id))
            db.execute("""INSERT INTO maily_association_audit
                (at,actor,action,resource_type,association_id,account_id,service_id,resource_ref)
                VALUES(?,?,?,?,?,?,?,?)""",
                (stamp(), str(core.identity.admin_subject()), "revoke", "mailbox",
                 association_id, link["account_id"], link["service_id"], link["address"]))
    try:
        _invalidate_account_resource(link["resource_id"], link["resource_revision"],
                                     link["account_id"])
        with core.plugin_storage.transaction() as db:
            db.execute("UPDATE maily_mailbox_service_links SET registry_state='revoked' "
                       "WHERE association_id=?", (association_id,))
    except Exception:
        current_app.logger.warning("maily_mailbox_resource_invalidation_failed")
        return redirect('/dashboard/email/' + link["domain"] +
                        '?operation=association_revoked_registry_pending', code=303)
    core.audit.record("superadmin", "mailbox.removed", link["address"], "service=maily.email")
    return redirect('/dashboard/email/' + link["domain"] + '?operation=association_revoked', code=303)


@bp.post('/dashboard/email/create-account')
def create_account_request():
    if _atlas_core_mode(): return writes_disabled()
    # This route validates the Superadmin form only. Execution is deliberately
    # unavailable until a separately reviewed engine integration is enabled.
    try:
        core.authorization.require_superadmin()
    except HTTPException as exc:
        if exc.code==403: _log_create_form_rejection('superadmin_session')
        raise
    try:
        core.authorization.require_csrf()
    except HTTPException as exc:
        if exc.code==403: _log_create_form_rejection('csrf')
        raise
    domain=request.form.get('domain','').strip().casefold()
    submitted_name=request.form.get('local_part','').strip().casefold()
    password=request.form.get('password','')
    confirmation=request.form.get('password_confirmation','')
    quota_raw=request.form.get('quota_bytes','')
    confirmed=request.form.get('confirm_operation')=='yes'
    if domain != C7_ALLOWED_DOMAIN:
        _log_create_form_rejection('domain_allowlist')
        abort(403)
    # The UI calls this field a mailbox name; accept either its local part or
    # the exact approved full address. Never broaden the approved address.
    if '@' in submitted_name:
        local, separator, submitted_domain = submitted_name.partition('@')
        candidate_address = submitted_name if separator and '@' not in submitted_domain else ''
        if submitted_domain != domain:
            candidate_address = ''
    else:
        local = submitted_name
        candidate_address = local + '@' + domain
    if not LOCAL.fullmatch(local) or candidate_address != C7_ALLOWED_ADDRESS:
        _log_create_form_rejection('address_allowlist')
        abort(403)
    try:
        quota=validate_quota(quota_raw)
    except (ValueError, TypeError):
        abort(400)
    if quota != C7_ALLOWED_QUOTA:
        abort(400)
    if (not isinstance(password,str) or not 12 <= len(password) <= 1024
            or password != confirmation or password.lower() in C7_ALLOWED_ADDRESS.lower()
            or not confirmed):
        abort(400)
    # Password variables remain request-local and are never passed to a logger,
    # template, session, database, audit row or provider in this stage.
    return render_template('maily/email_error.html',message='Criação de caixas ainda não ativada.',csrf=core.identity.csrf_token()),503


@bp.post('/dashboard/email/domains')
def create_domain():
    core.authorization.require_superadmin();core.authorization.require_csrf()
    from maily.adapters import stalwart_write
    from maily.services import remote_mail_operations
    if not _atlas_core_mode() and not stalwart_write.jmap_operation_enabled('create'):
        return writes_disabled()
    domain=validate_domain(request.form.get('domain',''))
    key=request.form.get('idempotency_key','')
    if not re.fullmatch(r'[0-9a-f]{32}',key): abort(400)
    if _atlas_core_mode():
        from maily.services.core_write_authorization import (
            WriteAuthorizationDenied, authorize_domain_creation)
        try:
            core_scope = authorize_domain_creation(domain, allow_linked=True)
        except WriteAuthorizationDenied as exc:
            if exc.code == 'email_write_scope_disabled':
                return writes_disabled()
            abort(403)
        def pre_write(operation_id=None):
            fresh_scope = authorize_domain_creation(domain, allow_linked=True)
            if (fresh_scope.account_id != core_scope.account_id
                    or fresh_scope.service_id != core_scope.service_id):
                abort(403)
    else:
        pre_write = None
    provider=_write_adapter()
    try:
        result=remote_mail_operations.execute_domain_create(
            provider,core.identity.admin_subject(),key,domain,
            pre_write=pre_write if _atlas_core_mode() else None)
    except remote_mail_operations.OperationUncertain:
        return render_template('maily/email_error.html',message='A criação do domínio ficou pendente de reconciliação. Use a mesma chave para consultar o estado; o pedido não será reenviado.',csrf=core.identity.csrf_token(),reconcile_domain={'domain':domain,'idempotency_key':key}),202
    except remote_mail_operations.OperationConflict:
        return render_template('maily/email_error.html',message='O domínio já existe, a chave conflita ou existe uma operação por reconciliar.',csrf=core.identity.csrf_token()),409
    with _maily_transaction() as db:
        db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',(stamp(),core.identity.admin_subject(),'create_domain',domain,'confirmed; unassigned'))
    core.audit.record('superadmin', 'domain.created', domain, 'confirmed')
    return redirect('/dashboard/email?operation=domain_created',code=303)

@bp.get('/dashboard/email/<domain>')
def admin_domain(domain):
    core.authorization.require_superadmin()
    if getattr(core, "resource_context", None) is not None:
        return _core_admin_domain(domain)
    domain=validate_domain(domain)
    assigned_owner=_unique_email_owner(domain)
    with _maily_transaction() as db:
        row=db.execute('''SELECT domain,state,quota_bytes,used_bytes,observed_at
            FROM email_domains WHERE domain=?''',(domain,)).fetchone()
        row=dict(row) if row else None
        if row:
            row['client_id']=assigned_owner.get('id') if assigned_owner else None
            row['client_name']=assigned_owner.get('name') if assigned_owner else None
        accounts=db.execute('SELECT * FROM email_accounts WHERE domain=? ORDER BY address',(domain,)).fetchall()
        aliases={x['id']:[] for x in accounts}
        for x in db.execute('SELECT * FROM email_aliases WHERE account_id IN (SELECT id FROM email_accounts WHERE domain=?) ORDER BY source',(domain,)): aliases.setdefault(x['account_id'],[]).append(x)
        audit_rows=db.execute("SELECT at,action,resource,detail FROM email_audit WHERE resource=? OR resource LIKE ? ORDER BY id DESC LIMIT 30",(domain,'%@'+domain)).fetchall()
    if not row:
        row={'domain':domain,'client_name':None,'client_id':None,'quota_bytes':None,'used_bytes':None,'state':'not_in_local_catalog','observed_at':''}
    live_accounts=[];live_dns=[];live_mailing_lists=[];live_dkim=[];dns_checks=[];remote_domain=None;mailing_lists_status='unknown';dkim_status='unknown';dns_diagnostic_status='unknown';dns_status='unknown';sync_status='unknown';synced_at=None
    try:
        provider=adapter();live=inventory(provider);live_accounts=live['accounts_by_domain'].get(domain,[]);sync_status='laboratory catalogue' if live.get('source')=='local_catalog' else 'available';synced_at=live['synced_at']
        matching_domains=[item for item in live['domains'] if item.get('name','').casefold()==domain.casefold()]
        if len(matching_domains)==1:
            remote_domain=matching_domains[0]
        live_dns,dns_status=safe_dns_snapshot(provider,domain)
        if remote_domain:
            live_dkim,dkim_status=safe_dkim_snapshot(provider,remote_domain.get('id'))
            dns_checks,dns_diagnostic_status=safe_dns_diagnostics(domain,live_dns,live_dkim)
        if live.get('source')=='local_catalog':
            mailing_lists_status='not queried in laboratory'
        elif hasattr(provider,'list_mailing_lists'):
            domain_ids=[item.get('id') for item in live['domains'] if item.get('name','').lower()==domain]
            if len(domain_ids)==1 and isinstance(domain_ids[0],str):
                try:
                    from maily.adapters import stalwart_write
                    include_members = bool(stalwart_write.all_jmap_operations_enabled())
                    live_mailing_lists=provider.list_mailing_lists(
                        domain_ids[0], include_recipients=include_members)
                    mailing_lists_status='available'
                except EmailProviderError:
                    mailing_lists_status='unavailable'
            else:
                mailing_lists_status='domain unavailable'
        else:
            mailing_lists_status='unsupported'
    except EmailProviderError as exc: sync_status=str(exc)
    from maily.adapters import stalwart_write
    write_enabled=bool(sync_status=='available' and stalwart_write.all_jmap_operations_enabled())
    operation_keys={item['address']:{
        'quota':secrets.token_hex(16),'alias_add':secrets.token_hex(16),
        'alias_remove':{alias:secrets.token_hex(16) for alias in item.get('principal_emails',[]) if alias.casefold()!=item['address'].casefold()},
        'suspend':secrets.token_hex(16),'reactivate':secrets.token_hex(16),'delete':secrets.token_hex(16),
        'password_reset':secrets.token_hex(16),
    } for item in live_accounts} if write_enabled else {}
    if write_enabled:
        operation_keys.update({'list:'+item['id']:{'recipients':secrets.token_hex(16),'delete':secrets.token_hex(16)}
                               for item in live_mailing_lists})
    return render_template('maily/email_domain.html',row=dict(row),remote_domain=remote_domain,accounts=accounts,aliases=aliases,live_accounts=live_accounts,live_mailing_lists=live_mailing_lists,mailing_lists_status=mailing_lists_status,live_dkim=live_dkim,dkim_status=dkim_status,dns_checks=dns_checks,dns_diagnostic_status=dns_diagnostic_status,live_dns=live_dns,dns_status=dns_status,sync_status=sync_status,synced_at=synced_at,inventory_source='local_catalog' if sync_status=='laboratory catalogue' else 'stalwart',audit_rows=audit_rows,stale=source_state(row['observed_at'])!='available',csrf=core.identity.csrf_token(),write_enabled=write_enabled,operation_keys=operation_keys,new_account_key=secrets.token_hex(16),mailing_list_create_key=secrets.token_hex(16),domain_operation_key=secrets.token_hex(16),domain_delete_key=secrets.token_hex(16))


def _core_admin_domain(domain):
    """Core-native detail view; use only Maily storage and approved Core ports."""
    domain = validate_domain(domain)
    live_accounts=[]; live_dns=[]; live_dkim=[]; dns_checks=[]; live_mailing_lists=[]
    live_inventory=None
    remote_domain=None; sync_status='Não configurado'; dns_status='unknown'
    dkim_status='unknown'; dns_diagnostic_status='unknown'; mailing_lists_status='unknown'
    service_label=None; client_name=None; limits={}
    configured = bool(core.configuration.get_secret('STALWART_API_KEY'))
    if configured:
        try:
            provider = adapter()
            live_inventory = inventory(provider)
            matches = [item for item in live_inventory['domains']
                       if item.get('name', '').casefold() == domain.casefold()]
            if len(matches) != 1:
                abort(404)
            remote_domain = matches[0]
            sync_status = 'available'
            live_accounts = live_inventory['accounts_by_domain'].get(domain.casefold(), [])
            live_dns, dns_status = safe_dns_snapshot(provider, domain)
            live_dkim, dkim_status = safe_dkim_snapshot(provider, remote_domain.get('id'))
            dns_checks, dns_diagnostic_status = safe_dns_diagnostics(domain, live_dns, live_dkim)
            if isinstance(remote_domain.get('id'), str) and callable(
                    getattr(provider, 'list_mailing_lists', None)):
                try:
                    live_mailing_lists = provider.list_mailing_lists(remote_domain['id'])
                    mailing_lists_status = 'available'
                except (EmailProviderError, ValueError):
                    mailing_lists_status = 'unavailable'
            else:
                mailing_lists_status = 'unsupported'
        except EmailProviderError:
            sync_status = 'unavailable'

    # The local association is informative only while its Core service is
    # active. own_services() revalidates it against the selected Core account.
    with core.plugin_storage.transaction() as db:
        link = db.execute(
            "SELECT account_id,service_id,association_id,resource_id,resource_revision,state "
            "FROM maily_domain_service_links WHERE domain=?",
            (domain,)).fetchone()
    domain_association_active = False
    if link and link["state"] == "active":
        account_context = core.account_context(link['account_id'])
        if account_context is not None:
            services = core.resource_context.own_services(context=account_context)
            active = next((item for item in services
                           if item.get('id') == link['service_id']
                           and item.get('service_key') == 'maily.email'), None)
            if active:
                domain_association_active = True
                account = next((item for item in core.account_directory.list_active()
                                if item.get('id') == link['account_id']), None)
                client_name = account.get('name') if account else None
                service_label = active.get('name') or active.get('service_key')
                try:
                    limits = core.entitlements.limits_for_service(
                        'maily.email', permission=MAILBOX_PERMISSION, context=account_context)
                except (PermissionError, RuntimeError):
                    limits = {}

    with core.plugin_storage.transaction() as db:
        if domain_association_active:
            service_domain_rows = db.execute(
                "SELECT domain FROM maily_domain_service_links "
                "WHERE account_id=? AND service_id=? AND state='active'",
                (link['account_id'], link['service_id'])).fetchall()
            service_mailbox_rows = db.execute(
                "SELECT domain,remote_id,address FROM maily_mailbox_service_links "
                "WHERE account_id=? AND service_id=? AND state='active'",
                (link['account_id'], link['service_id'])).fetchall()
        else:
            service_domain_rows=[]; service_mailbox_rows=[]
        mailbox_rows = db.execute(
            "SELECT association_id,remote_id,address,account_id,service_id,resource_id,"
            "resource_revision,registry_state,state FROM maily_mailbox_service_links "
            "WHERE domain=? AND (state='active' OR registry_state!='revoked')",
            (domain,)).fetchall()
        audit_rows = [dict(row) for row in db.execute(
            "SELECT at,action,resource_type,resource_ref FROM maily_association_audit "
            "WHERE resource_ref=? ORDER BY id DESC LIMIT 30", (domain,))]
    service_domains = {str(item['domain']).casefold() for item in service_domain_rows}
    service_mailbox_links = {
        (str(item['domain']).casefold(), str(item['remote_id']),
         str(item['address']).casefold()) for item in service_mailbox_rows}
    service_observed = {}
    if live_inventory is not None:
        service_observed = {
            (str(item.get('domain', '')).casefold(),
             str(item.get('principal_id') or item.get('id')),
             str(item.get('address') or item.get('name', '')).casefold()): item
            for item in live_inventory['accounts']
            if str(item.get('domain', '')).casefold() in service_domains}
    linked_service_accounts = [service_observed[key] for key in service_mailbox_links
                               if key in service_observed]
    service_quota_complete = (len(linked_service_accounts) == len(service_mailbox_links)
                              and all(type(item.get('quota')) is int
                                      and item['quota'] >= 0
                                      for item in linked_service_accounts))
    service_usage_complete = (len(linked_service_accounts) == len(service_mailbox_links)
                              and all(type(item.get('used')) is int
                                      and item['used'] >= 0
                                      for item in linked_service_accounts))
    service_summary = {
        'domain_count': len(service_domains),
        'mailbox_count': len(service_mailbox_links),
        'observed_mailbox_count': len(linked_service_accounts),
        'allocated_bytes': (sum(item['quota'] for item in linked_service_accounts)
                            if service_quota_complete else None),
        'used_bytes': (sum(item['used'] for item in linked_service_accounts)
                       if service_usage_complete else None),
    } if domain_association_active else None
    if service_summary is not None:
        service_summary['available_bytes'] = (
            max(0, limits['storage']['value'] - service_summary['allocated_bytes'])
            if service_summary['allocated_bytes'] is not None
            and type(limits.get('storage', {}).get('value')) is int else None)
    link_by_remote = {str(row["remote_id"]): dict(row) for row in mailbox_rows
                      if domain_association_active
                      and row["state"] == "active"
                      and row["account_id"] == link["account_id"]
                      and row["service_id"] == link["service_id"]}
    pending_by_remote = {str(row["remote_id"]): dict(row) for row in mailbox_rows
                         if row["state"] == "revoked" and row["registry_state"] != "revoked"}
    mailbox_rows = [link_by_remote.get(str(item.get("principal_id"))) for item in live_accounts]
    mailbox_rows = [active or pending_by_remote.get(str(item.get("principal_id")))
                    for item, active in zip(live_accounts, mailbox_rows)]
    assigned_live_accounts = [item for item, item_link in zip(live_accounts, mailbox_rows)
                              if item_link is not None
                              and item_link["state"] == "active"
                              and isinstance(item.get("address"), str)
                              and item_link["address"].casefold() == item["address"].casefold()]

    allocated = (sum(item['quota'] for item in assigned_live_accounts)
                 if all(type(item.get('quota')) is int and item['quota'] >= 0
                        for item in assigned_live_accounts) else None)
    used = (sum(item['used'] for item in assigned_live_accounts)
            if all(type(item.get('used')) is int and item['used'] >= 0
                   for item in assigned_live_accounts) else None)
    row = {'domain': domain, 'state': 'available' if remote_domain else 'unknown',
           'client_name': client_name, 'service_name': service_label,
           'quota_bytes': limits.get('storage', {}).get('value') if hasattr(limits, 'get') else None,
           'mailbox_limit': limits.get('mailboxes', {}).get('value') if hasattr(limits, 'get') else None,
           'used_bytes': used if assigned_live_accounts or domain_association_active else None, 'observed_at': stamp(),
           'assigned_mailboxes': len(assigned_live_accounts),
           'contract_limits': bool(domain_association_active),
           'account_id': link['account_id'] if domain_association_active else None,
           'service_id': link['service_id'] if domain_association_active else None,
           'association_state': link['state'] if link else None}
    if row['quota_bytes'] is not None:
        row['allocated_bytes'] = allocated
        row['available_bytes'] = (max(0, row['quota_bytes'] - allocated)
                                  if type(allocated) is int else None)
    from maily.services.core_write_authorization import (
        WriteAuthorizationDenied, authorize_domain_operation,
        authorize_mailbox_operation)
    mailbox_create_enabled = False
    try:
        authorize_domain_operation(domain, 'mailbox.create')
        mailbox_create_enabled = True
    except (WriteAuthorizationDenied, PermissionError, RuntimeError,
            MailyServiceUnavailable, AttributeError, TypeError):
        pass
    operation_keys = {}
    operation_map = {
        'quota': 'mailbox.quota', 'alias_add': 'alias.create',
        'alias_remove': 'alias.delete', 'suspend': 'mailbox.suspend',
        'reactivate': 'mailbox.reactivate', 'password_reset': 'mailbox.password',
        'delete': 'mailbox.delete',
    }
    for account in assigned_live_accounts:
        address, remote_id = account.get('address'), account.get('principal_id')
        if not isinstance(address, str) or not isinstance(remote_id, str):
            continue
        grants = {}
        for key, action in operation_map.items():
            try:
                authorize_mailbox_operation(domain, remote_id, address, action)
                grants[key] = True
            except (WriteAuthorizationDenied, PermissionError, RuntimeError,
                    MailyServiceUnavailable, AttributeError, TypeError):
                continue
        if grants:
            entry = dict(grants)
            for key in grants:
                if key == 'alias_remove':
                    entry[key] = {
                        alias: secrets.token_hex(16)
                        for alias in account.get('principal_emails', [])
                        if isinstance(alias, str) and '@' in alias
                        and alias.rsplit('@', 1)[1].casefold() == domain.casefold()
                        and alias.casefold() != address.casefold()}
                else:
                    entry[key] = secrets.token_hex(16)
            operation_keys[address] = entry
    scoped_write_available = mailbox_create_enabled or bool(operation_keys)
    return render_template('maily/email_domain.html', row=row, remote_domain=remote_domain,
        accounts=[], aliases={}, live_accounts=live_accounts, live_mailing_lists=live_mailing_lists,
        mailing_lists_status=mailing_lists_status, live_dkim=live_dkim, dkim_status=dkim_status,
        dns_checks=dns_checks, dns_diagnostic_status=dns_diagnostic_status,
        live_dns=live_dns, dns_status=dns_status, sync_status=sync_status, synced_at=stamp() if configured else None,
        inventory_source='stalwart', audit_rows=audit_rows, stale=False, csrf=core.identity.csrf_token(),
        write_enabled=False, mailbox_create_enabled=mailbox_create_enabled,
        scoped_write_available=scoped_write_available,
        operation_keys=operation_keys, new_account_key=secrets.token_hex(16), mailing_list_create_key='',
        domain_operation_key='', domain_delete_key='',
        mailbox_associations=mailbox_rows, domain_association_active=domain_association_active,
        service_summary=service_summary,
        assigned_live_accounts=assigned_live_accounts)


def domain_operation(domain):
    core.authorization.require_superadmin();core.authorization.require_csrf()
    from maily.adapters import stalwart_write
    from maily.services import remote_mail_operations
    if not (stalwart_write.OPERATIONAL_WRITES_ENABLED and stalwart_write.JMAP_WRITE_ENABLED):
        return writes_disabled()
    domain=validate_domain(domain)
    action=request.form.get('action','')
    if action not in ('enable','disable','delete'):
        abort(400)
    core_scope = None
    pre_write = None
    if _atlas_core_mode():
        from maily.services.core_write_authorization import (
            WriteAuthorizationDenied, authorize_domain_operation)
        operation_name = {'enable': 'domain.enable', 'disable': 'domain.disable',
                          'delete': 'domain.delete'}[action]
        try:
            core_scope = authorize_domain_operation(domain, operation_name)
        except WriteAuthorizationDenied as exc:
            if exc.code == 'email_write_scope_disabled':
                return writes_disabled()
            abort(403)
        def pre_write(operation_id=None):
            fresh_scope = authorize_domain_operation(domain, operation_name)
            if (fresh_scope.account_id != core_scope.account_id
                    or fresh_scope.service_id != core_scope.service_id
                    or fresh_scope.domain_association_id != core_scope.domain_association_id):
                abort(403)
    if not stalwart_write.jmap_operation_enabled('delete' if action=='delete' else 'update'):
        return writes_disabled()
    key=request.form.get('idempotency_key','')
    if not re.fullmatch(r'[0-9a-f]{32}',key): abort(400)
    remote_id=request.form.get('remote_id','')
    if not isinstance(remote_id,str) or not remote_id or len(remote_id)>256 or any(ord(char)<32 for char in remote_id):
        abort(400)
    try:
        provider=_write_adapter()
        if action=='delete':
            confirmation=request.form.get('confirmation','')
            if confirmation!=domain: abort(400)
            if _atlas_core_mode():
                fresh_scope = authorize_domain_operation(domain, operation_name)
                if (fresh_scope.account_id != core_scope.account_id
                        or fresh_scope.service_id != core_scope.service_id
                        or fresh_scope.domain_association_id != core_scope.domain_association_id):
                    abort(403)
            result=remote_mail_operations.execute_domain_delete(
                provider,core.identity.admin_subject(),key,domain,remote_id,confirmation)
        else:
            matches=[item for item in provider.list_principals('domain')
                     if item.get('id')==remote_id and item.get('name','').casefold()==domain.casefold()]
            if len(matches)!=1: abort(404)
            if _atlas_core_mode():
                fresh_scope = authorize_domain_operation(domain, operation_name)
                if (fresh_scope.account_id != core_scope.account_id
                        or fresh_scope.service_id != core_scope.service_id
                        or fresh_scope.domain_association_id != core_scope.domain_association_id):
                    abort(403)
            result=remote_mail_operations.execute_domain_update(
                provider,core.identity.admin_subject(),key,domain,remote_id,action=='enable')
    except remote_mail_operations.OperationUncertain:
        if action=='delete':
            return render_template('maily/email_error.html',message='A remoção do domínio aguarda reconciliação. Consulte o estado pela mesma chave; a remoção não será repetida.',csrf=core.identity.csrf_token(),reconcile_domain_deletion={'domain':domain,'remote_id':remote_id,'idempotency_key':key}),202
        return render_template('maily/email_error.html',message='A alteração do domínio aguarda reconciliação. Consulte o estado pela mesma chave; o pedido não será reenviado.',csrf=core.identity.csrf_token(),reconcile_domain_mutation={'domain':domain,'action':action,'remote_id':remote_id,'idempotency_key':key}),202
    except remote_mail_operations.OperationConflict:
        message='A remoção foi recusada: o domínio pode estar atribuído, ter recursos dependentes ou existir uma operação pendente.' if action=='delete' else 'A alteração foi recusada, a chave conflita ou existe uma operação pendente.'
        return render_template('maily/email_error.html',message=message,csrf=core.identity.csrf_token()),409
    except ValueError:
        abort(400)
    except EmailProviderError:
        message='O Stalwart não confirmou a remoção do domínio. Consulte o estado antes de iniciar outro pedido.' if action=='delete' else 'O Stalwart não confirmou a alteração do domínio. Consulte o estado antes de iniciar outro pedido.'
        return render_template('maily/email_error.html',message=message,csrf=core.identity.csrf_token()),502
    with _maily_transaction() as db:
        db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',
                   (stamp(),core.identity.admin_subject(),'delete_domain' if action=='delete' else 'update_domain',domain,
                    'confirmed' if action=='delete' else 'enabled='+str(action=='enable')+'; confirmed'))
    if action=='delete':
        core.audit.record('superadmin', 'domain.deleted', domain, 'confirmed')
        return redirect('/dashboard/email?operation=domain_deleted',code=303)
    return redirect('/dashboard/email/'+domain+'?operation=domain_updated',code=303)


def mailing_list_operation(domain):
    core.authorization.require_superadmin();core.authorization.require_csrf()
    from maily.adapters import stalwart_write
    from maily.services import remote_mail_operations
    if not (stalwart_write.OPERATIONAL_WRITES_ENABLED and stalwart_write.JMAP_WRITE_ENABLED):
        return writes_disabled()
    domain=validate_domain(domain)
    action=request.form.get('action','')
    if action not in ('create','recipients','delete'):
        abort(400)
    core_scope = None
    pre_write = None
    if _atlas_core_mode():
        from maily.services.core_write_authorization import (
            WriteAuthorizationDenied, authorize_domain_operation)
        operation_name = ('list.create' if action == 'create' else
                          'list.delete' if action == 'delete' else 'list.update')
        try:
            core_scope = authorize_domain_operation(domain, operation_name)
        except WriteAuthorizationDenied as exc:
            if exc.code == 'email_write_scope_disabled':
                return writes_disabled()
            abort(403)
        def pre_write(operation_id=None):
            fresh_scope = authorize_domain_operation(domain, operation_name)
            if (fresh_scope.account_id != core_scope.account_id
                    or fresh_scope.service_id != core_scope.service_id
                    or fresh_scope.domain_association_id != core_scope.domain_association_id):
                abort(403)
    if not stalwart_write.jmap_operation_enabled(
            'create' if action=='create' else 'delete' if action=='delete' else 'update'):
        return writes_disabled()
    key=request.form.get('idempotency_key','')
    if not re.fullmatch(r'[0-9a-f]{32}',key): abort(400)
    address=request.form.get('address','').strip().lower()
    if not EMAIL.fullmatch(address) or address.rsplit('@',1)[1]!=domain:
        abort(400)
    description=request.form.get('description','').strip()
    raw_members=request.form.get('recipients','')
    recipients=[line.strip().lower() for line in raw_members.splitlines() if line.strip()]
    if len(recipients)>500 or len(recipients)!=len(set(recipients)) or any(not EMAIL.fullmatch(item) for item in recipients):
        abort(400)
    if address in recipients:
        abort(400)
    remote_id=request.form.get('remote_id') or None
    confirmation=request.form.get('confirmation','')
    provider=_write_adapter()
    try:
        domains=[item for item in provider.list_principals('domain')
                 if item.get('name','').casefold()==domain.casefold()]
        if len(domains)!=1 or not isinstance(domains[0].get('id'),str): abort(404)
        domain_id=domains[0]['id']
        if action!='create':
            if not remote_id:
                abort(400)
            current=provider.read_mailing_list(remote_id)
            if not current or current.get('emailAddress','').casefold()!=address.casefold() or current.get('domainId')!=domain_id:
                abort(404)
        result=remote_mail_operations.execute_mailing_list_operation(
            provider,core.identity.admin_subject(),key,action,domain_id,address,
            remote_id=remote_id,recipients=recipients,description=description,
            confirmation=confirmation, domain=domain,
            pre_write=pre_write if _atlas_core_mode() else None)
    except remote_mail_operations.OperationUncertain:
        return render_template('maily/email_error.html',
            message='A operação da lista ficou pendente de reconciliação. Reenvie a mesma operação com a mesma chave; o Maily só consultará o estado e não repetirá a escrita.',
            csrf=core.identity.csrf_token(),
            reconcile_list={'domain':domain,'action':action,'address':address,
                'remote_id':remote_id or '','idempotency_key':key,
                'description':description,'recipients':'\n'.join(recipients),
                'confirmation':confirmation}) ,202
    except remote_mail_operations.OperationConflict:
        return render_template('maily/email_error.html',
            message='A operação foi recusada, a chave já representa outro pedido ou existe uma operação incompatível.',
            csrf=core.identity.csrf_token()),409
    except ValueError:
        abort(400)
    except EmailProviderError:
        return render_template('maily/email_error.html',
            message='O Stalwart não confirmou a operação. Consulte o estado antes de iniciar outro pedido.',
            csrf=core.identity.csrf_token()),502
    with _maily_transaction() as db:
        db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',
            (stamp(),core.identity.admin_subject(),'mailing_list_'+action,
             'mailing-list:'+str(result.get('remote_id') or remote_id or 'created'),
             'confirmed; recipients='+str(len(recipients)) if action!='delete' else 'confirmed'))
    return redirect('/dashboard/email/'+domain+'?operation=mailing_list_updated',code=303)

@bp.post('/dashboard/email/<domain>/accounts')
def create_account(domain):
    core.authorization.require_superadmin();core.authorization.require_csrf()
    from maily.adapters import stalwart_write
    domain=validate_domain(domain)
    if _atlas_core_mode():
        from maily.services.core_write_authorization import (
            WriteAuthorizationDenied, authorize_domain_operation)
        try:
            scope = authorize_domain_operation(domain, 'mailbox.create')
        except WriteAuthorizationDenied as exc:
            if exc.code == 'email_write_scope_disabled':
                return writes_disabled()
            abort(403)
        return _create_mailbox_request(scope.account_id, domain)
    if request.form.get('reconcile')=='yes':
        owner=_unique_email_owner(domain)
        if not owner: abort(403)
        client_id=owner['id']
        return _create_mailbox_request(client_id,domain)
    if not stalwart_write.jmap_operation_enabled('create'): return writes_disabled()
    owner=_unique_email_owner(domain)
    if not owner: abort(403)
    client_id=owner['id']
    return _create_mailbox_request(client_id,domain)

@bp.post('/dashboard/email/accounts/<ident>')
def account_operation(ident):
    if _atlas_core_mode(): return writes_disabled()
    core.authorization.require_superadmin();core.authorization.require_csrf();return writes_disabled()

@bp.post('/dashboard/email/accounts/<ident>/aliases')
def add_alias(ident):
    if _atlas_core_mode(): return writes_disabled()
    core.authorization.require_superadmin();core.authorization.require_csrf();return writes_disabled()


@bp.get('/dashboard/email/lab')
def admin_lab():
    core.authorization.require_superadmin()
    if not _lab_ui_enabled(): abort(404)
    client_id=request.args.get('client_id','')
    if client_id and not re.fullmatch(r'[0-9a-f]{32}',client_id): abort(400)
    if client_id and not core.clients.is_active_account(client_id): abort(404)
    return _lab_context(client_id,True,True)


@bp.get('/dashboard/client/email/lab')
def client_lab():
    if not _lab_ui_enabled(): abort(404)
    core.authorization.require_module('email','view')
    client=core.clients.current_client()
    return _lab_context(client['id'],False,core.authorization.has_current_permission('email','manage'))


@bp.post('/dashboard/email/lab/operations')
@bp.post('/dashboard/client/email/lab/operations')
def lab_operation():
    if _atlas_core_mode(): return writes_disabled()
    from maily.services import mail_lab_engine as engine
    from maily.services import domains, mailboxes, quotas, aliases, credentials
    if not _lab_ui_enabled(): abort(404)
    admin=bool(core.identity.is_superadmin())
    if admin:
        core.authorization.require_superadmin()
        client_id=request.form.get('client_id','')
    else:
        core.authorization.require_module('email','manage')
        client_id=core.clients.current_client()['id']
    core.authorization.require_csrf()
    if not re.fullmatch(r'[0-9a-f]{32}',client_id or ''): abort(400)
    if not core.clients.is_active_account(client_id): abort(404)
    action=request.form.get('action','')
    key=request.form.get('idempotency_key','')
    if action!='set_limits' and not re.fullmatch(r'[0-9a-f]{32}',key): abort(400)
    if action in ('set_limits','create_domain') and not admin: abort(403)
    provider=_lab_provider(client_id)
    try:
        if action=='set_limits':
            values=[request.form.get(name,'') for name in ('max_domains','max_accounts','total_bytes')]
            if any(not re.fullmatch(r'\d{1,12}',value) for value in values): abort(400)
            quotas.set_client_limits(client_id,*(int(value) for value in values))
            operation={'state':'confirmed'}
        elif action=='create_domain':
            domain=validate_domain(request.form.get('domain',''))
            operation=domains.create(provider,client_id,domain,key)
        elif action=='create_account':
            domain=validate_domain(request.form.get('domain',''))
            local=request.form.get('local_part','').strip().casefold()
            if not LOCAL.fullmatch(local): abort(400)
            try:
                from maily.services.quota_units import parse_quota_form
                quota=parse_quota_form(request.form)
            except ValueError:
                abort(400)
            password=request.form.get('password','')
            if (not password or len(password)<12 or len(password)>1024
                    or password!=request.form.get('password_confirmation','')
                    or password.casefold() in (local.casefold(),domain.casefold())): abort(400)
            operation=mailboxes.create(provider,client_id,local+'@'+domain,domain,quota,key,password=password)
        elif action=='quota':
            try:
                from maily.services.quota_units import parse_quota_form
                quota=parse_quota_form(request.form)
            except ValueError:
                abort(400)
            operation=quotas.change(provider,client_id,request.form.get('address',''),key,quota)
        elif action=='password':
            password=request.form.get('password','')
            if not password or len(password)>1024: abort(400)
            operation=credentials.change(provider,client_id,request.form.get('address',''),key,password)
        elif action in ('alias_create','alias_delete'):
            alias_action=aliases.delete if action=='alias_delete' else aliases.create
            operation=alias_action(provider,client_id,request.form.get('source',''),request.form.get('destination',''),key)
        elif action=='delete_account':
            confirmed=request.form.get('confirm_operation')=='yes'
            operation=mailboxes.delete(provider,client_id,request.form.get('address',''),key,confirmed=confirmed)
        else:
            abort(400)
    except engine.LabError as exc:
        return _lab_context(client_id,admin,admin or core.authorization.has_current_permission('email','manage'),_email_lab_message(str(exc))),409
    except HTTPException:
        raise
    message='Operação simulada: '+str(operation.get('state','pendente'))+'. Nenhum pedido foi enviado ao Stalwart.'
    destination='/dashboard/email/lab' if admin else '/dashboard/client/email/lab'
    if admin: destination+='?client_id='+client_id
    # PRG ensures password fields are never echoed back into HTML or a URL.
    return redirect(destination+'&status='+('ok' if operation.get('state')=='confirmed' else 'review'),code=303) if admin else redirect(destination+'?status='+('ok' if operation.get('state')=='confirmed' else 'review'),code=303)

def client_domains(client_id):
    # Keep the active release's explicit domain and mailbox associations.
    # Module authorization is checked separately on every request.
    assigned_domains=set(core.hosting.explicit_email_domains(client_id))
    with _maily_transaction() as db:
        rows=[dict(x) for x in db.execute('''SELECT domain,quota_bytes,used_bytes,state,observed_at
            FROM email_domains ORDER BY domain''') if x['domain'] in assigned_domains]
        candidates=[dict(x) for x in db.execute('''SELECT id,address,domain,client_id,state,quota_bytes,used_bytes,observed_at
            FROM email_accounts WHERE client_id=? ORDER BY address''',(client_id,))
            if x['domain'] in assigned_domains]
        accounts=[]
        for account in candidates:
            if account_service_is_current(db,account):
                accounts.append(account)
    for row in rows: row['status']=source_state(row['observed_at'])
    for row in accounts: row['status']=source_state(row['observed_at'])
    return rows,accounts

def require_unchanged_client_scope(client_id, initial_domains, initial_accounts):
    """Fail closed if identity, service/domain grants or explicit mailbox links changed."""
    current=core.clients.current_client()
    if current['id'] != client_id or not core.authorization.has_current_permission('email','view'):
        abort(403)
    current_domains,current_accounts=client_domains(current['id'])
    if initial_domains != {(x['domain'],x.get('scope','local')) for x in current_domains} or initial_accounts != {(x['id'],x['address'],x['domain']) for x in current_accounts}:
        abort(403)
    return current_domains,current_accounts

@bp.get('/dashboard/client/email')
def client_list():
    core.authorization.require_module('email','view')
    if getattr(core, "resource_context", None) is not None:
        try:
            context = _authorized_mail_context()
            provider = adapter()
            service, live = _mail_service_live_usage(provider, context=context)
            quota_values = [(item.get('quota'), item.get('used'))
                            for item in live['accounts']]
            allocated = (sum(item[0] for item in quota_values)
                         if all(type(item[0]) is int and item[0] >= 0
                                for item in quota_values) else None)
            used = (sum(item[1] for item in quota_values)
                    if all(type(item[1]) is int and item[1] >= 0
                           for item in quota_values) else None)
            quota = {
                "mailbox_count": live['counts']['accounts'],
                "max_mailboxes": service.value('mailboxes', unit='count'),
                "allocated_bytes": allocated,
                "used_bytes": used,
                "max_storage_bytes": service.value('storage', unit='bytes'),
                "limits_configured": (
                    service.value('mailboxes', unit='count') is not None
                    and service.value('storage', unit='bytes') is not None),
            }
            visible_domains = [item for item in live['domains']
                               if item.get('name', '').casefold()
                               in live['linked_domains']]
            domains = [{'domain': item['name'], 'status': 'available'}
                       for item in visible_domains]
            dns_by_domain={}; dkim_by_domain={}; dns_checks_by_domain={}; dns_status_by_domain={}
            dns_statuses = []
            for item in visible_domains:
                domain=item['name'].casefold()
                zone=([{'type':'ZONE','name':domain,'content':item['dnsZoneFile']}]
                      if isinstance(item.get('dnsZoneFile'),str) else [])
                dns_by_domain[domain]=zone
                dns_status_by_domain[domain] = 'available' if zone else 'unavailable'
                signatures, _dkim_status=safe_dkim_snapshot(provider,item.get('id'))
                dkim_by_domain[domain]=signatures
                dns_checks_by_domain[domain], _status=safe_dns_diagnostics(domain,zone,signatures)
                dns_statuses.append(_status)
            _assert_core_mail_scope(context, service.service_id,
                                    live['linked_domains'], live['linked_mailboxes'])
            accounts = []
            for item in live['accounts']:
                aliases, aliases_truncated = _client_mailbox_aliases(
                    item, live['linked_domains'])
                accounts.append({
                    'address': item['name'],
                    'domain': item['name'].rsplit('@', 1)[-1].casefold(),
                    'quota_bytes': item.get('quota'),
                    'used_bytes': item.get('used'),
                    'state': item.get('suspension_state') or 'unknown',
                    'aliases': aliases,
                    'aliases_truncated': aliases_truncated,
                })
            from maily.adapters import stalwart_write
            write_enabled = bool(stalwart_write.all_jmap_operations_enabled())
            can_manage = core.authorization.has_current_permission('email', 'manage')
            from maily.services.core_write_authorization import write_scope_enabled
            alias_operation_keys = {}
            for row in accounts:
                domain = row['domain']
                row['alias_create_enabled'] = bool(
                    can_manage and sync_status == 'available'
                    and stalwart_write.jmap_operation_enabled('update')
                    and write_scope_enabled('alias.create',
                        account_id=context.access_account_id, service_id=service.service_id,
                        domain=domain, lab_only=False))
                row['alias_delete_enabled'] = bool(
                    can_manage and sync_status == 'available'
                    and stalwart_write.jmap_operation_enabled('update')
                    and write_scope_enabled('alias.delete',
                        account_id=context.access_account_id, service_id=service.service_id,
                        domain=domain, lab_only=False))
                alias_operation_keys[row['address']] = {
                    'add': secrets.token_hex(16),
                    'remove': {value: secrets.token_hex(16) for value in row['aliases']}}
            return render_template('maily/client_email.html', domains=domains,
                accounts=accounts, observed_accounts=accounts, aliases=[], quota=quota,
                dns_by_domain=dns_by_domain, dns_status_by_domain=dns_status_by_domain,
                dkim_by_domain=dkim_by_domain, dns_checks_by_domain=dns_checks_by_domain,
                dns_diagnostic_status=('available' if dns_statuses
                                       and all(item == 'available' for item in dns_statuses)
                                       else dns_statuses[0] if dns_statuses else 'not verified'),
                sync_status='available', service_notice=None,
                synced_at=datetime.now(timezone.utc).isoformat(),
                csrf=core.identity.csrf_token(), lab_ui_enabled=False,
                can_manage=can_manage, write_enabled=write_enabled,
                alias_operation_keys=alias_operation_keys, new_account_keys={})
        except MailyServiceUnavailable as exc:
            if str(exc) == "email_service_not_associated":
                return render_template('maily/client_email.html', domains=[], accounts=[],
                    observed_accounts=[], aliases=[], quota={
                        "mailbox_count": 0, "max_mailboxes": None,
                        "allocated_bytes": None, "used_bytes": None,
                        "max_storage_bytes": None, "limits_configured": False},
                    dns_by_domain={}, dns_status_by_domain={}, dkim_by_domain={},
                    dns_checks_by_domain={}, dns_diagnostic_status='not verified',
                    sync_status='Não configurado', synced_at=None,
                    service_notice='Não existe um serviço de email associado à tua conta Atlas.',
                    csrf=core.identity.csrf_token(), lab_ui_enabled=False,
                    can_manage=False, write_enabled=False, new_account_keys={})
            return render_template('maily/email_error.html',
                message='Os limites ou as associações de email ainda não permitem consultar o inventário autorizado.',
                csrf=core.identity.csrf_token()), 503
        except EmailProviderError:
            return render_template('maily/email_error.html',
                message='Não foi possível validar o serviço e os limites de email associados.',
                csrf=core.identity.csrf_token()), 503
    client=core.clients.current_client(); domains,accounts=client_domains(client['id'])
    initial_domains={(x['domain'],x.get('scope','local')) for x in domains}
    initial_accounts={(x['id'],x['address'],x['domain']) for x in accounts}
    dns_by_domain={};dns_status_by_domain={};dkim_by_domain={};dns_checks_by_domain={}
    try:
        provider=adapter();live=inventory(provider); sync_status='laboratory catalogue' if live.get('source')=='local_catalog' else 'available'; synced_at=live['synced_at']
        for row in domains:
            require_unchanged_client_scope(client['id'],initial_domains,initial_accounts)
            remote_domain=next((item for item in live['domains']
                                if item.get('name','').casefold()==row['domain'].casefold()),None)
            records=([{'type':'ZONE','name':row['domain'],'content':remote_domain['dnsZoneFile']}]
                     if remote_domain and isinstance(remote_domain.get('dnsZoneFile'),str) else [])
            status='available' if records else 'unavailable'
            dns_by_domain[row['domain']]=records;dns_status_by_domain[row['domain']]=status
            signatures, _dkim_status=safe_dkim_snapshot(provider,remote_domain.get('id') if remote_domain else None)
            dkim_by_domain[row['domain']]=signatures
            dns_checks_by_domain[row['domain']], _status=safe_dns_diagnostics(
                row['domain'],records,signatures)
    except EmailProviderError as exc:
        live=None;sync_status=str(exc);synced_at=None
        dns_by_domain={row['domain']:[] for row in domains}
        dns_status_by_domain={row['domain']:'unavailable' for row in domains}
        dkim_by_domain={row['domain']:[] for row in domains}
        dns_checks_by_domain={row['domain']:[] for row in domains}
    # External calls create a window for ownership or session changes. Re-read
    # both before returning any provider or local data, and fail closed on change.
    current_domains,current_accounts=require_unchanged_client_scope(client['id'],initial_domains,initial_accounts)
    observed=[]
    if live is not None:
        allowed={row['domain'] for row in current_domains}
        explicitly_owned={account['address'].casefold() for account in current_accounts}
        for row in current_domains:
            row['observed_accounts']=live['accounts_by_domain'].get(row['domain'],[])
        for domain in allowed:
            for entry in live['accounts_by_domain'].get(domain,[]):
                # A domain entitlement does not assign ownership of every remote mailbox.
                if entry['address'].casefold() not in explicitly_owned:
                    continue
                scoped=dict(entry)
                if (not set(scoped.get('principal_domains', [domain])).issubset(allowed)
                        or not {address.casefold() for address in scoped.get('principal_emails', [entry['address']])}.issubset(explicitly_owned)):
                    scoped['quota']=None;scoped['used']=None;scoped['shared_resource']=True
                observed.append(scoped)
    from maily.adapters import stalwart_write
    write_enabled=bool(sync_status=='available' and stalwart_write.all_jmap_operations_enabled())
    return render_template('maily/client_email.html',domains=current_domains,accounts=current_accounts,observed_accounts=observed,dns_by_domain=dns_by_domain,dns_status_by_domain=dns_status_by_domain,dkim_by_domain=dkim_by_domain,dns_checks_by_domain=dns_checks_by_domain,dns_diagnostic_status='not verified',sync_status=sync_status,synced_at=synced_at,csrf=core.identity.csrf_token(),lab_ui_enabled=_lab_ui_enabled(),can_manage=core.authorization.has_current_permission('email','manage'),write_enabled=write_enabled,new_account_keys={row['domain']:secrets.token_hex(16) for row in current_domains})

@bp.post('/dashboard/client/email/<domain>/accounts')
def client_create_account(domain):
    core.authorization.require_module('email','manage')
    core.authorization.require_csrf()
    if _atlas_core_mode():
        context = core.identity.current_account_context(required=False)
        if context is None:
            abort(403)
        return _create_mailbox_request(context.access_account_id, validate_domain(domain))
    client=core.clients.current_client()
    from maily.adapters import stalwart_write
    if request.form.get('reconcile')!='yes' and not stalwart_write.jmap_operation_enabled('create'): return writes_disabled()
    return _create_mailbox_request(client['id'],domain)


def client_alias_operation(address):
    """Create/remove an alias only through the live client resource contract."""
    core.authorization.require_module('email', 'manage')
    core.authorization.require_csrf()
    if not _atlas_core_mode():
        abort(403)
    from maily.adapters import stalwart_write
    # Keep real provider writes closed unless all host-owned gates are enabled.
    if not stalwart_write.jmap_operation_enabled('update'):
        return writes_disabled()
    from maily.services import remote_mail_operations
    from maily.services.core_write_authorization import (
        WriteAuthorizationDenied, authorize_mailbox_operation)

    action = request.form.get('action', '')
    action_name = {'add': 'alias_add', 'remove': 'alias_remove'}.get(action)
    operation = {'add': 'alias.create', 'remove': 'alias.delete'}.get(action)
    alias = request.form.get('alias', '').strip().casefold()
    key = request.form.get('idempotency_key', '')
    if (action_name is None or operation is None or not EMAIL.fullmatch(address)
            or not EMAIL.fullmatch(alias)
            or not re.fullmatch(r'[0-9a-f]{32}', key or '')):
        abort(400)

    context = core.identity.current_account_context(required=False)
    identity = core.identity.current_identity()
    account_id = getattr(context, 'access_account_id', None)
    if (context is None or not isinstance(account_id, str) or not identity
            or identity.role != 'client' or identity.authenticated is not True):
        abort(403)
    try:
        service = service_snapshot(core, permission=LIMIT_PERMISSION, context=context)
        with core.plugin_storage.transaction() as db:
            matches = db.execute(
                "SELECT domain,remote_id,address,resource_id,association_id "
                "FROM maily_mailbox_service_links WHERE account_id=? AND service_id=? "
                "AND address=? COLLATE NOCASE AND state='active' AND registry_state='active'",
                (account_id, service.service_id, address),
            ).fetchall()
        if len(matches) != 1:
            abort(403)
        link = dict(matches[0])
        if alias.rsplit('@', 1)[-1].casefold() != link['domain'].casefold():
            abort(400)
        def revalidate(_operation_id=None):
            fresh = authorize_mailbox_operation(
                link['domain'], link['remote_id'], link['address'], operation)
            if (fresh.account_id != account_id or fresh.service_id != service.service_id
                    or fresh.mailbox_resource_id != link['resource_id']
                    or fresh.mailbox_association_id != link['association_id']):
                raise WriteAuthorizationDenied('email_resource_changed')
            return fresh

        initial = revalidate()
        if initial.mailbox_resource_id != link['resource_id']:
            abort(403)
        from maily.services import remote_mail_operations
        provider = _write_adapter()
        actor = 'client:' + hashlib.sha256(
            identity.subject_id.encode('utf-8', 'replace')).hexdigest()[:32]
        core.audit.record(actor, 'remote_email_operation_requested', address,
                          'operation=' + action_name + '; phase=authorized')
        remote_mail_operations.execute(
            provider, actor, key, action_name, link['domain'], link['address'],
            link['remote_id'], alias, pre_write=revalidate, post_write=revalidate)
        core.audit.record(actor, 'remote_email_' + action_name, address, 'confirmed')
    except WriteAuthorizationDenied as exc:
        try:
            actor_ref = hashlib.sha256(identity.subject_id.encode('utf-8', 'replace')).hexdigest()[:32]
            core.audit.record('client:' + actor_ref, 'operation_refused', address,
                'operation=' + action_name + '; phase=resource_authorization; reason_code=' + exc.code)
        except Exception:
            pass
        if exc.code == 'email_write_scope_disabled':
            return writes_disabled()
        abort(403)
    except remote_mail_operations.OperationConflict as exc:
        try:
            core.audit.record('client:' + hashlib.sha256(
                identity.subject_id.encode('utf-8', 'replace')).hexdigest()[:32],
                'operation_refused', address,
                'operation=' + action_name + '; phase=operation_journal; reason_code=' +
                getattr(exc, 'code', 'operation_conflict'))
        except Exception:
            pass
        status = 409
        return render_template('maily/email_error.html',
            message='A operação não foi confirmada. Consulta o estado com a mesma chave antes de repetir.',
            csrf=core.identity.csrf_token(), error_code=getattr(exc, 'code', 'operation_conflict')) , status
    except remote_mail_operations.OperationUncertain:
        try:
            core.audit.record('client:' + hashlib.sha256(
                identity.subject_id.encode('utf-8', 'replace')).hexdigest()[:32],
                'remote_email_' + action_name, address, 'uncertain')
        except Exception:
            pass
        return render_template('maily/email_error.html',
            message='A operação aguarda reconciliação. Não a repitas com uma chave diferente.',
            csrf=core.identity.csrf_token(), error_code='operation_uncertain',
            reconcile_alias={'address': address, 'alias': alias, 'action': action,
                             'idempotency_key': key}), 202
    return redirect('/dashboard/client/email?operation=alias_updated', code=303)
