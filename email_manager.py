"""Laboratory email catalogue and a deliberately non-networked Stalwart adapter."""
import re
import os
import sqlite3
import json
import secrets
from urllib.parse import urlsplit
from datetime import datetime, timedelta, timezone

import requests
from requests.adapters import HTTPAdapter
from urllib3 import PoolManager

from flask import Blueprint, abort, current_app, has_app_context, redirect, render_template, request, session
from werkzeug.exceptions import HTTPException

import clients

bp = Blueprint('email_manager', __name__)

def _log_create_form_rejection(stage):
    correlation=request.environ.setdefault('flarebo.correlation_id',secrets.token_hex(12))
    current_app.logger.warning('request_rejected correlation_id=%s method=%s route=%s status=403 stage=%s',
        correlation,request.method,request.endpoint or 'unmatched',stage)
DOMAIN = re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})\Z')
LOCAL = re.compile(r'[a-z0-9][a-z0-9._+-]{0,63}\Z')
EMAIL = re.compile(r'[a-z0-9][a-z0-9._+-]{0,63}@[a-z0-9.-]+\Z')
ID = re.compile(r'[0-9a-f]{32}\Z')
MAX_QUOTA = 10 * 1024 ** 3
C7_ALLOWED_DOMAIN = 'maily-test.47flare.com'
C7_ALLOWED_ADDRESS = 'c7-smoke@maily-test.47flare.com'
C7_ALLOWED_QUOTA = 268435456
OPERATIONS = frozenset(('create_domain', 'create_account', 'suspend_account', 'reactivate_account', 'delete_account'))
READ_FIELDS = frozenset(('id', 'type', 'name', 'emails', 'quota', 'usedQuota'))
DNS_FIELDS = frozenset(('type', 'name', 'content'))
API_HOSTNAME = 'mx.47flare.com'

class EmailProviderError(Exception): pass

class StalwartAdapter:
    """Fail-closed compatibility adapter; only explicit, fixed GET operations exist."""
    def __init__(self, base_url=None, api_key=None, api_key_id=None, timeout=5, session=None):
        self.base_url = (base_url if base_url is not None else os.environ.get('STALWART_API_URL', '')).rstrip('/')
        self.api_key = api_key if api_key is not None else os.environ.get('STALWART_API_KEY', '')
        self.api_key_id = api_key_id if api_key_id is not None else os.environ.get('STALWART_API_KEY_ID', '')
        self.timeout = timeout
        self.session = session or requests.Session()
        try:
            parsed = urlsplit(self.base_url)
            port = parsed.port
        except ValueError as exc:
            raise EmailProviderError('Configuração HTTPS inválida') from exc
        if self.base_url and (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment):
            raise EmailProviderError('Configuração HTTPS inválida')
        if self.base_url and (parsed.path not in ('', '/') or port not in (None, 443) or parsed.hostname.lower() not in ('mx.47flare.com', '192.168.1.200')):
            raise EmailProviderError('Destino Stalwart não autorizado')
        # The BO historically targets the private IP while the certificate is for this name.
        if self.base_url and parsed.hostname:
            self.session.mount('https://', _SNIAdapter(API_HOSTNAME))

    def _get(self, path, params=None):
        if not self.base_url or not self.api_key:
            raise EmailProviderError('Fornecedor de email indisponível')
        url = self.base_url + path
        try:
            response = self.session.get(url, params=params, headers={
                'Authorization': 'Bearer ' + self.api_key,
                'Accept': 'application/json',
            }, timeout=self.timeout, verify=True, allow_redirects=False, stream=True)
            if 300 <= response.status_code < 400:
                response.close()
                raise EmailProviderError('Redirecionamento rejeitado')
            if response.status_code in (401, 403):
                response.close()
                raise EmailProviderError('Autenticação ou autorização Stalwart recusada')
            if response.status_code != 200:
                response.close()
                raise EmailProviderError('Stalwart indisponível')
            chunks=[];size=0
            for chunk in response.iter_content(65536):
                size += len(chunk)
                if size > 2 * 1024 * 1024:
                    response.close()
                    raise EmailProviderError('Resposta Stalwart excede o limite')
                chunks.append(chunk)
            response.close()
            data = json.loads(b''.join(chunks))
        except EmailProviderError:
            raise
        except requests.Timeout as exc:
            raise EmailProviderError('Tempo limite ao consultar Stalwart') from exc
        except requests.RequestException as exc:
            raise EmailProviderError('Falha de ligação ao Stalwart') from exc
        except (ValueError, TypeError) as exc:
            raise EmailProviderError('Resposta Stalwart inválida') from exc
        if not isinstance(data, dict):
            raise EmailProviderError('Resposta Stalwart inválida')
        return data

    def list_principals(self, resource_type):
        if resource_type not in ('domain', 'individual'):
            raise ValueError('unsupported resource type')
        params = {'types': resource_type, 'limit': 100}
        if resource_type == 'domain':
            params['fields'] = 'name'
        else:
            # Name is part of the identity binding used by the transactional
            # mailbox flow. Keep secrets out of this projection.
            params['fields'] = 'name,emails,quota,usedQuota'
        data = self._get('/api/principal', params)
        block = data.get('data', data)
        items = block.get('items') if isinstance(block, dict) else None
        if not isinstance(items, list):
            raise EmailProviderError('Formato de inventário Stalwart inválido')
        total = block.get('total') if isinstance(block, dict) else None
        if isinstance(total, int) and total > len(items):
            raise EmailProviderError('Inventário incompleto: paginação necessária')
        output = []
        for item in items:
            if not isinstance(item, dict) or set(item) - READ_FIELDS:
                raise EmailProviderError('Campos inesperados na resposta Stalwart')
            if item.get('type') not in (None, resource_type):
                raise EmailProviderError('Tipo de recurso Stalwart inválido')
            safe = {key: item[key] for key in READ_FIELDS if key in item}
            if resource_type == 'domain':
                if not isinstance(safe.get('name'), str):
                    raise EmailProviderError('Domínio Stalwart inválido')
            elif not isinstance(safe.get('emails'), list) or not all(isinstance(x, str) for x in safe['emails']):
                raise EmailProviderError('Endereços Stalwart inválidos')
            for key in ('quota', 'usedQuota'):
                value = safe.get(key)
                if value is not None and (not isinstance(value, int) or isinstance(value, bool) or value < 0):
                    raise EmailProviderError('Métrica Stalwart inválida')
            output.append(safe)
        return output

    def list_dns_records(self, domain):
        """Read only the public DNS records Stalwart exposes for a validated domain."""
        if not isinstance(domain, str) or not DOMAIN.fullmatch(domain.lower()):
            raise ValueError('unsupported domain')
        data = self._get('/api/dns/records/' + domain.lower())
        records = data.get('data')
        if not isinstance(records, list):
            raise EmailProviderError('Formato DNS Stalwart inválido')
        safe = []
        for record in records:
            if not isinstance(record, dict) or set(record) - DNS_FIELDS:
                raise EmailProviderError('Campos DNS inesperados na resposta Stalwart')
            if not all(isinstance(record.get(key), str) for key in DNS_FIELDS):
                raise EmailProviderError('Registo DNS Stalwart inválido')
            if len(record['name']) > 253 or len(record['content']) > 4096:
                raise EmailProviderError('Registo DNS Stalwart inválido')
            safe.append({key: record[key] for key in ('type', 'name', 'content')})
        return safe

    def execute(self, operation, payload):
        # No provider write path is implemented, including for simulated mode.
        if operation not in OPERATIONS:
            raise ValueError('unsupported operation')
        raise EmailProviderError('Operações de escrita Stalwart desativadas')


class _SNIAdapter(HTTPAdapter):
    """Keep certificate and SNI validation on the configured private-IP endpoint."""
    def __init__(self, hostname):
        self.hostname = hostname
        super().__init__(max_retries=0)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs.update(server_hostname=self.hostname, assert_hostname=self.hostname)
        self.poolmanager = PoolManager(num_pools=connections, maxsize=maxsize, block=block, **pool_kwargs)

class SimulatedStalwartAdapter(StalwartAdapter):
    """Fixture-only provider; never opens a connection or stores a password."""
    def __init__(self): self.calls=[]; self.fail=False
    def execute(self, operation, payload):
        if operation not in OPERATIONS: raise ValueError('unsupported operation')
        if self.fail: raise EmailProviderError('Simulated provider error')
        self.calls.append((operation, dict(payload)))
        return {'operation':operation, 'accepted':True}


class SimulatedCatalogueAdapter:
    """Read-only local catalogue projection used by the isolated dashboard lab."""
    source='local_catalog'
    def list_principals(self, resource_type):
        if resource_type=='domain':
            with clients.connect() as db:
                return [{'id':row['domain'],'type':'domain','name':row['domain']} for row in db.execute(
                    'SELECT domain FROM email_domains ORDER BY domain')]
        if resource_type=='individual':
            with clients.connect() as db:
                return [{'id':row['id'],'type':'individual','name':row['address'],'emails':[row['address']],
                         'quota':row['quota_bytes'],'usedQuota':row['used_bytes']} for row in db.execute(
                    'SELECT id,address,quota_bytes,used_bytes FROM email_accounts ORDER BY address')]
        raise ValueError('unsupported resource type')
    def list_dns_records(self, domain):
        if not isinstance(domain,str) or not DOMAIN.fullmatch(domain.lower()): raise ValueError('unsupported domain')
        return []
    def execute(self, operation, payload):
        raise EmailProviderError('O fornecedor sintético de catálogo é apenas de leitura')

def stamp(): return datetime.now(timezone.utc).isoformat()
def adapter():
    if _lab_ui_enabled():
        return SimulatedCatalogueAdapter()
    return StalwartAdapter()


def inventory(adapter_instance=None):
    provider = adapter_instance or adapter()
    domains = provider.list_principals('domain')
    principals = provider.list_principals('individual')
    observed = {}
    for principal in principals:
        principal_domains = sorted({address.rsplit('@', 1)[1].lower() for address in principal.get('emails', []) if '@' in address})
        for address in principal.get('emails', []):
            if '@' not in address:
                continue
            domain = address.rsplit('@', 1)[1].lower()
            observed.setdefault(domain, []).append({
                'principal_id': principal.get('id'), 'address': address,
                'quota': principal.get('quota'), 'used': principal.get('usedQuota'),
                'state': None, 'alias_candidate': len(principal.get('emails', [])) > 1,
                'principal_domains': principal_domains, 'principal_emails': list(principal.get('emails', [])),
            })
    return {'domains': domains, 'accounts_by_domain': observed, 'synced_at': stamp(), 'source': getattr(provider,'source','stalwart')}

def safe_dns_snapshot(provider, domain):
    """Return only allowlisted public DNS fields; errors stay generic in the UI."""
    if getattr(provider,'source',None)=='local_catalog':
        return [],'not queried in laboratory'
    try:
        return provider.list_dns_records(domain), 'available'
    except (EmailProviderError, ValueError):
        return [], 'unavailable'

def writes_disabled():
    return render_template('email_error.html', message='Operações de email desativadas: falta confirmação e reconciliação do fornecedor.', csrf=session['csrf']), 503


def _lab_ui_enabled():
    """The interactive lab exists only in the isolated local test application."""
    if not has_app_context(): return False
    return (os.environ.get('FLAREBO_LAB') == '1' and current_app.testing
            and current_app.config.get('MAIL_LAB_UI') is True)


def _lab_provider(client_id):
    """Build a request-local simulator from this client's synthetic catalogue only."""
    import mail_lab_engine as engine
    provider=engine.SimulatedProvider()
    with clients.connect() as db:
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


def _lab_context(client_id, admin, manage, message=None):
    with clients.connect() as db:
        customer_rows=db.execute('SELECT id,name FROM clients WHERE active=1 ORDER BY name COLLATE NOCASE').fetchall() if admin else []
        domains=[dict(r) for r in db.execute('''SELECT d.domain,d.quota_bytes,d.used_bytes,d.state,d.observed_at
            FROM email_domains d JOIN assignments a ON a.domain=d.domain AND a.client_id=d.client_id
            JOIN assignment_services s ON s.domain=a.domain AND s.service='email'
            WHERE d.client_id=? ORDER BY d.domain''',(client_id,))]
        accounts=[dict(r) for r in db.execute('''SELECT a.id,a.address,a.domain,a.state,a.quota_bytes,a.used_bytes
            FROM email_accounts a JOIN email_domains d ON d.domain=a.domain AND d.client_id=a.client_id
            JOIN assignments x ON x.domain=d.domain AND x.client_id=d.client_id
            JOIN assignment_services s ON s.domain=x.domain AND s.service='email'
            WHERE a.client_id=? AND d.client_id=? ORDER BY a.address''',(client_id,client_id))]
        limit=db.execute('SELECT * FROM lab_mail_limits WHERE client_id=?',(client_id,)).fetchone() if client_id else None
        operations=[dict(r) for r in db.execute('''SELECT id,address,domain,quota,state,created_at,action,
            resource_state,credential_state,imap_state,smtp_state FROM lab_mail_operations
            WHERE client_id=? ORDER BY created_at DESC LIMIT 50''',(client_id,))] if client_id else []
        alias_rows=[dict(r) for r in db.execute('''SELECT source,destination,kind FROM email_aliases
            WHERE account_id IN (SELECT id FROM email_accounts WHERE client_id=?)
            UNION ALL SELECT source,destination,'alias' AS kind FROM lab_mail_aliases WHERE client_id=?
            ORDER BY source''',(client_id,client_id))] if client_id else []
    quota=limit['total_bytes'] if limit else 0
    allocated=sum(row['quota_bytes'] for row in accounts)
    reserved=0
    if client_id:
        with clients.connect() as db:
            reserved=db.execute("SELECT COALESCE(SUM(quota),0) FROM lab_mail_operations WHERE client_id=? AND action IN ('quota','create_account') AND state IN ('pending','uncertain')",(client_id,)).fetchone()[0]
    return render_template('email_lab.html',admin=admin,manage=manage,client_id=client_id,
        customers=customer_rows,domains=domains,accounts=accounts,aliases=alias_rows,
        operations=operations,limits=dict(limit) if limit else None,allocated=allocated,
        reserved=reserved,available=max(0,quota-allocated-reserved),message=message,lang=request.accept_languages.best_match(['pt','en']) or 'pt',
        csrf=session['csrf'],new_idempotency_key=secrets.token_hex)


def _email_lab_message(code):
    return LAB_ERROR_MESSAGES.get(code,'A operação simulada não foi concluída; consulte o estado no diário.')

def _create_mailbox_request(client_id, domain):
    """Execute the sole integrated write through the shared journal; default remains locked."""
    import mail_lab_engine as engine
    import stalwart_write
    from stalwart_write import StalwartWriteAdapter
    domain=validate_domain(domain)
    address=request.form.get('address','').strip().lower()
    password=request.form.get('password','')
    raw_quota=request.form.get('quota_bytes','')
    key=request.form.get('idempotency_key','')
    if not re.fullmatch(r'[0-9a-f]{32}',key): abort(400)
    quota=validate_quota(raw_quota)
    if (quota<=0 or not EMAIL.fullmatch(address) or address.rsplit('@',1)[1] != domain
            or not isinstance(password,str) or not password or len(password)>1024
            or password in address or password in key):
        abort(400)
    with clients.connect() as db:
        if not engine.authorised(db,client_id,domain): abort(403)
    if not stalwart_write.OPERATIONAL_WRITES_ENABLED:
        return writes_disabled()
    try:
        adapter_instance=current_app.config.get('STALWART_WRITE_ADAPTER') or StalwartWriteAdapter()
        provider=engine.StalwartOperationProvider(adapter_instance)
        operation=engine.create_account(provider,client_id,address,domain,quota,key,password=password)
    except engine.LabError as exc:
        if str(exc)=='writes_disabled': return writes_disabled()
        return render_template('email_error.html',message='Não foi possível iniciar a operação de email.',csrf=session['csrf']),409
    except EmailProviderError:
        return render_template('email_error.html',message='O serviço de email está indisponível.',csrf=session['csrf']),503
    if operation['state']=='confirmed':
        destination='/dashboard/email/'+domain if session.get('admin_sub') else '/dashboard/client/email'
        return redirect(destination,code=303)
    if operation['state']=='uncertain':
        if operation.get('resource_state')=='confirmed':
            return render_template('email_error.html',message='O fornecedor confirmou a criação, mas a autorização mudou antes da associação local. O recurso ficou sem associação local e requer reconciliação administrativa; a operação não será repetida.',csrf=session['csrf']),202
        return render_template('email_error.html',message='A operação ficou pendente de reconciliação. Não será repetida automaticamente.',csrf=session['csrf']),202
    return render_template('email_error.html',message='O fornecedor não confirmou a criação da caixa.',csrf=session['csrf']),502

def initialise():
    with clients.connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS email_domains (
          domain TEXT PRIMARY KEY, client_id TEXT REFERENCES clients(id), state TEXT NOT NULL CHECK(state IN ('active','suspended')), quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0), used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0), observed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS email_accounts (
          id TEXT PRIMARY KEY, address TEXT NOT NULL UNIQUE COLLATE NOCASE, domain TEXT NOT NULL REFERENCES email_domains(domain) ON DELETE RESTRICT, client_id TEXT REFERENCES clients(id), state TEXT NOT NULL CHECK(state IN ('active','suspended','pending_delete')), quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0), used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0), observed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS email_aliases (
          source TEXT PRIMARY KEY COLLATE NOCASE, account_id TEXT NOT NULL REFERENCES email_accounts(id) ON DELETE CASCADE, destination TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('alias','forward'))
        );
        CREATE TABLE IF NOT EXISTS email_audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL, detail TEXT NOT NULL DEFAULT ''
        );
        CREATE TRIGGER IF NOT EXISTS email_owner_changed AFTER UPDATE OF client_id ON assignments WHEN OLD.client_id IS NOT NEW.client_id BEGIN UPDATE email_accounts SET client_id=NULL WHERE domain=OLD.domain; UPDATE email_domains SET client_id=NULL WHERE domain=OLD.domain; END;
        CREATE TRIGGER IF NOT EXISTS email_owner_removed AFTER DELETE ON assignments BEGIN UPDATE email_accounts SET client_id=NULL WHERE domain=OLD.domain; UPDATE email_domains SET client_id=NULL WHERE domain=OLD.domain; END;
        CREATE TRIGGER IF NOT EXISTS email_owner_added AFTER INSERT ON assignments BEGIN UPDATE email_accounts SET client_id=NULL WHERE domain=NEW.domain; UPDATE email_domains SET client_id=NULL WHERE domain=NEW.domain; END;
        ''')
    # The operation journal is shared by the synthetic engine and the locked
    # Stalwart integration. It is initialized only after its catalogue tables.
    import mail_lab_engine
    mail_lab_engine.initialise_operations()

def source_state(observed):
    try:
        value=datetime.fromisoformat(observed)
        if value.tzinfo is None or value>datetime.now(timezone.utc)+timedelta(minutes=1) or datetime.now(timezone.utc)-value>timedelta(hours=24): return 'stale'
    except (ValueError, TypeError): return 'stale'
    return 'available'

def audit(db, action, resource, detail=''):
    db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',(stamp(),'superadmin',action,resource,detail))

def validate_domain(value):
    value=value.strip().lower()
    if not DOMAIN.fullmatch(value): abort(400)
    return value

def validate_quota(value):
    if not re.fullmatch(r'\d{1,11}',value or ''): abort(400)
    quota=int(value)
    if quota>MAX_QUOTA: abort(400)
    return quota

def all_domains(q='', owner=''):
    with clients.connect() as db:
        rows=[dict(x) for x in db.execute('''SELECT d.*,c.name AS client_name,c.active AS client_active FROM email_domains d LEFT JOIN clients c ON c.id=d.client_id ORDER BY d.domain''')]
        counts={x['domain']:x['n'] for x in db.execute('SELECT domain,COUNT(*) AS n FROM email_accounts GROUP BY domain')}
    for row in rows: row['accounts']=counts.get(row['domain'],0);row['status']=source_state(row['observed_at'])
    return [x for x in rows if (not q or q in x['domain']) and (not owner or (owner=='assigned')==bool(x['client_id']))]

@bp.get('/dashboard/email')
def admin_list():
    clients.admin_required();q=request.args.get('q','').strip().lower();owner=request.args.get('owner','')
    if len(q)>100 or owner not in ('','assigned','unassigned'): abort(400)
    with clients.connect() as db: customer_rows=db.execute('SELECT id,name FROM clients WHERE active=1 ORDER BY name').fetchall()
    all_local_rows = {row['domain']: row for row in all_domains(q, '')}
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
    return render_template('email.html',domains=list(local_rows.values()),customers=customer_rows,q=q,owner=owner,csrf=session['csrf'],configured=status=='available',sync_status=status, synced_at=live['synced_at'] if live else None,creation_domains=[C7_ALLOWED_DOMAIN],lab_ui_enabled=_lab_ui_enabled())

@bp.post('/dashboard/email/create-account')
def create_account_request():
    # This route validates the Superadmin form only. Execution is deliberately
    # unavailable until a separately reviewed engine integration is enabled.
    try:
        clients.admin_required()
    except HTTPException as exc:
        if exc.code==403: _log_create_form_rejection('superadmin_session')
        raise
    try:
        clients.csrf_required()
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
    return render_template('email_error.html',message='Criação de caixas ainda não ativada.',csrf=session['csrf']),503


@bp.post('/dashboard/email/domains')
def create_domain():
    clients.admin_required();clients.csrf_required();return writes_disabled()

@bp.get('/dashboard/email/<domain>')
def admin_domain(domain):
    clients.admin_required();domain=validate_domain(domain)
    with clients.connect() as db:
        row=db.execute('''SELECT d.*,c.name AS client_name FROM email_domains d LEFT JOIN clients c ON c.id=d.client_id WHERE d.domain=?''',(domain,)).fetchone()
        accounts=db.execute('SELECT * FROM email_accounts WHERE domain=? ORDER BY address',(domain,)).fetchall()
        aliases={x['id']:[] for x in accounts}
        for x in db.execute('SELECT * FROM email_aliases WHERE account_id IN (SELECT id FROM email_accounts WHERE domain=?) ORDER BY source',(domain,)): aliases.setdefault(x['account_id'],[]).append(x)
        audit_rows=db.execute("SELECT at,action,resource,detail FROM email_audit WHERE resource=? OR resource LIKE ? ORDER BY id DESC LIMIT 30",(domain,'%@'+domain)).fetchall()
    if not row:
        row={'domain':domain,'client_name':None,'client_id':None,'quota_bytes':None,'used_bytes':None,'state':'not_in_local_catalog','observed_at':''}
    live_accounts=[];live_dns=[];dns_status='unknown';sync_status='unknown';synced_at=None
    try:
        provider=adapter();live=inventory(provider);live_accounts=live['accounts_by_domain'].get(domain,[]);sync_status='laboratory catalogue' if live.get('source')=='local_catalog' else 'available';synced_at=live['synced_at']
        live_dns,dns_status=safe_dns_snapshot(provider,domain)
    except EmailProviderError as exc: sync_status=str(exc)
    return render_template('email_domain.html',row=dict(row),accounts=accounts,aliases=aliases,live_accounts=live_accounts,live_dns=live_dns,dns_status=dns_status,sync_status=sync_status,synced_at=synced_at,inventory_source='local_catalog' if sync_status=='laboratory catalogue' else 'stalwart',audit_rows=audit_rows,stale=source_state(row['observed_at'])!='available',csrf=session['csrf'])

@bp.post('/dashboard/email/<domain>/accounts')
def create_account(domain):
    clients.admin_required();clients.csrf_required()
    import stalwart_write
    if not stalwart_write.OPERATIONAL_WRITES_ENABLED: return writes_disabled()
    client_id=request.form.get('client_id','')
    with clients.connect() as db:
        if not db.execute('SELECT 1 FROM clients WHERE id=? AND active=1',(client_id,)).fetchone(): abort(404)
    return _create_mailbox_request(client_id,domain)

@bp.post('/dashboard/email/accounts/<ident>')
def account_operation(ident):
    clients.admin_required();clients.csrf_required();return writes_disabled()

@bp.post('/dashboard/email/accounts/<ident>/aliases')
def add_alias(ident):
    clients.admin_required();clients.csrf_required();return writes_disabled()


@bp.get('/dashboard/email/lab')
def admin_lab():
    clients.admin_required()
    if not _lab_ui_enabled(): abort(404)
    client_id=request.args.get('client_id','')
    if client_id and not re.fullmatch(r'[0-9a-f]{32}',client_id): abort(400)
    with clients.connect() as db:
        if client_id and not db.execute('SELECT 1 FROM clients WHERE id=? AND active=1',(client_id,)).fetchone(): abort(404)
    return _lab_context(client_id,True,True)


@bp.get('/dashboard/client/email/lab')
def client_lab():
    if not _lab_ui_enabled(): abort(404)
    clients.require_client_module('email','view')
    client=clients.current_client()
    return _lab_context(client['id'],False,clients.current_client_has_permission('email','manage'))


@bp.post('/dashboard/email/lab/operations')
@bp.post('/dashboard/client/email/lab/operations')
def lab_operation():
    import mail_lab_engine as engine
    if not _lab_ui_enabled(): abort(404)
    admin=bool(session.get('admin_sub'))
    if admin:
        clients.admin_required()
        client_id=request.form.get('client_id','')
    else:
        clients.require_client_module('email','manage')
        client_id=clients.current_client()['id']
    clients.csrf_required()
    if not re.fullmatch(r'[0-9a-f]{32}',client_id or ''): abort(400)
    with clients.connect() as db:
        if not db.execute('SELECT 1 FROM clients WHERE id=? AND active=1',(client_id,)).fetchone(): abort(404)
    action=request.form.get('action','')
    key=request.form.get('idempotency_key','')
    if action!='set_limits' and not re.fullmatch(r'[0-9a-f]{32}',key): abort(400)
    if action in ('set_limits','create_domain') and not admin: abort(403)
    provider=_lab_provider(client_id)
    try:
        if action=='set_limits':
            values=[request.form.get(name,'') for name in ('max_domains','max_accounts','total_bytes')]
            if any(not re.fullmatch(r'\d{1,12}',value) for value in values): abort(400)
            engine.set_limits(client_id,*(int(value) for value in values))
            operation={'state':'confirmed'}
        elif action=='create_domain':
            domain=validate_domain(request.form.get('domain',''))
            operation=engine.create_domain(provider,client_id,domain,key)
        elif action=='create_account':
            domain=validate_domain(request.form.get('domain',''))
            local=request.form.get('local_part','').strip().casefold()
            if not LOCAL.fullmatch(local): abort(400)
            quota=validate_quota(request.form.get('quota_bytes',''))
            password=request.form.get('password','')
            if (not password or len(password)<12 or len(password)>1024
                    or password!=request.form.get('password_confirmation','')
                    or password.casefold() in (local.casefold(),domain.casefold())): abort(400)
            operation=engine.create_account(provider,client_id,local+'@'+domain,domain,quota,key,password=password)
        elif action=='quota':
            quota=validate_quota(request.form.get('quota_bytes',''))
            operation=engine.change_account(provider,client_id,request.form.get('address',''),key,'quota',quota)
        elif action=='password':
            password=request.form.get('password','')
            if not password or len(password)>1024: abort(400)
            operation=engine.change_account(provider,client_id,request.form.get('address',''),key,'password',password)
        elif action in ('alias_create','alias_delete'):
            operation=engine.manage_alias(provider,client_id,request.form.get('source',''),request.form.get('destination',''),key,delete=action=='alias_delete')
        elif action=='delete_account':
            confirmed=request.form.get('confirm_operation')=='yes'
            operation=engine.delete_account(provider,client_id,request.form.get('address',''),key,confirm=confirmed)
        else:
            abort(400)
    except engine.LabError as exc:
        return _lab_context(client_id,admin,admin or clients.current_client_has_permission('email','manage'),_email_lab_message(str(exc))),409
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
    with clients.connect() as db:
        rows=[dict(x) for x in db.execute('''SELECT d.domain,d.quota_bytes,d.used_bytes,d.state,d.observed_at
            FROM email_domains d JOIN assignments x ON x.domain=d.domain AND x.client_id=d.client_id
            WHERE d.client_id=? ORDER BY d.domain''',(client_id,))]
        accounts=[dict(x) for x in db.execute('''SELECT a.id,a.address,a.domain,a.state,a.quota_bytes,a.used_bytes,a.observed_at
            FROM email_accounts a JOIN email_domains d ON d.domain=a.domain
            JOIN assignments x ON x.domain=d.domain AND x.client_id=d.client_id
            WHERE a.client_id=? AND d.client_id=? ORDER BY a.address''',(client_id,client_id))]
    for row in rows: row['status']=source_state(row['observed_at'])
    for row in accounts: row['status']=source_state(row['observed_at'])
    return rows,accounts

def require_unchanged_client_scope(client_id, initial_domains, initial_accounts):
    """Fail closed if identity, service/domain grants or explicit mailbox links changed."""
    current=clients.current_client()
    if current['id'] != client_id or not clients.current_client_has_permission('email','view'):
        abort(403)
    current_domains,current_accounts=client_domains(current['id'])
    if initial_domains != {(x['domain'],x.get('scope','local')) for x in current_domains} or initial_accounts != {(x['id'],x['address'],x['domain']) for x in current_accounts}:
        abort(403)
    return current_domains,current_accounts

@bp.get('/dashboard/client/email')
def client_list():
    clients.require_client_module('email','view')
    client=clients.current_client(); domains,accounts=client_domains(client['id'])
    initial_domains={(x['domain'],x.get('scope','local')) for x in domains}
    initial_accounts={(x['id'],x['address'],x['domain']) for x in accounts}
    dns_by_domain={};dns_status_by_domain={}
    try:
        provider=adapter();live=inventory(provider); sync_status='laboratory catalogue' if live.get('source')=='local_catalog' else 'available'; synced_at=live['synced_at']
        for row in domains:
            require_unchanged_client_scope(client['id'],initial_domains,initial_accounts)
            records,status=safe_dns_snapshot(provider,row['domain'])
            dns_by_domain[row['domain']]=records;dns_status_by_domain[row['domain']]=status
    except EmailProviderError as exc:
        live=None;sync_status=str(exc);synced_at=None
        dns_by_domain={row['domain']:[] for row in domains}
        dns_status_by_domain={row['domain']:'unavailable' for row in domains}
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
    return render_template('client_email.html',domains=current_domains,accounts=current_accounts,observed_accounts=observed,dns_by_domain=dns_by_domain,dns_status_by_domain=dns_status_by_domain,sync_status=sync_status,synced_at=synced_at,csrf=session['csrf'],lab_ui_enabled=_lab_ui_enabled())

@bp.post('/dashboard/client/email/<domain>/accounts')
def client_create_account(domain):
    clients.require_client_module('email','manage')
    client=clients.current_client();clients.csrf_required()
    import stalwart_write
    if not stalwart_write.OPERATIONAL_WRITES_ENABLED: return writes_disabled()
    return _create_mailbox_request(client['id'],domain)
