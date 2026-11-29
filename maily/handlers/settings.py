"""Superadmin infrastructure settings, with server-side Stalwart checks."""
from datetime import datetime, timezone
from importlib.resources import files
from flask import Blueprint, current_app, render_template, redirect
from maily.core_adapter import core
from maily.errors import EmailProviderError, safe_provider_error_code
from maily.adapters.stalwart import create_read_adapter, canonical_stalwart_endpoint
from maily.handlers.template_filters import install_template_filters

_TEMPLATE_FOLDER = "../templates"
_BLUEPRINT_ROOT = str(files(__package__))
bp = Blueprint('settings', __name__, template_folder=_TEMPLATE_FOLDER,
               root_path=_BLUEPRINT_ROOT)
install_template_filters(bp)
MAIL_CONNECTION_TEST_ENABLED = False


def create_plugin_blueprints(preferences_provider=None):
    """Return Settings routes split by Core v1 authorization policy."""
    read = Blueprint('maily_settings_read', __name__, template_folder=_TEMPLATE_FOLDER,
                     root_path=_BLUEPRINT_ROOT)
    manage = Blueprint('maily_settings_manage', __name__, template_folder=_TEMPLATE_FOLDER,
                       root_path=_BLUEPRINT_ROOT)
    install_template_filters(read, preferences_provider)
    install_template_filters(manage, preferences_provider)
    read.add_url_rule('/dashboard/settings', 'index', index, methods=['GET'])
    read.add_url_rule('/dashboard/settings/infrastructure/mail', 'mail_server',
                      mail_server, methods=['GET'])
    manage.add_url_rule('/dashboard/settings/infrastructure/mail/test', 'test_mail_server',
                        test_mail_server, methods=['POST'])
    return read, manage


def stalwart_read_adapter():
    """Resolve the optional read provider only when an authorized diagnostic runs."""
    return create_read_adapter()


def mail_connection_test_enabled():
    """Return true only for an explicit boolean server-side opt-in."""
    configured=core.configuration.get('MAIL_CONNECTION_TEST_ENABLED',
                                      globals().get('MAIL_CONNECTION_TEST_ENABLED',False))
    return configured is True


def _settings_transaction():
    storage = getattr(core, "plugin_storage", None)
    repository = getattr(core, "repository", None)
    if storage is not None:
        return storage.transaction()
    if repository is not None:
        return repository.transaction()
    raise RuntimeError("maily_private_storage_unavailable")


def _mail_server_context(message=None):
    # Never render raw environment input: credentials or URL userinfo could be present.
    endpoint='indisponível'
    credential_available=bool(core.configuration.get_secret('STALWART_API_KEY'))
    try:
        endpoint=canonical_stalwart_endpoint(core.configuration.get('STALWART_API_URL','')) or endpoint
    except EmailProviderError:
        pass
    with _settings_transaction() as db:
        last=db.execute('SELECT tested_at,result,capabilities FROM settings_connection_audit ORDER BY id DESC LIMIT 1').fetchone()
    if last:
        last=dict(last)
        stored=last.get('capabilities','')
        last['diagnostic_code']=(stored.removeprefix('error:')
                                 if last['result']=='unavailable' and stored.startswith('error:') else '')
        last['capability_list']=[value for value in stored.split('\n')
                                 if value and last['result']=='ok']
    return dict(endpoint=endpoint,
        credential_available=credential_available,
        last=last,csrf=core.identity.csrf_token(),diagnostic_enabled=mail_connection_test_enabled(),message=message)


def initialise():
    with core.repository.transaction() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS settings_connection_audit (
            id INTEGER PRIMARY KEY, tested_at TEXT NOT NULL, actor TEXT NOT NULL,
            result TEXT NOT NULL CHECK(result IN ('ok','unavailable')),
            capabilities TEXT NOT NULL DEFAULT '')''')
        columns={row['name'] for row in db.execute('PRAGMA table_info(settings_connection_audit)')}
        if 'capabilities' not in columns:
            db.execute("ALTER TABLE settings_connection_audit ADD COLUMN capabilities TEXT NOT NULL DEFAULT ''")


@bp.get('/dashboard/settings')
def index():
    core.authorization.require_superadmin()
    return render_template('maily/settings.html', csrf=core.identity.csrf_token())


@bp.get('/dashboard/settings/infrastructure/mail')
def mail_server():
    core.authorization.require_superadmin()
    return render_template('maily/settings_mail.html',**_mail_server_context())


@bp.post('/dashboard/settings/infrastructure/mail/test')
def test_mail_server():
    core.authorization.require_superadmin();core.authorization.require_csrf()
    if not mail_connection_test_enabled():
        return render_template('maily/settings_mail.html',**_mail_server_context(
            'Teste de ligação desativado por segurança. Nenhuma consulta externa foi executada.'))
    result='unavailable'
    capabilities=[]
    error_code=''
    stage='readiness'
    http_status=None
    try:
        provider=stalwart_read_adapter()
        if not provider.health().get('ready'):
            raise EmailProviderError('Stalwart não está pronto')
        stage='jmap_session'
        session=provider.diagnose_session()
        http_status=session['http_status']
        capabilities=(['global:'+value for value in session['global_capability_names']]
            + ['account:'+value for value in session['account_capability_names']])
        current_app.logger.warning(
            "maily_stalwart_session http_status=%s body_type=%s root_fields=%s "
            "global_capabilities_type=%s global_capabilities=%s management_global=%s "
            "accounts_type=%s account_count=%s account_capabilities_types=%s "
            "account_capability_entries=%s account_capabilities=%s "
            "management_in_account_capabilities=%s management_available=%s "
            "top_level_account_capabilities_type=%s api_url_present=%s api_url_valid=%s "
            "api_url_matches_configured_endpoint=%s",
            session['http_status'], session['body_type'], ','.join(session['root_fields']),
            session['global_capabilities_type'], ','.join(session['global_capability_names']),
            session['management_global'], session['accounts_type'], session['account_count'],
            ','.join(session['account_capabilities_types']), session['account_capability_entries'],
            ','.join(session['account_capability_names']),
            session['management_in_account_capabilities'], session['management_available'],
            session['top_level_account_capabilities_type'],
            session['api_url_present'], session['api_url_valid'],
            session['api_url_matches_configured_endpoint'])
        if not session['management_available']:
            raise EmailProviderError('API de gestão JMAP não anunciada pelo servidor')
        stage='domain_inventory'
        domains=provider.list_principals('domain')
        stage='account_inventory'
        accounts=provider.list_principals('individual')
        if (len(domains)>10000 or len(accounts)>10000 or len(capabilities)>128
                or not all(isinstance(item,str) and len(item)<=128 for item in capabilities)):
            raise EmailProviderError('Inventário JMAP Stalwart inválido')
        current_app.logger.warning("maily_stalwart_inventory domains=%s accounts=%s",len(domains),len(accounts))
        result='ok'
    except EmailProviderError as exc:
        error_code=safe_provider_error_code(exc)
        http_status=getattr(exc,'http_status',http_status)
        current_app.logger.warning(
            "maily_stalwart_diagnostic stage=%s http_status=%s code=%s",
            stage, http_status, error_code)
        technical = getattr(core.audit, "technical", None)
        if callable(technical):
            technical("stalwart.communication_failed", reason_code="upstream_unavailable",
                      status_code=http_status)
    with _settings_transaction() as db:
        db.execute('INSERT INTO settings_connection_audit(tested_at,actor,result,capabilities) VALUES(?,?,?,?)',
            (datetime.now(timezone.utc).isoformat(),core.identity.admin_subject(),result,
             '\n'.join(sorted(set(capabilities))[:32]) if result=='ok' else
             ('error:' + error_code if error_code else '')))
    core.audit.record(core.identity.admin_subject(),'stalwart_diagnostic','provider:stalwart',
                      'ready; capabilities=' + ','.join(sorted(set(capabilities))[:32]) if result=='ok' else 'unavailable')
    return redirect('/dashboard/settings/infrastructure/mail',code=303)
