"""Superadmin infrastructure settings, with server-side Stalwart checks."""
import os
from datetime import datetime, timezone
from urllib.parse import urlsplit
from flask import Blueprint, current_app, render_template, redirect, session
import clients
import email_manager

bp = Blueprint('settings', __name__)
MAIL_CONNECTION_TEST_ENABLED = False


def mail_connection_test_enabled():
    """Return true only for an explicit boolean server-side opt-in."""
    configured=current_app.config.get('MAIL_CONNECTION_TEST_ENABLED',
                                      globals().get('MAIL_CONNECTION_TEST_ENABLED',False))
    return configured is True


def _mail_server_context(message=None):
    # Never render raw environment input: credentials or URL userinfo could be present.
    endpoint='indisponível'
    try:
        parsed=urlsplit(os.environ.get('STALWART_API_URL',''))
        if (parsed.scheme == 'https' and parsed.hostname in ('mx.47flare.com','192.168.1.200')
                and parsed.port in (None,443) and not parsed.username and not parsed.password
                and parsed.path in ('','/') and not parsed.query and not parsed.fragment):
            endpoint='https://' + parsed.hostname
    except ValueError:
        pass
    with clients.connect() as db:
        last=db.execute('SELECT tested_at,result FROM settings_connection_audit ORDER BY id DESC LIMIT 1').fetchone()
    return dict(endpoint=endpoint,
        credential_source='Ambiente do processo' if os.environ.get('STALWART_API_KEY') else 'Não disponível',
        last=last,csrf=session['csrf'],diagnostic_enabled=mail_connection_test_enabled(),message=message)


def initialise():
    with clients.connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS settings_connection_audit (
            id INTEGER PRIMARY KEY, tested_at TEXT NOT NULL, actor TEXT NOT NULL,
            result TEXT NOT NULL CHECK(result IN ('ok','unavailable')))''')


@bp.get('/dashboard/settings')
def index():
    clients.admin_required()
    return render_template('settings.html', csrf=session['csrf'])


@bp.get('/dashboard/settings/infrastructure/mail')
def mail_server():
    clients.admin_required()
    return render_template('settings_mail.html',**_mail_server_context())


@bp.post('/dashboard/settings/infrastructure/mail/test')
def test_mail_server():
    clients.admin_required();clients.csrf_required()
    if not mail_connection_test_enabled():
        return render_template('settings_mail.html',**_mail_server_context(
            'Teste de ligação desativado por segurança. Nenhuma consulta externa foi executada.'))
    result='unavailable'
    try:
        email_manager.StalwartAdapter().list_principals('domain')
        result='ok'
    except email_manager.EmailProviderError:
        pass
    with clients.connect() as db:
        db.execute('INSERT INTO settings_connection_audit(tested_at,actor,result) VALUES(?,?,?)',
            (datetime.now(timezone.utc).isoformat(),session['admin_sub'],result))
    return redirect('/dashboard/settings/infrastructure/mail',code=303)
