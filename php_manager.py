"""PHP Manager panel configuration.

This module intentionally stores a *requested* PHP-FPM profile only.  No
connector applies it to a hosting server, so the UI must always call it a
panel configuration pending integration.
"""
import re
from datetime import datetime, timezone

from flask import Blueprint, abort, redirect, render_template, request, session
import clients
import hosting

bp = Blueprint('php_manager', __name__)
ID_RE = re.compile(r'[0-9a-f]{32}')
VERSIONS = ('8.1', '8.2', '8.3')
EXTENSIONS = ('curl', 'gd', 'intl', 'mbstring', 'opcache', 'pdo_mysql', 'zip')


def initialise():
    with clients.connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS php_profiles (
          hosting_id TEXT PRIMARY KEY, version TEXT NOT NULL,
          memory_limit INTEGER NOT NULL, max_execution_time INTEGER NOT NULL,
          upload_max_filesize INTEGER NOT NULL, extensions TEXT NOT NULL,
          updated_at TEXT NOT NULL, updated_by TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS php_profile_audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT, hosting_id TEXT NOT NULL,
          created_at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS panel_settings_owners (module TEXT NOT NULL, hosting_id TEXT NOT NULL, client_id TEXT, PRIMARY KEY(module,hosting_id));
        ''')


def profile_for(item):
    with clients.connect() as db:
        row = db.execute('SELECT * FROM php_profiles WHERE hosting_id=?', (item['id'],)).fetchone()
    if row:
        profile = dict(row)
        profile['extensions'] = tuple(x for x in profile['extensions'].split(',') if x in EXTENSIONS)
    else:
        profile = {'version': item.get('php_version') if item.get('php_version') in VERSIONS else '8.2',
                   'memory_limit': 256, 'max_execution_time': 60,
                   'upload_max_filesize': 64, 'extensions': ('curl', 'mbstring', 'opcache', 'pdo_mysql')}
    profile['saved'] = bool(row)
    profile['inventory_version'] = item.get('php_version')
    profile['fpm_available'] = item.get('php_configured')
    profile['fpm_active'] = item.get('php_active')
    return profile


def _owned(client_id, ident):
    with clients.connect() as db:
        return db.execute('SELECT 1 FROM hosting_assignments WHERE hosting_id=? AND client_id=?', (ident, client_id)).fetchone()


@bp.get('/dashboard/php')
def admin_list():
    clients.admin_required()
    data = hosting.fetch_inventory()
    if data is None:
        return render_template('php_list.html', rows=[], unavailable=True, csrf=session['csrf']), 503
    with clients.connect() as db:
        assigned = {row['hosting_id']: row['name'] for row in db.execute('SELECT h.hosting_id,c.name FROM hosting_assignments h JOIN clients c ON c.id=h.client_id')}
    rows = []
    for item in data['items']:
        profile = profile_for(item)
        rows.append({'id': item['id'], 'domain': item['domain'], 'owner': assigned.get(item['id']), 'profile': profile})
    return render_template('php_list.html', rows=rows, unavailable=False, csrf=session['csrf'])


@bp.route('/dashboard/php/<ident>', methods=['GET', 'POST'])
def admin_detail(ident):
    clients.admin_required()
    if request.method == 'POST': clients.csrf_required()
    if not ID_RE.fullmatch(ident): abort(404)
    item, collected = hosting.get_item(ident)
    if request.method == 'POST':
        version = request.form.get('version', '')
        try:
            memory = int(request.form.get('memory_limit', ''))
            execution = int(request.form.get('max_execution_time', ''))
            upload = int(request.form.get('upload_max_filesize', ''))
        except ValueError:
            abort(400)
        selected = tuple(request.form.getlist('extensions'))
        if version not in VERSIONS or any(x not in EXTENSIONS for x in selected) or len(selected) != len(set(selected)) or not (32 <= memory <= 2048) or not (10 <= execution <= 600) or not (1 <= upload <= 1024):
            abort(400)
        now = datetime.now(timezone.utc).isoformat()
        with clients.connect() as db:
            db.execute("DELETE FROM panel_settings_owners WHERE module='php' AND hosting_id=?",(ident,))
            db.execute("INSERT INTO panel_settings_owners SELECT 'php',?,client_id FROM hosting_assignments WHERE hosting_id=? ON CONFLICT(module,hosting_id) DO UPDATE SET client_id=excluded.client_id", (ident,ident))
            db.execute('INSERT INTO php_profiles(hosting_id,version,memory_limit,max_execution_time,upload_max_filesize,extensions,updated_at,updated_by) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(hosting_id) DO UPDATE SET version=excluded.version,memory_limit=excluded.memory_limit,max_execution_time=excluded.max_execution_time,upload_max_filesize=excluded.upload_max_filesize,extensions=excluded.extensions,updated_at=excluded.updated_at,updated_by=excluded.updated_by', (ident, version, memory, execution, upload, ','.join(selected), now, 'superadmin'))
            db.execute('INSERT INTO php_profile_audit(hosting_id,created_at,actor,action) VALUES(?,?,?,?)', (ident, now, 'superadmin', 'profile_saved'))
        return redirect('/dashboard/php/' + ident, 303)
    return render_template('php_detail.html', item=item, profile=profile_for(item), versions=VERSIONS, extensions=EXTENSIONS, collected=collected, csrf=session['csrf'])


@bp.get('/dashboard/client/php')
def client_list():
    client = clients.current_client()
    data = hosting.fetch_inventory()
    if data is None:
        return render_template('client_php_list.html', rows=[], unavailable=True, csrf=session['csrf']), 503
    with clients.connect() as db:
        owned = {r['hosting_id'] for r in db.execute('SELECT hosting_id FROM hosting_assignments WHERE client_id=?', (client['id'],))}
    rows = [{'id': x['id'], 'domain': x['domain'], 'profile': client_profile(x, client['id'])} for x in data['items'] if x['id'] in owned]
    # Fail closed if a permission changed while the inventory was being read.
    client = clients.current_client()
    rows = [x for x in rows if _owned(client['id'], x['id'])]
    return render_template('client_php_list.html', rows=rows, unavailable=False, csrf=session['csrf'])


@bp.route('/dashboard/client/php/<ident>', methods=['GET','POST'])
def client_detail(ident):
    client = clients.current_client()
    managing = request.method == 'POST'
    if managing:
        clients.require_client_module('php','manage')
        clients.csrf_required()
    if not ID_RE.fullmatch(ident) or not _owned(client['id'], ident): abort(404)
    item, collected = hosting.get_item(ident)
    client = clients.current_client()
    if managing:
        clients.require_client_module('php','manage')
    if not _owned(client['id'], ident): abort(404)
    if managing:
        version = request.form.get('version', '')
        try:
            memory = int(request.form.get('memory_limit', ''))
            execution = int(request.form.get('max_execution_time', ''))
            upload = int(request.form.get('upload_max_filesize', ''))
        except ValueError:
            abort(400)
        selected = tuple(request.form.getlist('extensions'))
        if version not in VERSIONS or any(x not in EXTENSIONS for x in selected) or len(selected) != len(set(selected)) or not (32 <= memory <= 2048) or not (10 <= execution <= 600) or not (1 <= upload <= 1024):
            abort(400)
        now = datetime.now(timezone.utc).isoformat()
        actor = 'client:' + client['id']
        with clients.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            permission = db.execute("SELECT can_manage FROM client_module_permissions WHERE client_id=? AND module='php'", (client['id'],)).fetchone()
            if not permission or not permission['can_manage']:
                abort(403)
            if not db.execute('SELECT 1 FROM hosting_assignments WHERE hosting_id=? AND client_id=?', (ident,client['id'])).fetchone():
                abort(404)
            db.execute("INSERT INTO panel_settings_owners(module,hosting_id,client_id) VALUES('php',?,?) ON CONFLICT(module,hosting_id) DO UPDATE SET client_id=excluded.client_id", (ident,client['id']))
            db.execute('''INSERT INTO php_profiles(hosting_id,version,memory_limit,max_execution_time,upload_max_filesize,extensions,updated_at,updated_by)
                VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(hosting_id) DO UPDATE SET version=excluded.version,memory_limit=excluded.memory_limit,
                max_execution_time=excluded.max_execution_time,upload_max_filesize=excluded.upload_max_filesize,
                extensions=excluded.extensions,updated_at=excluded.updated_at,updated_by=excluded.updated_by''',
                (ident,version,memory,execution,upload,','.join(selected),now,actor))
            db.execute('INSERT INTO php_profile_audit(hosting_id,created_at,actor,action) VALUES(?,?,?,?)', (ident,now,actor,'profile_saved'))
        return redirect('/dashboard/client/php/'+ident, code=303)
    return render_template('client_php_detail.html', item={'id': item['id'], 'domain': item['domain']}, profile=client_profile(item, client['id']), collected=collected, can_manage=clients.client_has_permission(client['id'],'php','manage'), versions=VERSIONS, extensions=EXTENSIONS, csrf=session['csrf'])

def client_profile(item, client_id):
    with clients.connect() as db:
        allowed = db.execute("SELECT 1 FROM panel_settings_owners WHERE module='php' AND hosting_id=? AND client_id=?", (item['id'],client_id)).fetchone()
    profile = profile_for(item)
    if not allowed:
        profile.update(saved=False, version=None, memory_limit=None, max_execution_time=None, upload_max_filesize=None, extensions=())
    return profile
