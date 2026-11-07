"""Isolated, in-memory File Manager UI for synthetic Filer fixtures only.

This module is deliberately not imported or registered by auth.py. It never
opens filesystem paths, creates processes, or configures an agent transport.
"""
from copy import deepcopy
import re
import secrets

from flask import Blueprint, Flask, abort, current_app, render_template, request, session, url_for

from file_paths import Denied, parts


HOSTING_A = 'a' * 32
HOSTING_B = 'b' * 32
CLIENT_A = 'synthetic-client-a'
CLIENT_B = 'synthetic-client-b'
_HOSTING_ID = re.compile(r'^[0-9a-f]{32}$')
_FIXED_MTIME = '2026-01-01T00:00:00Z'


def _default_state():
    return {
        'users': {
            'owner-a': {'memberships': {CLIENT_A}, 'files_view': {CLIENT_A}},
            'owner-b': {'memberships': {CLIENT_B}, 'files_view': {CLIENT_B}},
            'delegate-b': {'memberships': {CLIENT_B}, 'files_view': {CLIENT_B}},
            'no-files': {'memberships': {CLIENT_A}, 'files_view': set()},
        },
        'assignments': {HOSTING_A: CLIENT_A, HOSTING_B: CLIENT_B},
        'delegations': {(CLIENT_A, CLIENT_B)},
        'hostings': {
            HOSTING_A: {
                'domain': 'site-a.synthetic.invalid',
                'directories': {'wp-content/empty'},
                'files': {
                    'wp-admin/readme.txt': b'Synthetic admin directory fixture.',
                    'wp-content/themes/synthetic-theme/style.css': b'/* Synthetic theme stylesheet. */',
                    'wp-content/themes/synthetic-theme/readme.txt': b'No real hosting data is present.',
                },
                'symlinks': {'wp-content/themes/synthetic-theme/shortcut'},
            },
            HOSTING_B: {
                'domain': 'site-b.synthetic.invalid',
                'directories': set(),
                'files': {'wp-content/themes/other-theme/style.css': b'Synthetic site B stylesheet.'},
                'symlinks': set(),
            },
        },
    }


def create_lab_app():
    """Create a standalone Flask app whose only data source is in-memory fixtures."""
    app = Flask(__name__, template_folder='templates')
    app.secret_key = secrets.token_bytes(32)
    app.config['FILER_LAB_STATE'] = _default_state()
    app.config['FILER_LAB_UNAVAILABLE'] = False

    bp = Blueprint('filer_lab', __name__)

    def context():
        state = current_app.config['FILER_LAB_STATE']
        user_id = session.get('lab_user_id')
        owner_id = session.get('lab_context_client_id')
        access_id = session.get('lab_access_client_id')
        user = state['users'].get(user_id) if isinstance(user_id, str) else None
        if not user or not isinstance(owner_id, str) or not isinstance(access_id, str):
            abort(403)
        if access_id not in user['memberships'] or access_id not in user['files_view']:
            abort(403)
        if owner_id != access_id and (owner_id, access_id) not in state['delegations']:
            abort(403)
        return state, user_id, owner_id, access_id

    def assigned_hostings(state, user_id, owner_id, access_id):
        visible = []
        for hosting_id, client_id in state['assignments'].items():
            if client_id != owner_id or hosting_id not in state['hostings']:
                continue
            if owner_id != access_id and (owner_id, access_id) not in state['delegations']:
                continue
            site = state['hostings'][hosting_id]
            visible.append({'id': hosting_id, 'domain': site['domain']})
        return sorted(visible, key=lambda item: item['domain'].casefold())

    def require_site(hosting_id):
        if not isinstance(hosting_id, str) or not _HOSTING_ID.fullmatch(hosting_id):
            abort(404)
        state, user_id, owner_id, access_id = context()
        if state['assignments'].get(hosting_id) != owner_id or hosting_id not in state['hostings']:
            abort(404)
        return state, user_id, owner_id, access_id, state['hostings'][hosting_id]

    def list_directory(site, path, query):
        try:
            components = parts(path)
        except (Denied, TypeError):
            abort(404)
        prefix = '/'.join(components)
        if prefix:
            prefix += '/'
        files = site['files']
        directories = {'', *site['directories']}
        for file_path in files:
            pieces = file_path.split('/')
            directories.update('/'.join(pieces[:index]) for index in range(1, len(pieces)))
        if '/'.join(components) not in directories:
            abort(404)
        query = query.strip()
        if len(query) > 100 or any(ord(char) < 32 for char in query):
            abort(400)
        names = set()
        for file_path in files:
            if file_path.startswith(prefix):
                names.add(file_path[len(prefix):].split('/', 1)[0])
        for link_path in site['symlinks']:
            if link_path.startswith(prefix):
                names.add(link_path[len(prefix):].split('/', 1)[0])
        rows = []
        for name in names:
            relative = prefix + name
            # Synthetic symlink markers are deliberately hidden and never followed.
            if relative in site['symlinks']:
                continue
            is_directory = relative in directories
            exact = files.get(relative)
            if not is_directory and exact is None:
                continue
            if query.casefold() not in name.casefold():
                continue
            rows.append({'name': name, 'directory': is_directory,
                         'size': len(exact) if isinstance(exact, bytes) else 0,
                         'mtime': _FIXED_MTIME,
                         'path': relative})
        return sorted(rows, key=lambda row: (not row['directory'], row['name'].casefold())), query

    def unavailable():
        return render_template('file_manager_unavailable.html'), 503

    @bp.get('/lab/files')
    def index():
        state, user_id, owner_id, access_id = context()
        if current_app.config['FILER_LAB_UNAVAILABLE']:
            return unavailable()
        sites = assigned_hostings(state, user_id, owner_id, access_id)
        return render_template('file_manager_index.html', sites=sites, site=None,
                               entries=[], path='', crumbs=[], query='', base=None)

    @bp.get('/lab/files/<hosting_id>')
    def browse(hosting_id):
        state, user_id, owner_id, access_id, site = require_site(hosting_id)
        if current_app.config['FILER_LAB_UNAVAILABLE']:
            return unavailable()
        path = request.args.get('path', '')
        rows, query = list_directory(site, path, request.args.get('q', ''))
        crumbs = []
        current = []
        for component in path.split('/') if path else []:
            current.append(component)
            crumbs.append((component, '/'.join(current)))
        base = url_for('filer_lab.browse', hosting_id=hosting_id)
        return render_template('file_manager_index.html', sites=[], site={
            'id': hosting_id, 'domain': site['domain']}, entries=rows, path=path,
            crumbs=crumbs, query=query, base=base)

    app.register_blueprint(bp)
    return app
