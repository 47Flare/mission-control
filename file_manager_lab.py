"""Isolated, in-memory File Manager UI for synthetic Filer fixtures only.

This module is deliberately not imported or registered by auth.py. It never
opens filesystem paths, creates processes, or configures an agent transport.
"""
from copy import deepcopy
import base64
import hashlib
import re
import secrets
from urllib.parse import quote

from flask import Blueprint, Flask, Response, abort, current_app, make_response, render_template, request, session, url_for

from file_paths import Denied, parts
from file_service import FileAccessContext, FileReadService


HOSTING_A = 'a' * 32
HOSTING_B = 'b' * 32
CLIENT_A = 'c' * 32
CLIENT_B = 'd' * 32
_HOSTING_ID = re.compile(r'^[0-9a-f]{32}$')
_FIXED_MTIME = '2026-01-01T00:00:00Z'
_MAX_BYTES = 5 * 1024 * 1024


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
        actor = 'user:' + user_id
        try:
            authorization = FileAccessContext(
                hosting_id=HOSTING_A if owner_id == CLIENT_A else HOSTING_B,
                actor=actor, actor_type='user', owner_account_id=owner_id,
                access_account_id=access_id, permission='files:view',
                delegated=(owner_id != access_id))
        except ValueError:
            abort(403)
        return state, authorization

    def assigned_hostings(state, authorization):
        visible = []
        for hosting_id, client_id in state['assignments'].items():
            if client_id != authorization.owner_account_id or hosting_id not in state['hostings']:
                continue
            site = state['hostings'][hosting_id]
            visible.append({'id': hosting_id, 'domain': site['domain']})
        return sorted(visible, key=lambda item: item['domain'].casefold())

    def require_site(hosting_id):
        if not isinstance(hosting_id, str) or not _HOSTING_ID.fullmatch(hosting_id):
            abort(404)
        state, authorization = context()
        if (state['assignments'].get(hosting_id) != authorization.owner_account_id or
                hosting_id not in state['hostings']):
            abort(404)
        return state, authorization, state['hostings'][hosting_id]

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

    def synthetic_adapter(hosting_id, actor, operation, path='', authorization_context=None, **args):
        state = current_app.config['FILER_LAB_STATE']
        try:
            authorization = FileAccessContext.from_claim(hosting_id, actor, authorization_context)
        except ValueError as exc:
            raise Denied('synthetic authorization rejected') from exc
        if state['assignments'].get(hosting_id) != authorization.owner_account_id:
            raise Denied('synthetic hosting assignment changed')
        site = state['hostings'].get(hosting_id)
        if not site:
            raise Denied('synthetic hosting not found')
        if operation == 'list' and set(args) <= {'query'}:
            rows, _ = list_directory(site, path, args.get('query', ''))
            return rows
        if operation == 'read' and not args:
            try:
                components = parts(path)
            except (Denied, TypeError) as exc:
                raise Denied('synthetic path rejected') from exc
            relative = '/'.join(components)
            if relative in site['symlinks']:
                raise Denied('synthetic symlink marker refused')
            data = site['files'].get(relative)
            if not isinstance(data, bytes) or len(data) > _MAX_BYTES:
                raise Denied('synthetic file unavailable')
            return {'data': base64.b64encode(data).decode('ascii'),
                    'version': hashlib.sha256(data).hexdigest()}
        raise Denied('synthetic read-only operation rejected')

    def get_service():
        service = current_app.config.get('FILES_READ_SERVICE')
        if not callable(getattr(service, 'execute', None)):
            raise RuntimeError('synthetic file service unavailable')
        return service

    app.config['FILES_READ_SERVICE'] = FileReadService(synthetic_adapter)

    def language():
        selected = request.args.get('lang', 'pt')
        if selected not in ('pt', 'en'):
            abort(400)
        return selected

    def unavailable():
        return render_template('file_manager_unavailable.html', lang=language(), lab_mode=True), 503

    @bp.get('/lab/files')
    def index():
        state, authorization = context()
        lang = language()
        if current_app.config['FILER_LAB_UNAVAILABLE']:
            return unavailable()
        sites = assigned_hostings(state, authorization)
        return render_template('file_manager_index.html', sites=sites, site=None,
                               entries=[], path='', crumbs=[], query='', base=None, lang=lang)

    @bp.get('/lab/files/<hosting_id>')
    def browse(hosting_id):
        state, authorization, site = require_site(hosting_id)
        lang = language()
        if current_app.config['FILER_LAB_UNAVAILABLE']:
            return unavailable()
        path = request.args.get('path', '')
        try:
            rows = get_service().execute(authorization, 'list', path,
                                         query=request.args.get('q', ''))
        except (Denied, RuntimeError):
            return unavailable()
        query = request.args.get('q', '').strip()
        crumbs = []
        current = []
        for component in path.split('/') if path else []:
            current.append(component)
            crumbs.append((component, '/'.join(current)))
        base = url_for('filer_lab.browse', hosting_id=hosting_id)
        return render_template('file_manager_index.html', sites=[], site={
            'id': hosting_id, 'domain': site['domain']}, entries=rows, path=path,
            crumbs=crumbs, query=query, base=base, lang=lang)

    @bp.get('/lab/files/<hosting_id>/content')
    def content(hosting_id):
        state, authorization, site = require_site(hosting_id)
        lang = language()
        if current_app.config['FILER_LAB_UNAVAILABLE']:
            return unavailable()
        path = request.args.get('path', '')
        try:
            parts(path)
        except (Denied, TypeError):
            abort(404)
        if not path:
            abort(404)
        mode = request.args.get('mode', 'download')
        if mode not in ('preview', 'download'):
            abort(400)
        try:
            result = get_service().execute(authorization, 'read', path)
            raw = base64.b64decode(result['data'], validate=True)
        except (Denied, RuntimeError, ValueError, KeyError, TypeError):
            return unavailable()
        if len(raw) > _MAX_BYTES:
            abort(502)
        filename = path.rsplit('/', 1)[-1]
        headers = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}
        if mode == 'preview':
            mime = None
            if raw.startswith(b'\x89PNG\r\n\x1a\n'):
                mime = 'image/png'
            elif raw.startswith(b'\xff\xd8\xff'):
                mime = 'image/jpeg'
            elif raw.startswith((b'GIF87a', b'GIF89a')):
                mime = 'image/gif'
            if mime:
                headers['Content-Security-Policy'] = "default-src 'none'; sandbox"
                headers['Content-Disposition'] = 'inline; filename="preview"'
                return Response(raw, content_type=mime, headers=headers)
            try:
                text = raw.decode('utf-8')
            except UnicodeDecodeError:
                abort(415)
            back_url = url_for('filer_lab.browse', hosting_id=hosting_id,
                               path=path.rsplit('/', 1)[0] if '/' in path else '', lang=lang)
            response = make_response(render_template('file_manager_lab_preview.html',
                filename=filename, content=text, back_url=back_url, lang=lang))
            response.headers.update(headers)
            response.headers['Content-Security-Policy'] = "default-src 'none'; sandbox"
            return response
        headers['Content-Disposition'] = "attachment; filename*=UTF-8''" + quote(filename, safe='')
        return Response(raw, content_type='application/octet-stream', headers=headers)

    app.register_blueprint(bp)
    return app
