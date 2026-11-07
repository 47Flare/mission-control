"""Read-only file browsing for hosting roots with reviewed agent manifests."""
import base64
from datetime import datetime, timezone
from urllib.parse import quote

from flask import Blueprint, Response, abort, current_app, make_response, render_template, request

import clients
import hosting
from file_paths import Denied, parts
from file_service import FileAccessContext, FileReadService, FileServiceUnavailable
from file_transport import TransportError


bp = Blueprint('file_manager', __name__)
MAX_BYTES = 5 * 1024 * 1024


def _authorise(ident, role):
    if not hosting.ID_RE.fullmatch(ident):
        abort(404)
    if role == 'admin':
        clients.admin_required()
        with clients.connect() as db:
            owner = db.execute('''SELECT a.client_id FROM hosting_assignments a
                JOIN clients c ON c.id=a.client_id AND c.active=1
                WHERE a.hosting_id=?''', (ident,)).fetchone()
        if not owner:
            abort(404)
        return FileAccessContext(ident, 'superadmin', 'superadmin', owner['client_id'],
                                 owner['client_id'], 'superadmin', False)
    elif role == 'client':
        client = clients.require_client_module('files', 'view')
        context = clients.current_account_context()
        with clients.connect() as db:
            assigned = db.execute('''SELECT 1 FROM hosting_assignments
                WHERE hosting_id=? AND client_id=?''', (ident, client['id'])).fetchone()
        if not assigned:
            abort(404)
        return FileAccessContext(ident, 'user:' + context['user_id'], 'user',
                                 client['id'], context['access_client_id'], 'files:view',
                                 bool(context['delegated']))
    else:
        abort(404)


def _language():
    lang = request.args.get('lang', 'pt')
    if lang not in ('pt', 'en'):
        abort(400)
    return lang


def _unavailable(role, lang):
    response = make_response(render_template('file_manager_unavailable.html',
                                             role=role, lang=lang, lab_mode=False), 503)
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


def _invoke(ident, role, operation, path='', **args):
    if operation not in ('list', 'read'):
        abort(403)
    context = _authorise(ident, role)
    configured_service = current_app.config.get('FILES_READ_SERVICE')
    if configured_service is not None:
        if not callable(getattr(configured_service, 'execute', None)):
            raise FileServiceUnavailable('invalid file service configuration')
        service = configured_service
    else:
        adapter = current_app.config.get('FILES_READ_ADAPTER')
        if not callable(adapter):
            raise FileServiceUnavailable('file read adapter unavailable')
        service = FileReadService(adapter)
    try:
        result = service.execute(context, operation, path, **args)
    except Denied:
        abort(404)
    except (TransportError, OSError, ValueError, KeyError, TypeError):
        current_app.logger.warning('File agent read unavailable')
        abort(503)
    if _authorise(ident, role) != context:
        abort(403)
    return result


def _safe_entries(entries, path):
    if not isinstance(entries, list) or len(entries) > 1000:
        abort(502)
    safe = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get('name'), str):
            abort(502)
        name = entry['name']
        try:
            parts(name)
        except (Denied, TypeError):
            abort(502)
        if '/' in name or '\\' in name:
            abort(502)
        if not isinstance(entry.get('directory'), bool):
            abort(502)
        size = entry.get('size', 0)
        mtime = entry.get('mtime', 0)
        if not isinstance(size, int) or size < 0 or not isinstance(mtime, int):
            abort(502)
        safe.append({
            'name': name,
            'directory': entry['directory'],
            'size': size,
            'mtime': datetime.fromtimestamp(mtime, timezone.utc).isoformat(),
            'path': '/'.join(filter(None, (path, name))),
        })
    return safe


def _page(role, ident, path=''):
    lang = _language()
    path = request.args.get('path', path)
    _authorise(ident, role)
    item, _ = hosting.get_item(ident)
    _authorise(ident, role)
    try:
        parts(path)
    except (Denied, TypeError):
        abort(404)
    query = request.args.get('q', '').strip()
    if len(query) > 100 or any(ord(char) < 32 for char in query):
        abort(400)
    try:
        entries = _invoke(ident, role, 'list', path, query=query)
    except FileServiceUnavailable:
        return _unavailable(role, lang)
    except TypeError:
        abort(502)
    rows = _safe_entries(entries, path)
    crumbs = []
    current = []
    for component in path.split('/') if path else []:
        current.append(component)
        crumbs.append((component, '/'.join(current)))
    return render_template('file_manager.html', domain=item['domain'], ident=ident,
                           role=role, base='/dashboard/' + ('client/' if role == 'client' else '') + 'files/' + ident,
                           path=path, crumbs=crumbs, entries=rows, query=query, lang=lang)


@bp.get('/dashboard/files/<ident>')
def admin_files(ident):
    return _page('admin', ident, request.args.get('path', ''))


@bp.get('/dashboard/client/files/<ident>')
def client_files(ident):
    return _page('client', ident, request.args.get('path', ''))


@bp.get('/dashboard/files/<ident>/content')
def admin_content(ident):
    return _content('admin', ident)


@bp.get('/dashboard/client/files/<ident>/content')
def client_content(ident):
    return _content('client', ident)


def _content(role, ident):
    lang = _language()
    path = request.args.get('path', '')
    try:
        parts(path)
    except (Denied, TypeError):
        abort(404)
    if not path:
        abort(404)
    mode = request.args.get('mode', 'download')
    if mode not in ('download', 'preview'):
        abort(400)
    try:
        data = _invoke(ident, role, 'read', path)
    except FileServiceUnavailable:
        return _unavailable(role, lang)
    if not isinstance(data, dict) or not isinstance(data.get('data'), str):
        abort(502)
    try:
        raw = base64.b64decode(data['data'], validate=True)
    except (ValueError, TypeError):
        abort(502)
    if len(raw) > MAX_BYTES:
        abort(502)
    filename = path.rsplit('/', 1)[-1]
    headers = {'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store'}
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
        base = '/dashboard/' + ('client/' if role == 'client' else '') + 'files/' + ident
        parent = path.rsplit('/', 1)[0] if '/' in path else ''
        back_url = base + ('?path=' + quote(parent, safe='') if parent else '')
        response = make_response(render_template('file_preview.html', filename=filename,
                                                 content=text, back_url=back_url, lang=lang))
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Content-Security-Policy'] = "default-src 'none'; sandbox"
        return response
    headers['Content-Disposition'] = "attachment; filename*=UTF-8''" + quote(filename, safe='')
    return Response(raw, content_type='application/octet-stream', headers=headers)
