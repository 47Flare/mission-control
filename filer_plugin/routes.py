"""Flask routes registered through Core Plugin API v1 staged context."""
import base64
from datetime import datetime, timezone
from urllib.parse import quote

from flask import Blueprint, Response, abort, current_app, make_response, render_template, request
from werkzeug.exceptions import HTTPException

from file_paths import Denied, parts
from .api import CoreAuthorizationDenied


MAX_BYTES = 5 * 1024 * 1024


def create_blueprint(core_authorization, read_service):
    bp = Blueprint('filer', __name__, template_folder='templates')

    def authorize(hosting_id, expected_actor_type=None):
        if (not isinstance(hosting_id, str) or len(hosting_id) != 32 or
                any(char not in '0123456789abcdef' for char in hosting_id)):
            abort(404)
        try:
            return core_authorization.authorize(hosting_id, expected_actor_type)
        except CoreAuthorizationDenied:
            abort(403)
        except Exception:
            current_app.logger.warning('Filer authorization service unavailable')
            abort(503)

    def execute(hosting_id, expected_actor_type, operation, path='', **args):
        if operation not in ('list', 'read'):
            abort(403)
        context = authorize(hosting_id, expected_actor_type)
        try:
            result = read_service.execute(context, operation, path, **args)
        except Denied:
            abort(404)
        except Exception:
            current_app.logger.warning('Filer service unavailable')
            abort(503)
        try:
            current = core_authorization.revalidate(context)
        except CoreAuthorizationDenied:
            abort(403)
        except Exception:
            current_app.logger.warning('Filer authorization revalidation unavailable')
            abort(503)
        if current != context:
            abort(403)
        return result

    def language():
        value = request.args.get('lang', 'pt')
        if value not in ('pt', 'en'):
            abort(400)
        return value

    def unavailable(lang):
        response = make_response(render_template('unavailable.html', lang=lang), 503)
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    def page(hosting_id, actor_type, role):
        lang = language()
        authorize(hosting_id, actor_type)
        path = request.args.get('path', '')
        try:
            parts(path)
        except (Denied, TypeError):
            abort(404)
        query = request.args.get('q', '').strip()
        if len(query) > 100 or any(ord(char) < 32 for char in query):
            abort(400)
        if not read_service.available:
            return unavailable(lang)
        try:
            entries = execute(hosting_id, actor_type, 'list', path, query=query)
        except HTTPException:
            raise
        except Exception:
            return unavailable(lang)
        if not isinstance(entries, list) or len(entries) > 1000:
            abort(502)
        rows, crumbs, current = [], [], []
        for component in path.split('/') if path else []:
            current.append(component)
            crumbs.append((component, '/'.join(current)))
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get('name'), str):
                abort(502)
            name = entry['name']
            try:
                parts(name)
            except (Denied, TypeError):
                abort(502)
            if '/' in name or '\\' in name or not isinstance(entry.get('directory'), bool):
                abort(502)
            size, mtime = entry.get('size', 0), entry.get('mtime', 0)
            if not isinstance(size, int) or size < 0 or not isinstance(mtime, int):
                abort(502)
            rows.append({'name': name, 'directory': entry['directory'], 'size': size,
                         'mtime': datetime.fromtimestamp(mtime, timezone.utc).isoformat(),
                         'path': '/'.join(filter(None, (path, name)))})
        base = '/dashboard/' + ('client/' if role == 'client' else '') + 'files/' + hosting_id
        return render_template('files.html', label=hosting_id, ident=hosting_id, role=role,
                               base=base, path=path, crumbs=crumbs, query=query,
                               entries=rows, lang=lang)

    @bp.get('/dashboard/files/<hosting_id>')
    def files_index(hosting_id):
        return page(hosting_id, 'superadmin', 'admin')

    @bp.get('/dashboard/client/files/<hosting_id>')
    def client_files_index(hosting_id):
        return page(hosting_id, 'user', 'client')

    def content(hosting_id, actor_type, role):
        lang = language()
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
        authorize(hosting_id, actor_type)
        if not read_service.available:
            return unavailable(lang)
        result = execute(hosting_id, actor_type, 'read', path)
        if not isinstance(result, dict) or not isinstance(result.get('data'), str):
            abort(502)
        try:
            data = base64.b64decode(result['data'], validate=True)
        except (ValueError, TypeError):
            abort(502)
        if len(data) > MAX_BYTES:
            abort(502)
        filename = path.rsplit('/', 1)[-1]
        headers = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}
        if mode == 'preview':
            mime = None
            if data.startswith(b'\x89PNG\r\n\x1a\n'):
                mime = 'image/png'
            elif data.startswith(b'\xff\xd8\xff'):
                mime = 'image/jpeg'
            elif data.startswith((b'GIF87a', b'GIF89a')):
                mime = 'image/gif'
            if mime:
                headers.update({'Content-Security-Policy': "default-src 'none'; sandbox",
                                'Content-Disposition': 'inline; filename="preview"'})
                return Response(data, content_type=mime, headers=headers)
            try:
                text = data.decode('utf-8')
            except UnicodeDecodeError:
                abort(415)
            parent = path.rsplit('/', 1)[0] if '/' in path else ''
            back_url = '/dashboard/' + ('client/' if role == 'client' else '') + 'files/' + hosting_id
            if parent:
                back_url += '?path=' + quote(parent, safe='')
            response = make_response(render_template('preview.html', filename=filename,
                                                     content=text, back_url=back_url, lang=lang))
            response.headers.update(headers)
            response.headers['Content-Security-Policy'] = "default-src 'none'; sandbox"
            return response
        headers['Content-Disposition'] = "attachment; filename*=UTF-8''" + quote(filename, safe='')
        return Response(data, content_type='application/octet-stream', headers=headers)

    @bp.get('/dashboard/files/<hosting_id>/content')
    def files_content(hosting_id):
        return content(hosting_id, 'superadmin', 'admin')

    @bp.get('/dashboard/client/files/<hosting_id>/content')
    def client_files_content(hosting_id):
        return content(hosting_id, 'user', 'client')

    return bp
