"""Legacy Dashboard bridge for the independent Filer package.

``auth.py`` still imports ``bp`` and relies on the historical endpoint names.
All page, content and response logic lives in ``filer_plugin.routes``. This
module is the only place where the legacy clients/hosting APIs are adapted.
"""
from flask import current_app
from werkzeug.exceptions import abort

import clients
import hosting
from file_service import FileAccessContext, FileReadService, FileServiceUnavailable
from filer_plugin.routes import create_blueprint


class _LegacyCoreFileAPI:
    """Translate current server-side legacy authorization to CoreFileAPIv1."""

    def authorize_file_read(self, hosting_id, expected_actor_type=None):
        if not hosting.ID_RE.fullmatch(hosting_id):
            abort(404)
        if expected_actor_type == 'superadmin':
            role = 'admin'
        elif expected_actor_type in (None, 'user'):
            role = 'client'
        else:
            abort(403)

        if role == 'admin':
            clients.admin_required()
            with clients.connect() as db:
                owner = db.execute('''SELECT a.client_id FROM hosting_assignments a
                    JOIN clients c ON c.id=a.client_id AND c.active=1
                    WHERE a.hosting_id=?''', (hosting_id,)).fetchone()
            if not owner:
                abort(404)
            owner_id = str(owner['client_id'])
            return FileAccessContext(hosting_id, 'superadmin',
                                     'superadmin', owner_id, owner_id,
                                     'superadmin', False)

        client = clients.require_client_module('files', 'view')
        account = clients.current_account_context()
        with clients.connect() as db:
            assigned = db.execute('''SELECT 1 FROM hosting_assignments
                WHERE hosting_id=? AND client_id=?''',
                                  (hosting_id, client['id'])).fetchone()
        if not assigned:
            abort(404)
        return FileAccessContext(hosting_id, 'user:' + str(account['user_id']),
                                 'user', str(client['id']),
                                 str(account['access_client_id']), 'files:view',
                                 bool(account['delegated']))

    def revalidate_file_read(self, context):
        fresh = self.authorize_file_read(context.hosting_id, context.actor_type)
        if fresh != context:
            abort(403)
        return fresh

    def hosting_label(self, hosting_id):
        item, _ = hosting.get_item(hosting_id)
        return item['domain']


class _LegacyReadServiceSlot:
    """Resolve the configured legacy service on each request; disabled by default."""
    @property
    def _service(self):
        configured = current_app.config.get('FILES_READ_SERVICE')
        if configured is not None:
            if not callable(getattr(configured, 'execute', None)):
                raise FileServiceUnavailable('invalid file service configuration')
            return configured
        adapter = current_app.config.get('FILES_READ_ADAPTER')
        if not callable(adapter):
            return None
        return FileReadService(adapter)

    @property
    def available(self):
        return self._service is not None

    def execute(self, *args, **kwargs):
        service = self._service
        if service is None:
            raise FileServiceUnavailable('file read adapter unavailable')
        return service.execute(*args, **kwargs)


bp = create_blueprint(_LegacyCoreFileAPI(), _LegacyReadServiceSlot(),
                      blueprint_name='file_manager', legacy_endpoints=True)

__all__ = ['bp']
