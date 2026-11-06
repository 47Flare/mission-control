"""Resolve/revalidate authorized database scopes using Mission Control's ACLs."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from flask import abort, session
from werkzeug.exceptions import HTTPException

import clients
from sql_read_adapter import AccessDenied, AuthorizedDatabase, DatabaseNotFound

_ID = re.compile(r'[0-9a-f]{32}\Z')


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Identity asserted by the caller; always cross-checked against Flask session."""
    actor_id: str
    user_id: str = ''
    superadmin: bool = False


class MissionControlDatabaseAuthorizer:
    """Resolve database scope from the active Mission Control identity/context.

    This component requires an active Flask request/application context because
    the established clients module derives its authorization from the session.
    It does not create or accept a parallel permission system.
    """

    def resolve(self, principal: AuthenticatedPrincipal, database_id: str) -> AuthorizedDatabase:
        if not isinstance(principal, AuthenticatedPrincipal) or not isinstance(database_id, str) or not _ID.fullmatch(database_id):
            raise DatabaseNotFound('Database not found')

        is_admin_session = bool(session.get('admin_sub'))
        if principal.superadmin:
            if not is_admin_session or principal.actor_id != 'superadmin:' + session['admin_sub'] or principal.user_id:
                raise AccessDenied('Authenticated identity does not match session')
            context = None
        else:
            if is_admin_session or not session.get('user_id'):
                raise AccessDenied('Authenticated identity does not match session')
            try:
                user = clients.current_user()
                context = clients.current_account_context()
                if principal.user_id != user['id'] or principal.actor_id != 'user:' + user['id']:
                    raise AccessDenied('Authenticated identity does not match session')
                if context['user_id'] != principal.user_id:
                    raise AccessDenied('Authenticated context is inconsistent')
                clients.require_client_module('databases', 'view')
            except AccessDenied:
                raise
            except HTTPException as exc:
                raise AccessDenied('Database access denied') from exc

        with clients.connect() as db:
            row = db.execute('SELECT id,server_id,name FROM database_catalog WHERE id=?', (database_id,)).fetchone()
            if not row:
                raise DatabaseNotFound('Database not found')
            if not db.execute('SELECT 1 FROM servers WHERE id=?', (row['server_id'],)).fetchone():
                raise DatabaseNotFound('Database not found')
            links = db.execute('''SELECT h.hosting_id,h.visible,a.client_id,c.active
                FROM database_hostings h
                LEFT JOIN hosting_assignments a ON a.hosting_id=h.hosting_id
                LEFT JOIN clients c ON c.id=a.client_id
                WHERE h.database_id=? ORDER BY h.hosting_id''', (database_id,)).fetchall()
            if not links or any(not link['client_id'] or link['active'] != 1 for link in links):
                raise AccessDenied('Database association is incomplete')

            if principal.superadmin:
                eligible = [link for link in links if link['visible']]
                if not eligible:
                    raise AccessDenied('Database has no visible hosting association')
                owner_id = eligible[0]['client_id']
                access_id = owner_id
                hosting_id = eligible[0]['hosting_id']
            else:
                owner_id = context['client']['id']
                access_id = context['access_client_id']
                if any(link['client_id'] != owner_id for link in links):
                    raise AccessDenied('Database is shared or has an inconsistent owner')
                eligible = [link for link in links if link['visible'] and link['client_id'] == owner_id]
                if not eligible:
                    raise AccessDenied('Database is not associated with this client')
                hosting_id = eligible[0]['hosting_id']

            # Explicitly check membership/delegation rights for the resolved owner/access pair.
            if not principal.superadmin:
                if not clients.user_module_allowed(db, principal.user_id, owner_id, access_id,
                                                   'databases', 'view'):
                    raise AccessDenied('Database permission denied')
                delegation = None
                if owner_id != access_id:
                    delegation = db.execute('''SELECT can_view,can_manage FROM client_delegations
                        WHERE owner_client_id=? AND delegate_client_id=? AND module='databases' ''',
                        (owner_id, access_id)).fetchone()
                    if not delegation or not (delegation['can_view'] or delegation['can_manage']):
                        raise AccessDenied('Database delegation denied')
            else:
                delegation = None

            revision_material = {
                'database': (row['id'], row['server_id'], row['name']),
                'owner': owner_id, 'access': access_id,
                'links': [(link['hosting_id'], link['client_id'], link['visible']) for link in links],
                'delegation': tuple(delegation) if delegation else None,
            }
            revision = hashlib.sha256(json.dumps(revision_material, sort_keys=True).encode()).hexdigest()

        return AuthorizedDatabase(
            actor_id=principal.actor_id,
            user_id=principal.user_id,
            owner_client_id=owner_id,
            access_client_id=access_id,
            hosting_id=hosting_id,
            database_id=row['id'],
            server_id=row['server_id'],
            database_name=row['name'],
            authorization_revision=revision,
        )

    def revalidate(self, access: AuthorizedDatabase) -> AuthorizedDatabase:
        if not isinstance(access, AuthorizedDatabase):
            raise AccessDenied('Invalid authorized database context')
        admin = access.actor_id.startswith('superadmin:') and not access.user_id
        principal = AuthenticatedPrincipal(access.actor_id, access.user_id, admin)
        current = self.resolve(principal, access.database_id)
        if current != access:
            raise AccessDenied('Database authorization has changed')
        return current
