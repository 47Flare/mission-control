"""Laboratory-only table listing; never connects to a SQL server."""
import os
from dataclasses import asdict

from flask import Blueprint, abort, current_app, jsonify, session
from werkzeug.exceptions import HTTPException

import clients
from database_authorization import AuthenticatedPrincipal
from database_read_service import DatabaseReadService
from sql_read_adapter import AccessDenied, DatabaseNotFound, SqlReadError

bp = Blueprint('lab_database_routes', __name__)


@bp.get('/dashboard/lab/databases/<database_id>/tables')
def tables(database_id):
    if os.environ.get('FLAREBO_LAB') != '1':
        abort(404)
    try:
        if session.get('admin_sub'):
            principal = AuthenticatedPrincipal('superadmin:' + session['admin_sub'], superadmin=True)
        else:
            user = clients.current_user()
            principal = AuthenticatedPrincipal('user:' + user['id'], user['id'])
        # Fixtures are trusted application-side configuration; user input never
        # selects a provider, host, SQL schema, credentials or statement.
        service = DatabaseReadService(current_app.config.get('LAB_DATABASE_FIXTURES', {}))
        result = service.list_tables(principal, database_id)
        return jsonify({'tables': [asdict(item) for item in result]})
    except (AccessDenied, HTTPException):
        abort(403)
    except DatabaseNotFound:
        abort(404)
    except SqlReadError:
        abort(503)
    except Exception:
        abort(503)
