"""Support Center: account-owned tickets, scoped access, and in-dashboard notices."""
import re
import uuid
from datetime import datetime, timezone

from flask import Blueprint, abort, redirect, render_template, request, session

import clients

bp = Blueprint('support', __name__)
TICKET_MODULES = {
    'hosting': 'Alojamento', 'php': 'PHP Manager', 'resources': 'Recursos',
    'domains': 'Domínios', 'servers': 'Servidores', 'databases': 'Bases de dados',
    'email': 'Email', 'monitoring': 'Monitorização', 'other': 'Sem serviço associado',
}
STATUSES = ('open', 'in_progress', 'waiting_customer', 'resolved', 'closed')
PRIORITIES = ('low', 'normal', 'high', 'urgent')
LABELS = {
    'open': 'Aberto', 'in_progress': 'Em análise', 'waiting_customer': 'A aguardar cliente',
    'resolved': 'Resolvido', 'closed': 'Fechado', 'low': 'Baixa', 'normal': 'Normal',
    'high': 'Alta', 'urgent': 'Urgente',
}
EVENT_LABELS = {'created': 'Ticket criado', 'reply': 'Nova resposta',
                'status_changed': 'Estado alterado', 'priority_changed': 'Prioridade alterada'}
TICKET_ID_RE = re.compile(r'^[0-9a-f]{32}$')


def _now():
    return datetime.now(timezone.utc).isoformat()


def event_label(action, value, labels):
    label = EVENT_LABELS.get(action, 'Atualização')
    if action in ('status_changed', 'priority_changed'):
        return label + ': ' + labels.get(value, value or '')
    return label


def initialise():
    """Add support tables without rebuilding or changing existing tables."""
    with clients.connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS user_client_ticket_permissions (
          user_id TEXT NOT NULL, client_id TEXT NOT NULL,
          can_view INTEGER NOT NULL DEFAULT 0 CHECK(can_view IN (0,1)),
          can_manage INTEGER NOT NULL DEFAULT 0 CHECK(can_manage IN (0,1)),
          updated_at TEXT NOT NULL, updated_by TEXT NOT NULL,
          PRIMARY KEY(user_id,client_id),
          FOREIGN KEY(user_id,client_id) REFERENCES user_client_memberships(user_id,client_id) ON DELETE CASCADE,
          CHECK(can_manage=0 OR can_view=1)
        );
        CREATE TABLE IF NOT EXISTS client_ticket_delegations (
          owner_client_id TEXT NOT NULL REFERENCES clients(id),
          delegate_client_id TEXT NOT NULL REFERENCES clients(id),
          can_view INTEGER NOT NULL DEFAULT 0 CHECK(can_view IN (0,1)),
          can_manage INTEGER NOT NULL DEFAULT 0 CHECK(can_manage IN (0,1)),
          updated_at TEXT NOT NULL, updated_by TEXT NOT NULL,
          PRIMARY KEY(owner_client_id,delegate_client_id),
          CHECK(owner_client_id<>delegate_client_id),
          CHECK(can_manage=0 OR can_view=1)
        );
        CREATE TABLE IF NOT EXISTS tickets (
          id TEXT PRIMARY KEY,
          owner_client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
          subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 180),
          service TEXT NOT NULL DEFAULT 'other',
          priority TEXT NOT NULL CHECK(priority IN ('low','normal','high','urgent')),
          status TEXT NOT NULL CHECK(status IN ('open','in_progress','waiting_customer','resolved','closed')),
          created_by_user_id TEXT REFERENCES users(id),
          created_by_admin INTEGER NOT NULL DEFAULT 0 CHECK(created_by_admin IN (0,1)),
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ticket_messages (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
          author_kind TEXT NOT NULL CHECK(author_kind IN ('client','superadmin')),
          author_user_id TEXT REFERENCES users(id),
          body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 6000),
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ticket_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
          actor_kind TEXT NOT NULL CHECK(actor_kind IN ('client','superadmin')),
          actor_user_id TEXT REFERENCES users(id),
          action TEXT NOT NULL CHECK(action IN ('created','reply','status_changed','priority_changed')),
          old_value TEXT, new_value TEXT, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ticket_notifications (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          event_id INTEGER NOT NULL REFERENCES ticket_events(id) ON DELETE RESTRICT,
          ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
          recipient_kind TEXT NOT NULL CHECK(recipient_kind IN ('client','superadmin')),
          recipient_id TEXT NOT NULL,
          owner_client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
          access_client_id TEXT REFERENCES clients(id) ON DELETE RESTRICT,
          created_at TEXT NOT NULL, read_at TEXT,
          UNIQUE(event_id,recipient_kind,recipient_id,owner_client_id,access_client_id)
        );
        CREATE INDEX IF NOT EXISTS idx_tickets_owner_updated ON tickets(owner_client_id,updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_tickets_status_priority ON tickets(status,priority,updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_ticket_messages_ticket ON ticket_messages(ticket_id,id);
        CREATE INDEX IF NOT EXISTS idx_ticket_events_ticket ON ticket_events(ticket_id,id);
        CREATE INDEX IF NOT EXISTS idx_ticket_notifications_recipient ON ticket_notifications(recipient_kind,recipient_id,read_at,created_at DESC);
        ''')


def context_permission(context, operation='view'):
    if not context or operation not in ('view', 'manage'):
        return False
    user_id = context['user_id']
    owner_id = context['client']['id']
    access_id = context['access_client_id']
    with clients.connect() as db:
        active = db.execute('''SELECT 1 FROM user_client_memberships m
            JOIN users u ON u.id=m.user_id AND u.active=1
            JOIN clients c ON c.id=m.client_id AND c.active=1
            JOIN clients owner ON owner.id=? AND owner.active=1
            WHERE m.user_id=? AND m.client_id=? AND m.active=1''',
            (owner_id, user_id, access_id)).fetchone()
        grant = db.execute('SELECT can_view,can_manage FROM user_client_ticket_permissions WHERE user_id=? AND client_id=?',
                           (user_id, access_id)).fetchone()
        if not active or not grant:
            return False
        allowed = bool(grant['can_manage']) if operation == 'manage' else bool(grant['can_view'] or grant['can_manage'])
        if not allowed:
            return False
        if owner_id == access_id:
            return True
        delegation = db.execute('SELECT can_view,can_manage FROM client_ticket_delegations WHERE owner_client_id=? AND delegate_client_id=?',
                                (owner_id, access_id)).fetchone()
        return bool(delegation and (delegation['can_manage'] if operation == 'manage' else delegation['can_view'] or delegation['can_manage']))


def context_for_request(operation='view'):
    if session.get('admin_sub'):
        return None
    if not (session.get('user_id') or session.get('client_id')):
        abort(403)
    context = clients.current_account_context()
    if not context_permission(context, operation):
        abort(403)
    return context


def account_ticket_choices(context):
    return [{'value': key, 'label': label} for key, label in TICKET_MODULES.items()]


def unread_count(admin=False, context=None):
    if admin:
        with clients.connect() as db:
            return db.execute("SELECT COUNT(*) FROM ticket_notifications WHERE recipient_kind='superadmin' AND recipient_id='superadmin' AND read_at IS NULL").fetchone()[0]
    if not context:
        return 0
    with clients.connect() as db:
        return db.execute('''SELECT COUNT(*) FROM ticket_notifications
            WHERE recipient_kind='client' AND recipient_id=? AND owner_client_id=? AND access_client_id=? AND read_at IS NULL''',
            (context['user_id'], context['client']['id'], context['access_client_id'])).fetchone()[0]


def _event(db, ticket_id, actor_kind, actor_user_id, action, old_value=None, new_value=None):
    cur = db.execute('''INSERT INTO ticket_events(ticket_id,actor_kind,actor_user_id,action,old_value,new_value,created_at)
        VALUES(?,?,?,?,?,?,?)''', (ticket_id, actor_kind, actor_user_id, action, old_value, new_value, _now()))
    return cur.lastrowid


def _notify_superadmin(db, ticket_id, event_id):
    ticket = db.execute('SELECT owner_client_id FROM tickets WHERE id=?', (ticket_id,)).fetchone()
    if ticket:
        db.execute('''INSERT OR IGNORE INTO ticket_notifications(event_id,ticket_id,recipient_kind,recipient_id,owner_client_id,access_client_id,created_at)
            VALUES(?,?,'superadmin','superadmin',?,NULL,?)''', (event_id, ticket_id, ticket['owner_client_id'], _now()))


def _notify_clients(db, ticket_id, event_id, owner_client_id, exclude_user_id=None):
    recipients = db.execute('''SELECT DISTINCT m.user_id AS recipient_id,m.client_id AS access_client_id
        FROM user_client_memberships m
        JOIN users u ON u.id=m.user_id AND u.active=1
        JOIN clients c ON c.id=m.client_id AND c.active=1
        JOIN user_client_ticket_permissions p ON p.user_id=m.user_id AND p.client_id=m.client_id AND p.can_view=1
        WHERE m.client_id=? AND m.active=1 AND m.user_id<>COALESCE(?, '')
        UNION
        SELECT DISTINCT m.user_id AS recipient_id,m.client_id AS access_client_id
        FROM user_client_memberships m
        JOIN users u ON u.id=m.user_id AND u.active=1
        JOIN clients c ON c.id=m.client_id AND c.active=1
        JOIN user_client_ticket_permissions p ON p.user_id=m.user_id AND p.client_id=m.client_id AND p.can_view=1
        JOIN client_ticket_delegations d ON d.delegate_client_id=m.client_id AND d.owner_client_id=? AND d.can_view=1
        WHERE m.active=1 AND m.user_id<>COALESCE(?, '')''',
        (owner_client_id, exclude_user_id, owner_client_id, exclude_user_id)).fetchall()
    for recipient in recipients:
        db.execute('''INSERT OR IGNORE INTO ticket_notifications(event_id,ticket_id,recipient_kind,recipient_id,owner_client_id,access_client_id,created_at)
            VALUES(?,?,'client',?,?,?,?)''',
            (event_id, ticket_id, recipient['recipient_id'], owner_client_id, recipient['access_client_id'], _now()))


def _ticket_for_user(ticket_id, context):
    if not TICKET_ID_RE.fullmatch(ticket_id):
        abort(404)
    with clients.connect() as db:
        row = db.execute('''SELECT t.*,c.name AS client_name FROM tickets t
            JOIN clients c ON c.id=t.owner_client_id WHERE t.id=? AND t.owner_client_id=? AND c.active=1''',
            (ticket_id, context['client']['id'])).fetchone()
    if not row:
        abort(404)
    return row


def _message_rows(ticket_id):
    with clients.connect() as db:
        rows = db.execute('''SELECT m.id,m.author_kind,m.body,m.created_at,
            COALESCE((SELECT i.email FROM user_identities i WHERE i.user_id=m.author_user_id ORDER BY i.created_at LIMIT 1),'Cliente') AS author_label
            FROM ticket_messages m
            WHERE m.ticket_id=? ORDER BY m.id''', (ticket_id,)).fetchall()
    return rows


def _event_rows(ticket_id):
    with clients.connect() as db:
        rows = db.execute('''SELECT e.*,COALESCE((SELECT i.email FROM user_identities i WHERE i.user_id=e.actor_user_id ORDER BY i.created_at LIMIT 1),'Cliente') AS actor_label
            FROM ticket_events e
            WHERE e.ticket_id=? ORDER BY e.id''', (ticket_id,)).fetchall()
    return rows


def _notifications(admin, context):
    with clients.connect() as db:
        if admin:
            return db.execute('''SELECT n.id,n.ticket_id,n.created_at,n.read_at,e.action,e.new_value,t.subject,c.name AS client_name
                FROM ticket_notifications n JOIN ticket_events e ON e.id=n.event_id
                JOIN tickets t ON t.id=n.ticket_id JOIN clients c ON c.id=t.owner_client_id
                WHERE n.recipient_kind='superadmin' AND n.recipient_id='superadmin'
                ORDER BY n.id DESC LIMIT 30''').fetchall()
        return db.execute('''SELECT n.id,n.ticket_id,n.created_at,n.read_at,e.action,e.new_value,t.subject,c.name AS client_name
            FROM ticket_notifications n JOIN ticket_events e ON e.id=n.event_id
            JOIN tickets t ON t.id=n.ticket_id JOIN clients c ON c.id=t.owner_client_id
            WHERE n.recipient_kind='client' AND n.recipient_id=? AND n.owner_client_id=? AND n.access_client_id=?
            ORDER BY n.id DESC LIMIT 30''',
            (context['user_id'], context['client']['id'], context['access_client_id'])).fetchall()


@bp.get('/dashboard/tickets')
def ticket_list():
    admin = bool(session.get('admin_sub'))
    context = context_for_request('view') if not admin else None
    can_create = bool(context and context_permission(context, 'manage'))
    status = request.args.get('status', '').strip()
    priority = request.args.get('priority', '').strip()
    query = request.args.get('q', '').strip()[:100]
    if status and status not in STATUSES:
        abort(400)
    if priority and priority not in PRIORITIES:
        abort(400)
    clauses, params = [], []
    if not admin:
        clauses.append('t.owner_client_id=?'); params.append(context['client']['id'])
    if status:
        clauses.append('t.status=?'); params.append(status)
    if priority:
        clauses.append('t.priority=?'); params.append(priority)
    if query:
        clauses.append('(t.subject LIKE ? OR t.id LIKE ? OR c.name LIKE ?)')
        term = '%' + query + '%'
        params.extend((term, term, term))
    sql = '''SELECT t.id,t.subject,t.service,t.priority,t.status,t.created_at,t.updated_at,c.name AS client_name
        FROM tickets t JOIN clients c ON c.id=t.owner_client_id'''
    if clauses:
        sql += ' WHERE ' + ' AND '.join(clauses)
    sql += ' ORDER BY CASE t.priority WHEN \'urgent\' THEN 0 WHEN \'high\' THEN 1 WHEN \'normal\' THEN 2 ELSE 3 END, t.updated_at DESC LIMIT 200'
    with clients.connect() as db:
        rows = db.execute(sql, params).fetchall()
    notifications = _notifications(admin, context)
    return render_template('tickets.html', rows=rows, admin=admin, context=context, statuses=STATUSES,
        priorities=PRIORITIES, labels=LABELS, services=TICKET_MODULES, status_filter=status,
        priority_filter=priority, query=query, notifications=notifications, can_create=can_create,
        unread=unread_count(admin, context), csrf=session.get('csrf',''))


@bp.get('/dashboard/tickets/new')
def ticket_new():
    if session.get('admin_sub'):
        abort(403)
    context = context_for_request('manage')
    return render_template('ticket_new.html', context=context, priorities=PRIORITIES,
        labels=LABELS, services=account_ticket_choices(context), csrf=session['csrf'])


@bp.post('/dashboard/tickets')
def ticket_create():
    if session.get('admin_sub'):
        abort(403)
    clients.csrf_required()
    context = context_for_request('manage')
    subject = request.form.get('subject', '').strip()
    body = request.form.get('body', '').strip()
    priority = request.form.get('priority', 'normal')
    service = request.form.get('service', 'other') or 'other'
    if not subject or len(subject) > 180 or not body or len(body) > 6000 or priority not in PRIORITIES or service not in TICKET_MODULES:
        abort(400)
    ticket_id, now = uuid.uuid4().hex, _now()
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        # Recheck membership, account state, and permission inside the write transaction.
        if not _permission_in_db(db, context, 'manage'):
            abort(403)
        db.execute('''INSERT INTO tickets(id,owner_client_id,subject,service,priority,status,created_by_user_id,created_at,updated_at)
            VALUES(?,?,?,?,?,'open',?,?,?)''',
            (ticket_id, context['client']['id'], subject, service, priority, context['user_id'], now, now))
        db.execute("INSERT INTO ticket_messages(ticket_id,author_kind,author_user_id,body,created_at) VALUES(?,'client',?,?,?)",
                   (ticket_id, context['user_id'], body, now))
        event_id = _event(db, ticket_id, 'client', context['user_id'], 'created', None, 'open')
        _notify_superadmin(db, ticket_id, event_id)
        _notify_clients(db, ticket_id, event_id, context['client']['id'], context['user_id'])
    return redirect('/dashboard/tickets/' + ticket_id, code=303)


def _permission_in_db(db, context, operation):
    if not context:
        return False
    user_id, owner_id, access_id = context['user_id'], context['client']['id'], context['access_client_id']
    active = db.execute('''SELECT 1 FROM user_client_memberships m JOIN users u ON u.id=m.user_id AND u.active=1
        JOIN clients a ON a.id=m.client_id AND a.active=1 JOIN clients o ON o.id=? AND o.active=1
        WHERE m.user_id=? AND m.client_id=? AND m.active=1''', (owner_id, user_id, access_id)).fetchone()
    grant = db.execute('SELECT can_view,can_manage FROM user_client_ticket_permissions WHERE user_id=? AND client_id=?',
                       (user_id, access_id)).fetchone()
    if not active or not grant:
        return False
    allowed = bool(grant['can_manage']) if operation == 'manage' else bool(grant['can_view'] or grant['can_manage'])
    if not allowed:
        return False
    if owner_id == access_id:
        return True
    delegation = db.execute('SELECT can_view,can_manage FROM client_ticket_delegations WHERE owner_client_id=? AND delegate_client_id=?',
                            (owner_id, access_id)).fetchone()
    return bool(delegation and (delegation['can_manage'] if operation == 'manage' else delegation['can_view'] or delegation['can_manage']))


@bp.get('/dashboard/tickets/<ticket_id>')
def ticket_detail(ticket_id):
    admin = bool(session.get('admin_sub'))
    context = context_for_request('view') if not admin else None
    if not admin:
        ticket = _ticket_for_user(ticket_id, context)
    else:
        if not TICKET_ID_RE.fullmatch(ticket_id):
            abort(404)
        with clients.connect() as db:
            ticket = db.execute('SELECT t.*,c.name AS client_name FROM tickets t JOIN clients c ON c.id=t.owner_client_id WHERE t.id=?',
                                (ticket_id,)).fetchone()
        if not ticket:
            abort(404)
    notifications = _notifications(admin, context)
    return render_template('ticket_detail.html', ticket=ticket, admin=admin, context=context,
        statuses=STATUSES, priorities=PRIORITIES, labels=LABELS, services=TICKET_MODULES,
        messages=_message_rows(ticket_id), events=_event_rows(ticket_id), notifications=notifications,
        unread=unread_count(admin, context), csrf=session.get('csrf',''),
        can_reply=admin or context_permission(context, 'manage'))


@bp.post('/dashboard/tickets/<ticket_id>/reply')
def ticket_reply(ticket_id):
    admin = bool(session.get('admin_sub'))
    context = context_for_request('manage') if not admin else None
    clients.csrf_required()
    body = request.form.get('body', '').strip()
    if not body or len(body) > 6000 or not TICKET_ID_RE.fullmatch(ticket_id):
        abort(400)
    now = _now()
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        ticket = db.execute('SELECT owner_client_id,status FROM tickets WHERE id=?', (ticket_id,)).fetchone()
        if not ticket:
            abort(404)
        actor_user_id = None if admin else context['user_id']
        if not admin and (ticket['owner_client_id'] != context['client']['id'] or not _permission_in_db(db, context, 'manage')):
            abort(404)
        if ticket['status'] == 'closed':
            abort(409)
        kind = 'superadmin' if admin else 'client'
        db.execute('INSERT INTO ticket_messages(ticket_id,author_kind,author_user_id,body,created_at) VALUES(?,?,?,?,?)',
                   (ticket_id, kind, actor_user_id, body, now))
        db.execute('UPDATE tickets SET updated_at=? WHERE id=?', (now, ticket_id))
        event_id = _event(db, ticket_id, kind, actor_user_id, 'reply', None, None)
        if admin:
            _notify_clients(db, ticket_id, event_id, ticket['owner_client_id'])
        else:
            _notify_superadmin(db, ticket_id, event_id)
            _notify_clients(db, ticket_id, event_id, ticket['owner_client_id'], actor_user_id)
            if ticket['status'] in ('waiting_customer', 'resolved'):
                db.execute("UPDATE tickets SET status='in_progress' WHERE id=?", (ticket_id,))
                status_event = _event(db, ticket_id, 'client', actor_user_id, 'status_changed', ticket['status'], 'in_progress')
                _notify_superadmin(db, ticket_id, status_event)
    return redirect('/dashboard/tickets/' + ticket_id, code=303)


@bp.post('/dashboard/tickets/<ticket_id>/update')
def ticket_update(ticket_id):
    clients.admin_required()
    clients.csrf_required()
    if not TICKET_ID_RE.fullmatch(ticket_id):
        abort(404)
    status = request.form.get('status', '')
    priority = request.form.get('priority', '')
    if status not in STATUSES or priority not in PRIORITIES:
        abort(400)
    now = _now()
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        ticket = db.execute('SELECT status,priority FROM tickets WHERE id=?', (ticket_id,)).fetchone()
        if not ticket:
            abort(404)
        for key, old, new in (('status', ticket['status'], status), ('priority', ticket['priority'], priority)):
            if old == new:
                continue
            db.execute('UPDATE tickets SET ' + key + '=?,updated_at=? WHERE id=?', (new, now, ticket_id))
            event_id = _event(db, ticket_id, 'superadmin', None, key + '_changed', old, new)
            _notify_clients(db, ticket_id, event_id,
                            db.execute('SELECT owner_client_id FROM tickets WHERE id=?', (ticket_id,)).fetchone()['owner_client_id'])
    return redirect('/dashboard/tickets/' + ticket_id, code=303)


@bp.post('/dashboard/tickets/notifications/read')
def mark_notifications_read():
    clients.csrf_required()
    now = _now()
    if session.get('admin_sub'):
        with clients.connect() as db:
            db.execute("UPDATE ticket_notifications SET read_at=? WHERE recipient_kind='superadmin' AND recipient_id='superadmin' AND read_at IS NULL", (now,))
        return redirect('/dashboard/tickets', code=303)
    context = context_for_request('view')
    with clients.connect() as db:
        db.execute('''UPDATE ticket_notifications SET read_at=? WHERE recipient_kind='client' AND recipient_id=?
            AND owner_client_id=? AND access_client_id=? AND read_at IS NULL''',
            (now, context['user_id'], context['client']['id'], context['access_client_id']))
    return redirect('/dashboard/tickets', code=303)
