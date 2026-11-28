"""Dashboard ticket UI mounted only by an explicitly enabled Core plugin."""


def create_ticket_blueprint(service, identity_provider, smtp_transport=None):
    from flask import Blueprint, abort, current_app, redirect, render_template, request
    from .tickets import TicketActor
    from importlib.resources import files
    from pathlib import Path

    package_root = Path(str(files(__package__)))
    template_folder = package_root / 'templates'
    bp = Blueprint('ticker_tickets', __name__, url_prefix='/ticker',
                   template_folder=str(template_folder), root_path=str(package_root))

    def actor():
        identity = identity_provider()
        if identity is None or not getattr(identity, 'authenticated', False):
            abort(403)
        role = str(getattr(identity, 'role', '')).lower()
        account_id = str(identity.account_id or '')
        if not account_id and role != 'superadmin':
            abort(403)
        return TicketActor(str(identity.subject_id), account_id, role == 'superadmin')

    @bp.get('/')
    def ticket_list():
        current = actor()
        if service is None: abort(503)
        try:
            rows = service.list(current, status=request.args.get('status'),
                                priority=request.args.get('priority'), query=request.args.get('q'),
                                account_id=request.args.get('account_id') or None,
                                assignee=request.args.get('assignee') or None)
        except PermissionError:
            abort(403)
        except ValueError:
            abort(400)
        return render_template('ticker/tickets.html', tickets=rows, admin=current.is_superadmin,
                               can_manage=(current.is_superadmin and service.authorization.authorize_ticket(current,'ticker:manage')),
                               current_assignee_ref=service._identity_ref(current.user_id),
                               csrf_token=current_app.jinja_env.globals['core_csrf_token']())

    @bp.get('/new')
    def ticket_new():
        current = actor()
        if service is None: abort(503)
        if current.is_superadmin:
            abort(403)
        return render_template('ticker/ticket_new.html', csrf_token=current_app.jinja_env.globals['core_csrf_token']())

    @bp.post('/')
    def ticket_create():
        current = actor()
        if service is None: abort(503)
        try:
            ticket = service.create(current, current.account_id, request.form.get('subject', ''),
                                    request.form.get('body', ''), request.form.get('service', 'other'),
                                    request.form.get('priority', 'normal'))
        except PermissionError:
            abort(403)
        except ValueError:
            abort(400)
        return redirect(f'/ticker/{ticket.id}', code=303)

    @bp.get('/<ticket_id>')
    def ticket_detail(ticket_id):
        current = actor()
        if service is None: abort(503)
        try:
            ticket = service.get(current, ticket_id)
        except PermissionError:
            abort(404)
        if ticket is None:
            abort(404)
        return render_template('ticker/ticket_detail.html', ticket=ticket,
                               messages=service.messages(current, ticket_id), admin=current.is_superadmin,
                               can_manage=(current.is_superadmin and service.authorization.authorize_ticket(current,'ticker:manage')),
                               current_assignee_ref=service._identity_ref(current.user_id),
                               csrf_token=current_app.jinja_env.globals['core_csrf_token'](),
                               events=service.events(current,ticket_id))

    @bp.post('/<ticket_id>/assign')
    def ticket_assign(ticket_id):
        current = actor()
        if service is None: abort(503)
        try:
            service.assign_to_self(current, ticket_id)
        except PermissionError: abort(403)
        return redirect(f'/ticker/{ticket_id}', code=303)

    @bp.post('/<ticket_id>/unassign')
    def ticket_unassign(ticket_id):
        current = actor()
        if service is None: abort(503)
        try:
            service.unassign(current, ticket_id)
        except PermissionError: abort(403)
        return redirect(f'/ticker/{ticket_id}', code=303)

    @bp.post('/<ticket_id>/reply')
    def ticket_reply(ticket_id):
        current = actor()
        if service is None: abort(503)
        try:
            service.reply(current, ticket_id, request.form.get('body', ''))
        except PermissionError:
            abort(403)
        except ValueError as exc:
            abort(409 if str(exc) == 'ticket_closed' else 400)
        return redirect(f'/ticker/{ticket_id}', code=303)

    @bp.post('/<ticket_id>/note')
    def ticket_note(ticket_id):
        current = actor()
        if service is None: abort(503)
        if not current.is_superadmin:
            abort(403)
        try:
            service.reply(current, ticket_id, request.form.get('body', ''), internal=True)
        except PermissionError:
            abort(403)
        except ValueError:
            abort(400)
        return redirect(f'/ticker/{ticket_id}', code=303)

    @bp.post('/<ticket_id>/update')
    def ticket_update(ticket_id):
        current = actor()
        if service is None: abort(503)
        if not current.is_superadmin:
            abort(403)
        try:
            service.update(current, ticket_id, status=request.form.get('status'),
                           priority=request.form.get('priority'))
        except PermissionError:
            abort(403)
        except ValueError:
            abort(400)
        return redirect(f'/ticker/{ticket_id}', code=303)

    @bp.get('/triage')
    def triage_list():
        current=actor()
        if service is None: abort(503)
        if not current.is_superadmin: abort(403)
        try:
            items=service.list_triage(current)
            candidates=service.triage_candidates(current,request.args.get('q',''))
        except PermissionError: abort(403)
        return render_template('ticker/triage.html',items=items,candidates=candidates,
                               query=request.args.get('q',''),
                               csrf_token=current_app.jinja_env.globals['core_csrf_token']())

    @bp.post('/triage/<int:triage_id>')
    def triage_resolve(triage_id):
        current=actor()
        if service is None: abort(503)
        if not current.is_superadmin: abort(403)
        action=request.form.get('action','')
        ticket_id=request.form.get('ticket_id') or None
        try: service.resolve_triage(current,triage_id,action,ticket_id)
        except PermissionError: abort(403)
        except LookupError: abort(404)
        except ValueError: abort(400)
        return redirect('/ticker/triage',code=303)

    @bp.get('/outbox')
    def outbox_list():
        current=actor()
        if service is None: abort(503)
        if not current.is_superadmin: abort(403)
        try:
            if not service.authorization.authorize_ticket(current,'ticker:manage'):
                abort(403)
            rows=service.repository.list_outbox()
        except PermissionError: abort(403)
        return render_template('ticker/outbox.html',items=rows,
                               csrf_token=current_app.jinja_env.globals['core_csrf_token']())

    @bp.post('/outbox/<int:outbox_id>/reconcile')
    def outbox_reconcile(outbox_id):
        current=actor()
        if service is None: abort(503)
        if not current.is_superadmin: abort(403)
        try:
            service.reconcile_outbox(current,outbox_id,request.form.get('decision',''),request.form.get('evidence',''))
        except PermissionError: abort(403)
        except LookupError: abort(404)
        except ValueError: abort(400)
        return redirect('/ticker/outbox',code=303)

    @bp.post('/outbox/<int:outbox_id>/dispatch')
    def outbox_dispatch(outbox_id):
        current=actor()
        if service is None: abort(503)
        if not current.is_superadmin: abort(403)
        if smtp_transport is None: abort(503)
        try: service.dispatch_outbox(current,outbox_id,smtp_transport)
        except PermissionError: abort(403)
        except LookupError: abort(404)
        return redirect('/ticker/outbox',code=303)

    return bp
