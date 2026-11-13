"""Dashboard ticket UI mounted only by an explicitly enabled Core plugin."""


def create_ticket_blueprint(service, identity_provider):
    from flask import Blueprint, abort, current_app, redirect, render_template, request
    from .tickets import TicketActor
    from pathlib import Path

    template_folder = Path(__file__).resolve().parent / 'templates'
    bp = Blueprint('ticker_tickets', __name__, url_prefix='/ticker', template_folder=str(template_folder))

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
        try:
            rows = service.list(current, status=request.args.get('status'),
                                priority=request.args.get('priority'), query=request.args.get('q'))
        except PermissionError:
            abort(403)
        except ValueError:
            abort(400)
        return render_template('ticker/tickets.html', tickets=rows, admin=current.is_superadmin,
                               csrf_token=current_app.jinja_env.globals['core_csrf_token']())

    @bp.get('/new')
    def ticket_new():
        current = actor()
        if current.is_superadmin:
            abort(403)
        return render_template('ticker/ticket_new.html', csrf_token=current_app.jinja_env.globals['core_csrf_token']())

    @bp.post('/')
    def ticket_create():
        current = actor()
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
        try:
            ticket = service.get(current, ticket_id)
        except PermissionError:
            abort(404)
        if ticket is None:
            abort(404)
        return render_template('ticker/ticket_detail.html', ticket=ticket,
                               messages=service.messages(current, ticket_id), admin=current.is_superadmin,
                               csrf_token=current_app.jinja_env.globals['core_csrf_token'](),
                               events=service.repository.events(ticket_id))

    @bp.post('/<ticket_id>/reply')
    def ticket_reply(ticket_id):
        current = actor()
        if current.is_superadmin:
            abort(403)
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

    return bp
