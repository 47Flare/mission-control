"""Synthetic Mailservice interface, gated to the local test application."""
import os
import re
import uuid
from flask import Blueprint, abort, current_app, redirect, render_template, request, session
import clients
import mail_lab_engine as engine

bp=Blueprint('mail_lab_ui',__name__)

def provider():
    if os.environ.get('FLAREBO_LAB')!='1' or not current_app.testing or not current_app.config.get('MAIL_LAB_UI'):
        abort(404)
    result=current_app.config.get('MAIL_LAB_PROVIDER')
    if type(result) is not engine.SimulatedProvider: abort(503)
    return result

def identity(admin):
    if admin:
        clients.admin_required()
        ident=(request.values.get('client_id') or '').strip()
        with clients.connect() as db:
            choices=[dict(x) for x in db.execute('SELECT id,name FROM clients WHERE active=1 ORDER BY name')]
        if not ident and choices: ident=choices[0]['id']
        if not any(x['id']==ident for x in choices): abort(403)
        return ident,choices
    return clients.current_client()['id'],[]

@bp.route('/dashboard/email/lab',methods=['GET','POST'])
@bp.route('/dashboard/client/email/lab',methods=['GET','POST'])
def page():
    sim=provider();admin=request.path.startswith('/dashboard/email/')
    client_id,choices=identity(admin)
    error=None
    if request.method=='POST':
        clients.csrf_required()
        action=request.form.get('action','');key=request.form.get('key','')
        try:
            if action!='limits' and not re.fullmatch(r'[0-9a-f]{32}',key):
                raise engine.LabError('invalid_key')
            if action in ('create','password') and request.form.get('password','') and request.form['password'] in key:
                raise engine.LabError('invalid_key')
            if action=='limits' and admin:
                engine.set_limits(client_id,int(request.form['domains']),int(request.form['accounts']),int(request.form['space']))
            elif action=='domain' and admin:
                engine.create_domain(sim,client_id,request.form.get('domain',''),key)
            elif action=='create':
                address=request.form.get('address','').strip().lower();domain=address.rsplit('@',1)[-1]
                password=request.form.get('password','')
                if not password or password in address or password in key:
                    raise engine.LabError('invalid_password')
                engine.create_account(sim,client_id,address,domain,int(request.form['quota']),key,password=password)
            elif action=='credential_recovery':
                password=request.form.get('password','')
                if not password or password in key: raise engine.LabError('invalid_password')
                engine.recover_account_credential(sim,client_id,request.form.get('operation_id',''),password,key)
            elif action=='quota':
                engine.change_account(sim,client_id,request.form.get('address',''),key,'quota',int(request.form['quota']))
            elif action=='password':
                engine.change_account(sim,client_id,request.form.get('address',''),key,'password',request.form.get('password',''))
            elif action in ('alias_add','alias_remove'):
                engine.manage_alias(sim,client_id,request.form.get('source',''),request.form.get('destination',''),key,action=='alias_remove')
            else: abort(400)
            return redirect(request.path+'?client_id='+client_id,code=303)
        except (engine.LabError,ValueError,KeyError):
            error='Não foi possível concluir o pedido. Verifica as permissões e os limites.'
    with clients.connect() as db:
        domains=[dict(x) for x in db.execute('''SELECT a.domain FROM assignments a JOIN assignment_services s ON s.domain=a.domain
            AND s.service='email' JOIN email_domains d ON d.domain=a.domain AND d.client_id=a.client_id
            WHERE a.client_id=? ORDER BY a.domain''',(client_id,))]
        accounts=[dict(x) for x in db.execute('''SELECT a.address,a.domain,a.quota_bytes FROM email_accounts a
            JOIN assignments x ON x.domain=a.domain AND x.client_id=a.client_id
            JOIN assignment_services s ON s.domain=x.domain AND s.service='email'
            JOIN email_domains d ON d.domain=x.domain AND d.client_id=x.client_id WHERE a.client_id=?''',(client_id,))]
        operations=[dict(x) for x in db.execute('SELECT id,action,state,resource_state,credential_state,imap_state,smtp_state,created_at FROM lab_mail_operations WHERE client_id=? ORDER BY created_at DESC LIMIT 30',(client_id,))]
    try: summary=engine.quota_summary(client_id)
    except engine.LabError: summary=None
    return render_template('email_lab.html',admin=admin,choices=choices,client_id=client_id,domains=domains,
        accounts=accounts,operations=operations,summary=summary,error=error,csrf=session['csrf'],key=uuid.uuid4().hex)
