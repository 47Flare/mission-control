"""Local-only synthetic panel. Never deploy this runner."""
import os,sys,socket,subprocess
from pathlib import Path
if os.environ.get('FLAREBO_LAB') != '1':
    raise SystemExit('Set FLAREBO_LAB=1 to start the isolated preview.')
root=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(root/'tests'),str(root)]
os.environ['FLAREBO_ADMIN_EMAIL']='admin@example.test'
import test_panel as f
import databases
import email_manager
from flask import redirect,session,send_from_directory,Response

def blocked(*args,**kwargs): raise OSError('External connections disabled in the lab')
socket.create_connection=blocked
socket.socket.connect=blocked
socket.socket.connect_ex=blocked
class BlockedPopen(subprocess.Popen):
 def __init__(self,*args,**kwargs): blocked()
subprocess.Popen=BlockedPopen
f.hosting.inventory=lambda:f.SNAP
# OAuth routes are intentionally replaced in this process: no Google contact.
f.app.view_functions['login']=lambda: '<p>Laboratório: <a href="/__fixture/admin">entrar como administrador fictício</a></p>'
f.app.view_functions['client_login']=lambda: '<p>Laboratório: <a href="/__fixture/client">entrar como cliente fictício</a></p>'
f.app.view_functions['callback']=lambda: ('OAuth real desativado no laboratório.',403)
f.app.view_functions['preferences_js']=lambda:send_from_directory(str(root/'static'),'preferences.js',mimetype='application/javascript')
@f.app.get('/favicon.svg')
def fixture_logo(): return Response('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><circle cx="16" cy="16" r="13" fill="#16b8a4"/></svg>',mimetype='image/svg+xml')
f.prepare()
f.app.config['MAIL_LAB_UI']=True
with f.app.app_context():
 f.app.config['EMAIL_ADAPTER']=email_manager.SimulatedStalwartAdapter()
 with f.clients.connect() as db:
  db.execute('INSERT INTO assignments VALUES(?,?,?)',('mail.example.test',f.CA,'local'))
  db.execute("INSERT INTO assignment_services VALUES(?,'email')",('mail.example.test',))
  db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1073741824,0,?)",('mail.example.test',f.CA,f.NOW))
  db.execute("INSERT INTO email_accounts VALUES(?,?,?,?,'active',104857600,123456,?)",
             ('c'*32,'info@mail.example.test','mail.example.test',f.CA,f.NOW))
 f.set_client_permission(f.CA,'email',True,True)
 import mail_lab_engine
 mail_lab_engine.set_limits(f.CA,2,10,1073741824)
 databases.import_metadata(f.servers.SHARED,{'observed_at':f.NOW,'databases':[{'name':'example_store','engine':'MariaDB','version':'10.11','size_bytes':123456,'technical_user':None}]})
 with f.clients.connect() as db:
  ident=db.execute('SELECT id FROM database_catalog').fetchone()['id']
  db.execute('INSERT INTO database_hostings VALUES(?,?,1)',(ident,f.ONE))
@f.app.get('/__fixture/<role>')
def fixture(role):
 session.clear()
 if role=='admin':session.update({'admin_sub':'synthetic-admin','csrf':'fixture-csrf'});return redirect('/bo/')
 if role=='client':session.update({'client_id':f.CA,'client_sub':'subject-a','client_version':1,'csrf':'fixture-csrf'});return redirect('/bo/client/')
 return 'not found',404
original=f.app.wsgi_app
def proxy(environ,start_response):
 environ['HTTP_X_FLAREBO_PROXY']='fixture-proxy'
 return original(environ,start_response)
f.app.wsgi_app=proxy
if __name__=='__main__': f.app.run(host='127.0.0.1',port=18769,debug=False,use_reloader=False)
