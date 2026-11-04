"""Database catalogue and laboratory-only SQL operation orchestration.

The BO never accepts SQL text.  Production has no executor configured: writes
are refused unless an explicitly injected disposable-lab executor is present.
"""
import hashlib, os, re, secrets, uuid
from datetime import datetime, timedelta, timezone
from flask import Blueprint, abort, current_app, redirect, render_template, request, session
import clients, hosting, servers

bp=Blueprint('databases',__name__)
ID=re.compile(r'[0-9a-f]{32}\Z')
NAME=re.compile(r'[^\x00-\x1f\x7f/\\]{1,64}\Z')
ENGINE=re.compile(r'[A-Za-z0-9 ._+-]{1,64}\Z')
SQL_IDENT=re.compile(r'[A-Za-z][A-Za-z0-9_]{0,63}\Z')
PRIVILEGES={'SELECT','INSERT','UPDATE','DELETE','CREATE','ALTER','INDEX','DROP'}
WRITE_ACTIONS={'create_database','create_user','grant','revoke','rotate_password'}

def now(): return datetime.now(timezone.utc)
def stamp(): return now().isoformat()
def initialise():
 with clients.connect() as db:
  db.executescript('''
  CREATE TABLE IF NOT EXISTS database_sources(server_id TEXT PRIMARY KEY REFERENCES servers(id), state TEXT NOT NULL CHECK(state IN ('pending','available','unavailable')), observed_at TEXT, last_attempt TEXT);
  CREATE TABLE IF NOT EXISTS database_catalog(id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id), name TEXT NOT NULL, engine TEXT NOT NULL, version TEXT NOT NULL, technical_user TEXT, size_bytes INTEGER, storage_engines TEXT NOT NULL DEFAULT '', observed_at TEXT NOT NULL, UNIQUE(server_id,name));
  CREATE TABLE IF NOT EXISTS database_hostings(database_id TEXT NOT NULL REFERENCES database_catalog(id), hosting_id TEXT NOT NULL, visible INTEGER NOT NULL DEFAULT 0 CHECK(visible IN (0,1)), PRIMARY KEY(database_id,hosting_id));
  CREATE TABLE IF NOT EXISTS database_audit(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, database_id TEXT, hosting_id TEXT, detail TEXT NOT NULL DEFAULT '');
  CREATE TABLE IF NOT EXISTS database_users(id TEXT PRIMARY KEY, database_id TEXT NOT NULL REFERENCES database_catalog(id) ON DELETE CASCADE, username TEXT NOT NULL, client_id TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)), created_at TEXT NOT NULL, UNIQUE(database_id,username));
  CREATE TABLE IF NOT EXISTS database_privileges(database_id TEXT NOT NULL REFERENCES database_catalog(id) ON DELETE CASCADE, user_id TEXT NOT NULL REFERENCES database_users(id) ON DELETE CASCADE, privilege TEXT NOT NULL, PRIMARY KEY(database_id,user_id,privilege));
  CREATE TABLE IF NOT EXISTS database_operations(id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, requested_at TEXT NOT NULL, completed_at TEXT, actor TEXT NOT NULL, action TEXT NOT NULL, database_id TEXT REFERENCES database_catalog(id) ON DELETE SET NULL, state TEXT NOT NULL CHECK(state IN ('pending','running','succeeded','failed','conflict','rejected')), detail TEXT NOT NULL DEFAULT '');
  ''')

def sql_quote_ident(value):
 """Quote a validated identifier for the small fixed SQL statement set."""
 if not isinstance(value,str) or not SQL_IDENT.fullmatch(value): raise ValueError('invalid SQL identifier')
 return '`'+value+'`'

def assigned_client(database_id):
 """Fail closed: operations need one active, recorded owner for every link."""
 with clients.connect() as db:
  rows=db.execute('''SELECT c.id FROM database_hostings h JOIN hosting_assignments a ON a.hosting_id=h.hosting_id JOIN clients c ON c.id=a.client_id AND c.active=1 WHERE h.database_id=?''',(database_id,)).fetchall()
  total=db.execute('SELECT COUNT(*) FROM database_hostings WHERE database_id=?',(database_id,)).fetchone()[0]
 ids={r['id'] for r in rows}
 return next(iter(ids)) if total and len(rows)==total and len(ids)==1 else None

def lab_executor():
 """Only an injected callable may reach SQL; no network settings are read here."""
 if os.environ.get('FLAREBO_LAB') != '1' or not current_app.config.get('SQL_LAB_ENABLED'):
  raise RuntimeError('SQL laboratory is not enabled')
 executor=current_app.config.get('SQL_LAB_EXECUTOR')
 if not callable(executor): raise RuntimeError('SQL laboratory executor is unavailable')
 return executor

def _operation(database_id, action, username='', privileges=(), idempotency_key='', actor='superadmin'):
 if action not in WRITE_ACTIONS or not ID.fullmatch(database_id) or not SQL_IDENT.fullmatch(username): raise ValueError('invalid operation')
 if not isinstance(idempotency_key,str) or not re.fullmatch(r'[A-Za-z0-9_-]{16,128}',idempotency_key): raise ValueError('invalid idempotency key')
 requested=set(privileges)
 if action in ('grant','revoke') and (not requested or not requested.issubset(PRIVILEGES)): raise ValueError('invalid privileges')
 if action not in ('grant','revoke') and requested: raise ValueError('unexpected privileges')
 owner=assigned_client(database_id)
 if not owner: raise PermissionError('database is not assigned to one active client')
 with clients.connect() as db:
  record=db.execute('SELECT * FROM database_catalog WHERE id=?',(database_id,)).fetchone()
  if not record: raise LookupError('unknown database')
  old=db.execute('SELECT * FROM database_operations WHERE idempotency_key=?',(idempotency_key,)).fetchone()
  if old: return dict(old)
  uid=uuid.uuid4().hex
  if action=='create_user':
   if db.execute('SELECT 1 FROM database_users WHERE database_id=? AND username=?',(database_id,username)).fetchone(): raise FileExistsError('database user already exists')
  else:
   user=db.execute('SELECT * FROM database_users WHERE database_id=? AND username=? AND active=1',(database_id,username)).fetchone()
   if not user: raise LookupError('unknown database user')
   uid=user['id']
  opid=uuid.uuid4().hex
  db.execute("INSERT INTO database_operations(id,idempotency_key,requested_at,actor,action,database_id,state) VALUES(?,?,?,?,?,?,'pending')",(opid,idempotency_key,stamp(),actor,action,database_id))
  db.execute('UPDATE database_operations SET state=? WHERE id=?',('running',opid))
 # Keep the transaction short: execution is external, status remains auditable.
 try:
  executor=lab_executor()
  payload={'database':record['name'],'username':username,'privileges':sorted(requested),'engine':record['engine']}
  result=executor(action,payload)
  if result is not None and result is not True: raise RuntimeError('laboratory executor rejected operation')
  with clients.connect() as db:
   if action=='create_user': db.execute('INSERT INTO database_users(id,database_id,username,client_id,created_at) VALUES(?,?,?,?,?)',(uid,database_id,username,owner,stamp()))
   elif action=='grant': db.executemany('INSERT OR IGNORE INTO database_privileges(database_id,user_id,privilege) VALUES(?,?,?)',[(database_id,uid,p) for p in requested])
   elif action=='revoke': db.executemany('DELETE FROM database_privileges WHERE database_id=? AND user_id=? AND privilege=?',[(database_id,uid,p) for p in requested])
   db.execute("UPDATE database_operations SET state='succeeded',completed_at=?,detail=? WHERE id=?",(stamp(),'executed in disposable laboratory',opid))
   db.execute('INSERT INTO database_audit(at,actor,action,database_id,detail) VALUES(?,?,?,?,?)',(stamp(),actor,action,database_id,'laboratory operation'))
   return dict(db.execute('SELECT * FROM database_operations WHERE id=?',(opid,)).fetchone())
 except Exception:
  with clients.connect() as db: db.execute("UPDATE database_operations SET state='failed',completed_at=?,detail=? WHERE id=?",(stamp(),'laboratory operation failed',opid))
  raise

def perform_operation(database_id, action, username, privileges, idempotency_key, actor='superadmin'):
 """Public orchestrator used by routes and lab tests; no arbitrary SQL surface."""
 return _operation(database_id,action,username,privileges,idempotency_key,actor)

def provision_database(server_id, name, hosting_id, idempotency_key, engine='MariaDB', actor='superadmin'):
 """Create a database only in the configured lab and immediately assign it."""
 if not ID.fullmatch(server_id) or not ID.fullmatch(hosting_id) or not SQL_IDENT.fullmatch(name) or engine not in ('MariaDB','MySQL'): raise ValueError('invalid provision request')
 if not isinstance(idempotency_key,str) or not re.fullmatch(r'[A-Za-z0-9_-]{16,128}',idempotency_key): raise ValueError('invalid idempotency key')
 ident=hashlib.sha256((server_id+'\0'+name).encode()).hexdigest()[:32]
 with clients.connect() as db:
  old=db.execute('SELECT * FROM database_operations WHERE idempotency_key=?',(idempotency_key,)).fetchone()
  if old: return dict(old)
  if db.execute('SELECT 1 FROM database_catalog WHERE id=?',(ident,)).fetchone(): raise FileExistsError('database already exists')
  owner=db.execute('SELECT c.id FROM hosting_assignments h JOIN clients c ON c.id=h.client_id AND c.active=1 WHERE h.hosting_id=?',(hosting_id,)).fetchone()
  server=db.execute('SELECT id FROM servers WHERE id=?',(server_id,)).fetchone()
  if not owner or not server: raise LookupError('unknown assigned resource')
  opid=uuid.uuid4().hex
  db.execute("INSERT INTO database_operations(id,idempotency_key,requested_at,actor,action,database_id,state) VALUES(?,?,?,?,?,?,'running')",(opid,idempotency_key,stamp(),actor,'create_database',None))
 try:
  result=lab_executor()('create_database',{'database':name,'engine':engine})
  if result is not None and result is not True: raise RuntimeError('laboratory executor rejected operation')
  with clients.connect() as db:
   db.execute('INSERT INTO database_catalog(id,server_id,name,engine,version,storage_engines,observed_at) VALUES(?,?,?,?,?,?,?)',(ident,server_id,name,engine,'laboratory','',stamp()))
   db.execute('INSERT INTO database_hostings(database_id,hosting_id,visible) VALUES(?,?,1)',(ident,hosting_id))
   db.execute("UPDATE database_operations SET database_id=?,state='succeeded',completed_at=?,detail=? WHERE id=?",(ident,stamp(),'executed in disposable laboratory',opid))
   db.execute('INSERT INTO database_audit(at,actor,action,database_id,hosting_id,detail) VALUES(?,?,?,?,?,?)',(stamp(),actor,'create_database',ident,hosting_id,'laboratory operation'))
   return dict(db.execute('SELECT * FROM database_operations WHERE id=?',(opid,)).fetchone())
 except Exception:
  with clients.connect() as db: db.execute("UPDATE database_operations SET state='failed',completed_at=?,detail=? WHERE id=?",(stamp(),'laboratory operation failed',opid))
  raise

def source_state(row):
 if row['state']!='available': return row['state'] or 'pending'
 try:
  dt=datetime.fromisoformat(row['observed_at'])
  if dt.tzinfo is None or dt>now()+timedelta(minutes=1) or now()-dt>timedelta(hours=24): return 'stale'
 except (ValueError, TypeError): return 'stale'
 return 'available'

def valid_server(sid):
 if not ID.fullmatch(sid): abort(404)
 with clients.connect() as db:
  if not db.execute('SELECT 1 FROM servers WHERE id=?',(sid,)).fetchone(): abort(404)

def validate_record(raw):
 if not isinstance(raw,dict) or set(raw)-{'name','engine','version','size_bytes','technical_user','storage_engines'}: raise ValueError('invalid fields')
 name=raw.get('name');engine=raw.get('engine');version=raw.get('version');size=raw.get('size_bytes');user=raw.get('technical_user'); storage=raw.get('storage_engines',[])
 if not isinstance(name,str) or not NAME.fullmatch(name) or not isinstance(engine,str) or not ENGINE.fullmatch(engine) or not isinstance(version,str) or not ENGINE.fullmatch(version): raise ValueError('invalid metadata')
 if size is not None and (type(size) is not int or size<0 or size>2**60): raise ValueError('invalid size')
 if user is not None and (not isinstance(user,str) or not NAME.fullmatch(user)): raise ValueError('invalid user')
 if not isinstance(storage,list) or len(storage)>20 or any(not isinstance(x,str) or not ENGINE.fullmatch(x) for x in storage): raise ValueError('invalid engines')
 return name,engine,version,size,user,', '.join(sorted(set(storage)))

def import_metadata(sid, data):
 if not isinstance(data,dict) or set(data)!={'observed_at','databases'} or not isinstance(data['databases'],list) or len(data['databases'])>5000: raise ValueError('invalid inventory')
 observed=datetime.fromisoformat(data['observed_at'])
 if observed.tzinfo is None or observed>now()+timedelta(minutes=1) or now()-observed>timedelta(hours=24): raise ValueError('invalid timestamp')
 records=[validate_record(x) for x in data['databases']]
 if len({x[0] for x in records})!=len(records): raise ValueError('duplicate')
 # Import only metadata. A missing row is not deleted or assumed removed.
 with clients.connect() as db:
  db.execute('BEGIN IMMEDIATE')
  old=db.execute('SELECT observed_at FROM database_sources WHERE server_id=?',(sid,)).fetchone()
  if old and old['observed_at'] and datetime.fromisoformat(old['observed_at'])>observed: raise ValueError('older inventory')
  for name,engine,version,size,user,storage in records:
   ident=hashlib.sha256((sid+'\0'+name).encode()).hexdigest()[:32]
   db.execute('''INSERT INTO database_catalog(id,server_id,name,engine,version,technical_user,size_bytes,storage_engines,observed_at) VALUES(?,?,?,?,?,?,?,?,?)
    ON CONFLICT(server_id,name) DO UPDATE SET engine=excluded.engine,version=excluded.version,technical_user=excluded.technical_user,size_bytes=excluded.size_bytes,storage_engines=excluded.storage_engines,observed_at=excluded.observed_at''',(ident,sid,name,engine,version,user,size,storage,data['observed_at']))
  db.execute('''INSERT INTO database_sources VALUES(?, 'available',?,?) ON CONFLICT(server_id) DO UPDATE SET state='available',observed_at=excluded.observed_at,last_attempt=excluded.last_attempt''',(sid,data['observed_at'],stamp()))
  db.execute("INSERT INTO database_audit(at,actor,action,detail) VALUES(?, 'superadmin','inventory',?)",(stamp(),sid))

def records():
 with clients.connect() as db:
  rows=[dict(r) for r in db.execute('''SELECT d.*,s.name AS server_name,COALESCE(src.state,'pending') AS state,src.observed_at AS source_observed_at FROM database_catalog d JOIN servers s ON s.id=d.server_id LEFT JOIN database_sources src ON src.server_id=s.id ORDER BY d.name COLLATE NOCASE''')]
  links=[dict(r) for r in db.execute('''SELECT h.database_id,h.hosting_id,h.visible,a.client_id,c.name AS client_name,c.active AS client_active FROM database_hostings h LEFT JOIN hosting_assignments a ON a.hosting_id=h.hosting_id LEFT JOIN clients c ON c.id=a.client_id''')]
 for row in rows:
  row['status']=source_state({'state':row['state'],'observed_at':row['observed_at']})
  if row['status']=='available' and row['source_observed_at']:
   try:
    if datetime.fromisoformat(row['observed_at']) < datetime.fromisoformat(row['source_observed_at']): row['status']='stale'
   except (ValueError,TypeError): row['status']='stale'
  row['links']=[link for link in links if link['database_id']==row['id']]
 return rows

@bp.get('/bo/databases')
def admin_list():
 clients.admin_required();q=request.args.get('q','').strip().casefold();sid=request.args.get('server','');status=request.args.get('status','')
 if len(q)>100 or (sid and not ID.fullmatch(sid)) or status not in ('','available','unavailable','stale','pending'): abort(400)
 allrows=records();data=hosting.fetch_inventory();hostmap={x['id']:x['domain'] for x in data['items']} if data else {}
 rows=[r for r in allrows if (not q or q in r['name'].casefold()) and (not sid or r['server_id']==sid) and (not status or r['status']==status)]
 with clients.connect() as db: srvs=db.execute("SELECT s.id,s.name,COALESCE(src.state,'pending') AS state,src.observed_at FROM servers s LEFT JOIN database_sources src ON src.server_id=s.id ORDER BY s.name").fetchall()
 with clients.connect() as db: hostings=[dict(x) for x in db.execute('SELECT h.hosting_id,c.name, c.id AS client_id FROM hosting_assignments h JOIN clients c ON c.id=h.client_id AND c.active=1 ORDER BY c.name')]
 return render_template('databases.html',rows=rows,hostmap=hostmap,servers=srvs,hostings=hostings,q=q,sid=sid,status=status,lab_enabled=bool(current_app.config.get('SQL_LAB_ENABLED') and callable(current_app.config.get('SQL_LAB_EXECUTOR'))),operation_key=secrets.token_urlsafe(24),inventory_configured=False,csrf=session['csrf'])

@bp.post('/bo/databases/provision')
def provision():
 clients.admin_required(); clients.csrf_required()
 try:
  op=provision_database(request.form.get('server_id',''),request.form.get('name','').strip(),request.form.get('hosting_id',''),request.form.get('idempotency_key',''),request.form.get('engine',''))
 except FileExistsError: abort(409)
 except LookupError: abort(404)
 except ValueError: abort(400)
 except RuntimeError: abort(503)
 return redirect('/bo/databases/'+op['database_id'],303)

@bp.get('/bo/databases/<ident>')
def detail(ident):
 clients.admin_required()
 if not ID.fullmatch(ident): abort(404)
 row=next((x for x in records() if x['id']==ident),None)
 if not row: abort(404)
 data=hosting.fetch_inventory()
 with clients.connect() as db:
  assigned={r['hosting_id']:dict(r) for r in db.execute('SELECT h.hosting_id,c.name FROM hosting_assignments h JOIN clients c ON c.id=h.client_id')}
  users=[dict(x) for x in db.execute('SELECT u.*,GROUP_CONCAT(p.privilege) AS privileges FROM database_users u LEFT JOIN database_privileges p ON p.user_id=u.id WHERE u.database_id=? GROUP BY u.id ORDER BY u.username',(ident,))]
  operations=[dict(x) for x in db.execute('SELECT * FROM database_operations WHERE database_id=? ORDER BY requested_at DESC LIMIT 20',(ident,))]
 return render_template('database_detail.html',row=row,items=data['items'] if data else None,hostmap={x['id']:x['domain'] for x in data['items']} if data else {},assigned=assigned,users=users,operations=operations,lab_enabled=bool(current_app.config.get('SQL_LAB_ENABLED') and callable(current_app.config.get('SQL_LAB_EXECUTOR'))),privileges=sorted(PRIVILEGES),operation_key=secrets.token_urlsafe(24),csrf=session['csrf'])

@bp.post('/bo/databases/<ident>/hosting')
def assign(ident):
 clients.admin_required();clients.csrf_required()
 if not ID.fullmatch(ident): abort(404)
 hid=request.form.get('hosting_id',''); action=request.form.get('action','')
 if not ID.fullmatch(hid) or action not in ('hide','show','remove'): abort(400)
 with clients.connect() as db:
  exists=db.execute('SELECT 1 FROM database_catalog WHERE id=?',(ident,)).fetchone()
  old=db.execute('SELECT visible FROM database_hostings WHERE database_id=? AND hosting_id=?',(ident,hid)).fetchone()
 if not exists: abort(404)
 # Creating an association requires current, trusted inventory. Removing is always possible.
 if not old and action!='remove': hosting.get_item(hid)
 if action=='remove' and not old: abort(404)
 with clients.connect() as db:
  db.execute('BEGIN IMMEDIATE')
  if action=='remove': db.execute('DELETE FROM database_hostings WHERE database_id=? AND hosting_id=?',(ident,hid))
  else: db.execute('INSERT INTO database_hostings VALUES(?,?,?) ON CONFLICT(database_id,hosting_id) DO UPDATE SET visible=excluded.visible',(ident,hid,1 if action=='show' else 0))
  db.execute('INSERT INTO database_audit(at,actor,action,database_id,hosting_id) VALUES(?,?,?,?,?)',(stamp(),'superadmin','hosting_'+action,ident,hid))
 return redirect('/bo/databases/'+ident,303)

@bp.post('/bo/databases/<ident>/operations')
def operation(ident):
 """Admin gateway for the enumerated laboratory operations only."""
 clients.admin_required(); clients.csrf_required()
 action=request.form.get('action',''); username=request.form.get('username','').strip()
 privileges=tuple(request.form.getlist('privilege'))
 key=request.form.get('idempotency_key','')
 try:
  perform_operation(ident,action,username,privileges,key)
 except PermissionError: abort(409)
 except FileExistsError: abort(409)
 except LookupError: abort(404)
 except ValueError: abort(400)
 except RuntimeError: abort(503)
 return redirect('/bo/databases/'+ident,303)

def client_rows(client_id):
 # A database is visible only if *every* associated hosting has a known owner
 # and all belong to this client. Hidden links still participate in this check.
 output=[]
 for row in records():
  links=row['links']
  if not links or any(l['client_id']!=client_id for l in links): continue
  visible=[l for l in links if l['visible'] and l['client_id']==client_id]
  if not visible: continue
  output.append({k:row[k] for k in ('id','name','engine','version','size_bytes','status')} | {'hosting_ids':[l['hosting_id'] for l in visible]})
 return output

@bp.get('/bo/client/databases')
def client_list():
 client=clients.current_client(); data=hosting.fetch_inventory(); client=clients.current_client()
 rows=client_rows(client['id'])
 # Only labelled hostings that are still present in the latest inventory are shown.
 hostmap={x['id']:x['domain'] for x in data['items']} if data else {}
 for row in rows: row['hosting_names']=[hostmap[x] for x in row.pop('hosting_ids') if x in hostmap]
 rows=[row for row in rows if row['hosting_names']]
 client=clients.current_client()
 still_allowed={row['id'] for row in client_rows(client['id'])}
 rows=[row for row in rows if row['id'] in still_allowed]
 return render_template('client_databases.html',rows=rows,inventory_available=data is not None,csrf=session['csrf'])
