"""Database metadata catalogue; SQL administration remains unavailable."""
import hashlib, json, re, secrets
from datetime import datetime, timedelta, timezone
from flask import Blueprint, abort, current_app, redirect, render_template, request, session
from werkzeug.exceptions import HTTPException
import clients, hosting, servers
from database_authorization import AuthenticatedPrincipal
from database_provider import ProtectedSqlConfig, SqlProviderService
from sql_read_adapter import AccessDenied, AdapterUnavailable, DatabaseNotFound, InvalidPageRequest, SqlReadError

bp=Blueprint('databases',__name__)
ID=re.compile(r'[0-9a-f]{32}\Z')
NAME=re.compile(r'[^\x00-\x1f\x7f/\\]{1,64}\Z')
ENGINE=re.compile(r'[A-Za-z0-9 ._+-]{1,64}\Z')
SQL_IDENT=re.compile(r'[A-Za-z][A-Za-z0-9_]{0,63}\Z')
PRIVILEGES={'SELECT','INSERT','UPDATE','DELETE','CREATE','ALTER','INDEX','DROP'}
WRITE_ACTIONS={'create_database','create_user','grant','revoke','rotate_password'}

def now(): return datetime.now(timezone.utc)
def stamp(): return now().isoformat()

def record_sql_audit(actor, database_id, operation, outcome, access=None):
 # Deliberately omit table/column names, SQL, credentials and returned values.
 detail='outcome='+str(outcome)
 if access is not None:
  detail+=';owner='+access.owner_client_id+';access='+access.access_client_id
 with clients.connect() as db:
  db.execute('INSERT INTO database_audit(at,actor,action,database_id,hosting_id,detail) VALUES(?,?,?,?,?,?)',
             (stamp(),str(actor)[:128],'sql_'+str(operation)[:32],database_id,
              access.hosting_id if access else None,
              detail))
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
  CREATE TRIGGER IF NOT EXISTS database_visibility_owner_changed AFTER UPDATE OF client_id ON hosting_assignments WHEN OLD.client_id IS NOT NEW.client_id BEGIN UPDATE database_hostings SET visible=0 WHERE hosting_id=OLD.hosting_id; END;
  CREATE TRIGGER IF NOT EXISTS database_visibility_owner_removed AFTER DELETE ON hosting_assignments BEGIN UPDATE database_hostings SET visible=0 WHERE hosting_id=OLD.hosting_id; END;
  CREATE TRIGGER IF NOT EXISTS database_visibility_owner_added AFTER INSERT ON hosting_assignments BEGIN UPDATE database_hostings SET visible=0 WHERE hosting_id=NEW.hosting_id; END;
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
 """Fail closed until an isolated, independently verified executor exists."""
 raise RuntimeError('SQL laboratory executor is unavailable')

def perform_operation(database_id, action, username, privileges, idempotency_key, actor='superadmin'):
 """SQL management is unavailable until isolation and reconciliation are verified."""
 raise RuntimeError('SQL management is unavailable')

def provision_database(server_id, name, hosting_id, idempotency_key, engine='MariaDB', actor='superadmin'):
 raise RuntimeError('SQL management is unavailable')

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

@bp.get('/dashboard/databases')
def admin_list():
 clients.admin_required();q=request.args.get('q','').strip().casefold();sid=request.args.get('server','');status=request.args.get('status','')
 if len(q)>100 or (sid and not ID.fullmatch(sid)) or status not in ('','available','unavailable','stale','pending'): abort(400)
 allrows=records();data=hosting.fetch_inventory();hostmap={x['id']:x['domain'] for x in data['items']} if data else {}
 rows=[r for r in allrows if (not q or q in r['name'].casefold()) and (not sid or r['server_id']==sid) and (not status or r['status']==status)]
 with clients.connect() as db: srvs=db.execute("SELECT s.id,s.name,COALESCE(src.state,'pending') AS state,src.observed_at FROM servers s LEFT JOIN database_sources src ON src.server_id=s.id ORDER BY s.name").fetchall()
 with clients.connect() as db: hostings=[dict(x) for x in db.execute('SELECT h.hosting_id,c.name, c.id AS client_id FROM hosting_assignments h JOIN clients c ON c.id=h.client_id AND c.active=1 ORDER BY c.name')]
 return render_template('databases.html',rows=rows,hostmap=hostmap,servers=srvs,hostings=hostings,q=q,sid=sid,status=status,lab_enabled=False,operation_key=secrets.token_urlsafe(24),inventory_configured=False,csrf=session['csrf'])

@bp.post('/dashboard/databases/provision')
def provision():
 clients.admin_required(); clients.csrf_required()
 try:
  op=provision_database(request.form.get('server_id',''),request.form.get('name','').strip(),request.form.get('hosting_id',''),request.form.get('idempotency_key',''),request.form.get('engine',''))
 except FileExistsError: abort(409)
 except LookupError: abort(404)
 except ValueError: abort(400)
 except RuntimeError: abort(503)
 return redirect('/dashboard/databases/'+op['database_id'],303)

@bp.get('/dashboard/databases/<ident>')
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
 return render_template('database_detail.html',row=row,items=data['items'] if data else None,hostmap={x['id']:x['domain'] for x in data['items']} if data else {},assigned=assigned,users=users,operations=operations,lab_enabled=False,privileges=sorted(PRIVILEGES),operation_key=secrets.token_urlsafe(24),csrf=session['csrf'])

@bp.get('/dashboard/databases/<ident>/tables')
def read_tables(ident):
 """List SQL tables through the explicitly configured backend provider."""
 if not ID.fullmatch(ident): abort(404)
 if current_app.config.get('SQL_READ_PROVIDER') != 'mariadb': abort(404)
 if session.get('admin_sub'):
  principal=AuthenticatedPrincipal('superadmin:'+session['admin_sub'],superadmin=True)
 else:
  try:
   user=clients.current_user()
   principal=AuthenticatedPrincipal('user:'+user['id'],user['id'])
  except Exception: abort(403)
 try:
  config_path=current_app.config.get('SQL_READ_CONFIG_FILE')
  if not config_path: raise AdapterUnavailable('SQL provider unavailable')
  service=current_app.config.get('SQL_READ_SERVICE')
  if service is None:
   service=SqlProviderService(ProtectedSqlConfig(config_path),cursor_store=None,audit_event=record_sql_audit)
  tables=service.list_tables(principal,ident)
  from dataclasses import asdict
  from flask import jsonify
  return jsonify({'tables':[asdict(table) for table in tables]})
 except DatabaseNotFound: abort(404)
 except AccessDenied: abort(403)
 except SqlReadError: abort(503)
 except Exception: abort(503)

@bp.get('/dashboard/databases/<ident>/tables/<table>/columns')
def read_columns(ident, table):
 if not ID.fullmatch(ident): abort(404)
 if current_app.config.get('SQL_READ_PROVIDER') != 'mariadb': abort(404)
 if session.get('admin_sub'):
  principal=AuthenticatedPrincipal('superadmin:'+session['admin_sub'],superadmin=True)
 else:
  try:
   user=clients.current_user()
   principal=AuthenticatedPrincipal('user:'+user['id'],user['id'])
  except Exception: abort(403)
 try:
  service=current_app.config.get('SQL_READ_SERVICE')
  if service is None:
   config_path=current_app.config.get('SQL_READ_CONFIG_FILE')
   if not config_path: raise AdapterUnavailable('SQL provider unavailable')
   service=SqlProviderService(ProtectedSqlConfig(config_path),cursor_store=None,audit_event=record_sql_audit)
  from dataclasses import asdict
  from flask import jsonify
  structure=service.describe_table(principal,ident,table)
  return jsonify(asdict(structure))
 except DatabaseNotFound: abort(404)
 except AccessDenied: abort(403)
 except SqlReadError: abort(503)
 except Exception: abort(503)

@bp.route('/dashboard/databases/<ident>/tables/<table>/rows', methods=['GET','POST'])
def read_rows(ident, table):
 if not ID.fullmatch(ident) or not NAME.fullmatch(table): abort(404)
 if current_app.config.get('SQL_READ_PROVIDER') != 'mariadb': abort(404)
 if session.get('admin_sub'):
  principal=AuthenticatedPrincipal('superadmin:'+session['admin_sub'],superadmin=True)
 else:
  try:
   user=clients.current_user()
   principal=AuthenticatedPrincipal('user:'+user['id'],user['id'])
  except Exception: abort(403)
 try:
  if request.method == 'POST':
   clients.csrf_required(request.headers.get('X-CSRF-Token', ''))
   if request.query_string or request.mimetype != 'application/json': abort(400)
   def unique_pairs(pairs):
    result={}
    for key,value in pairs:
     if key in result: raise ValueError('Duplicate key')
     result[key]=value
    return result
   try: payload=json.loads(request.get_data(cache=False), object_pairs_hook=unique_pairs)
   except (ValueError, UnicodeDecodeError, RecursionError): abort(400)
   if not isinstance(payload,dict) or set(payload)!={'columns','page_size','cursor'}: abort(400)
   requested=payload['columns']; page_raw=payload['page_size']; cursor=payload['cursor']
   if not isinstance(requested,list) or type(page_raw) is not int or not isinstance(cursor,str): abort(400)
  else:
   if set(request.args)-{'column','page_size','cursor'} or len(request.args.getlist('page_size'))>1 or len(request.args.getlist('cursor'))>1: abort(400)
   requested=request.args.getlist('column'); page_raw=request.args.get('page_size','50'); cursor=request.args.get('cursor')
   if not page_raw.isdecimal() or len(page_raw)>3: abort(400)
   page_raw=int(page_raw)
  if not requested or len(requested)>20 or any(not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_$]{1,64}',name) for name in requested): abort(400)
  if len(set(requested))!=len(requested) or not 1<=page_raw<=200: abort(400)
  if cursor is not None and (len(cursor)>8192 or not re.fullmatch(r'[A-Za-z0-9_-]+',cursor)): abort(400)
  service=current_app.config.get('SQL_READ_SERVICE')
  if service is None:
   config_path=current_app.config.get('SQL_READ_CONFIG_FILE')
   if not config_path: raise AdapterUnavailable('SQL provider unavailable')
   service=SqlProviderService(ProtectedSqlConfig(config_path),cursor_store=None,audit_event=record_sql_audit)
  page=service.read_page(principal,ident,table,tuple(requested),cursor,page_raw)
  from dataclasses import asdict
  from flask import jsonify
  return jsonify(asdict(page))
 except HTTPException: raise
 except DatabaseNotFound: abort(404)
 except AccessDenied: abort(403)
 except InvalidPageRequest: abort(400)
 except SqlReadError: abort(503)
 except Exception: abort(503)

@bp.post('/dashboard/databases/<ident>/hosting')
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
 return redirect('/dashboard/databases/'+ident,303)

@bp.post('/dashboard/databases/<ident>/operations')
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
 return redirect('/dashboard/databases/'+ident,303)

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

@bp.get('/dashboard/client/databases')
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
